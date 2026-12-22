
import type {
  FastifyInstance,
  FastifyRequest,
} from 'fastify';

import {
  InvalidSessionIdentityError,
} from '../../application/use-cases/logout-session.use-case.js';

import {
  InvalidRefreshTokenError,
} from '../../application/use-cases/refresh-session.use-case.js';

import type {
  IdentityHttpDependencies,
} from '../../../../app/composition-root/create-identity-http-dependencies.js';

import {
  EmailAlreadyExistsError,
  InvalidUserDataError,
  UserNotEligibleToCreateUsersError,
} from '../../domain/identity.errors.js';

import {
  InvalidLoginError,
} from '../../application/use-cases/login.use-case.js';

import {
  InvalidAuthChallengeError,
  InvalidNewPasswordError,
} from '../../domain/auth-challenge.errors.js';

import {
  MfaEnrollmentNotAllowedError,
  MfaMethodAlreadyExistsError,
} from '../../domain/mfa.errors.js';

import {
  HttpError,
} from '../../../../shared/presentation/http/http-error.js';

interface CreateUserBody {
  email: string;
  displayName: string;
  temporaryPassword: string;
}

interface RefreshSessionBody {
  refreshToken: string;
}

interface LoginBody {
  email: string;
  password: string;
}

interface ChangePasswordBody {
  challengeToken: string;
  newPassword: string;
}

interface StartTotpEnrollmentBody {
  challengeToken: string;
}

interface VerifyTotpEnrollmentBody {
  challengeToken: string;
  code: string;
}

interface CompleteLoginMfaBody {
  challengeToken: string;
  code: string;
}

/**
 * Registra las rutas HTTP del módulo Identity.
 *
 * Las rutas traducen solicitudes HTTP a casos de uso.
 * No contienen reglas de negocio ni acceso directo a SQL.
 */
export async function registerIdentityRoutes(
  app: FastifyInstance,
  dependencies: IdentityHttpDependencies,
): Promise<void> {

  /*
   * POST /api/v1/identity/login
   */
  app.post<{ Body: LoginBody }>(
    '/login',
    {
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
        },
      },

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: ['email', 'password'],
          properties: {
            email: {
              type: 'string',
              minLength: 5,
              maxLength: 320,
              pattern: '^\\S+@\\S+\\.\\S+$',
            },
            password: {
              type: 'string',
              minLength: 1,
              maxLength: 1024,
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: LoginBody }>,
      reply,
    ) => {
      try {
        const result = await dependencies.login.execute({
          email: request.body.email,
          password: request.body.password,
        });

        return reply.code(200).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidLoginError) {
          throw HttpError.invalidCredentials();
        }

        throw error;
      }
    },
  );

  /*
   * POST /api/v1/identity/password/change
   */
  app.post<{ Body: ChangePasswordBody }>(
    '/password/change',
    {
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
        },
      },

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: [
            'challengeToken',
            'newPassword',
          ],
          properties: {
            challengeToken: {
              type: 'string',
              minLength: 43,
              maxLength: 43,
              pattern: '^[A-Za-z0-9_-]{43}$',
            },
            newPassword: {
              type: 'string',
              minLength: 12,
              maxLength: 1024,
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: ChangePasswordBody }>,
      reply,
    ) => {
      try {
        const result = await dependencies.changePassword.execute({
          challengeToken: request.body.challengeToken,
          newPassword: request.body.newPassword,
        });

        return reply.code(200).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidAuthChallengeError) {
          throw HttpError.invalidChallenge();
        }

        if (error instanceof InvalidNewPasswordError) {
          throw HttpError.invalidPassword(error.message);
        }

        throw error;
      }
    },
  );

  /*
   * POST /api/v1/identity/mfa/totp/enrollment
   *
   * Inicia la inscripción TOTP.
   *
   * El usuario se obtiene del desafío, nunca del body.
   */
  app.post<{ Body: StartTotpEnrollmentBody }>(
    '/mfa/totp/enrollment',
    {
      config: {
        rateLimit: {
          max: 3,
          timeWindow: '1 minute',
        },
      },

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: ['challengeToken'],
          properties: {
            challengeToken: {
              type: 'string',
              minLength: 43,
              maxLength: 43,
              pattern: '^[A-Za-z0-9_-]{43}$',
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: StartTotpEnrollmentBody }>,
      reply,
    ) => {
      if (!dependencies.startTotpEnrollment) {
        throw HttpError.serviceUnavailable();
      }

      try {
        const result =
          await dependencies.startTotpEnrollment.execute({
            challengeToken: request.body.challengeToken,
          });

        return reply.code(200).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidAuthChallengeError) {
          throw HttpError.invalidChallenge();
        }

        if (error instanceof MfaMethodAlreadyExistsError) {
          throw HttpError.conflict();
        }

        if (error instanceof MfaEnrollmentNotAllowedError) {
          throw HttpError.invalidChallenge();
        }

        throw error;
      }
    },
  );




/*
 * POST /api/v1/identity/session/logout
 *
 * Cierra exclusivamente la sesión del JWT autenticado.
 *
 * No recibe userId ni sessionId desde el cliente.
 * La identidad procede de request.auth.
 *
 * Compatible con clientes web y móviles.
 */
app.post(
  '/session/logout',
  {
    preHandler: [
      app.security.authenticate,
    ],
  },
  async (request, reply) => {
    if (!dependencies.logoutSession) {
      throw HttpError.serviceUnavailable();
    }

    const principal = request.auth;

    if (!principal) {
      throw HttpError.unauthorized();
    }

    try {
      await dependencies.logoutSession.execute({
        userId: principal.subject,
        sessionId: principal.sessionId,
      });

      /*
       * La ruta de la cookie debe coincidir exactamente
       * con la utilizada durante el login y el refresh.
       */
      reply.header(
        'Set-Cookie',
        [
          'hortigen_refresh=',
          'Path=/api/v1/identity/session/refresh',
          'HttpOnly',
          'Secure',
          'SameSite=Strict',
          'Max-Age=0',
          'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
        ].join('; '),
      );

      reply.header('Cache-Control', 'no-store');
      reply.header('Pragma', 'no-cache');

      return reply.code(204).send();
    } catch (error) {
      if (error instanceof InvalidSessionIdentityError) {
        throw HttpError.unauthorized();
      }

      throw error;
    }
  },
);



/*
 * POST /api/v1/identity/mfa/totp/login/verify
 *
 * Cliente web:
 * - Verifica el segundo factor.
 * - Emite el JWT de acceso.
 * - Entrega el refresh token exclusivamente en cookie HttpOnly.
 */
app.post<{ Body: CompleteLoginMfaBody }>(
  '/mfa/totp/login/verify',
  {
    config: {
      rateLimit: {
        max: 5,
        timeWindow: '1 minute',
      },
    },

    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['challengeToken', 'code'],
        properties: {
          challengeToken: {
            type: 'string',
            minLength: 43,
            maxLength: 43,
            pattern: '^[A-Za-z0-9_-]{43}$',
          },
          code: {
            type: 'string',
            minLength: 6,
            maxLength: 6,
            pattern: '^\\d{6}$',
          },
        },
      },
    },
  },
  async (
    request: FastifyRequest<{ Body: CompleteLoginMfaBody }>,
    reply,
  ) => {
    if (!dependencies.completeLoginMfa) {
      throw HttpError.serviceUnavailable();
    }

    try {
      const result =
        await dependencies.completeLoginMfa.execute({
          challengeToken: request.body.challengeToken,
          code: request.body.code,
        });

      const maxAge = Math.max(
        0,
        Math.floor(
          (
            result.refreshTokenExpiresAtUtc.getTime() -
            Date.now()
          ) / 1000,
        ),
      );

      reply.header(
        'Set-Cookie',
        [
          `hortigen_refresh=${result.refreshToken}`,
          'Path=/api/v1/identity/session/refresh',
          'HttpOnly',
          'Secure',
          'SameSite=Strict',
          `Max-Age=${maxAge}`,
          `Expires=${result.refreshTokenExpiresAtUtc.toUTCString()}`,
        ].join('; '),
      );

      reply.header('Cache-Control', 'no-store');

      return reply.code(200).send({
        success: true,
        data: {
          userId: result.userId,
          sessionId: result.sessionId,
          accessToken: result.accessToken,
          accessTokenExpiresAtUtc:
            result.accessTokenExpiresAtUtc,
          refreshTokenExpiresAtUtc:
            result.refreshTokenExpiresAtUtc,
        },
      });
    } catch (error) {
      if (error instanceof InvalidAuthChallengeError) {
        throw HttpError.invalidChallenge();
      }

      throw error;
    }
  },
);

/*
 * POST /api/v1/identity/mfa/totp/login/verify/mobile
 *
 * Cliente móvil:
 * - Verifica el segundo factor.
 * - Devuelve el JWT de acceso y el refresh token.
 * - El cliente debe guardar el refresh token en el almacén seguro.
 */
app.post<{ Body: CompleteLoginMfaBody }>(
  '/mfa/totp/login/verify/mobile',
  {
    config: {
      rateLimit: {
        max: 5,
        timeWindow: '1 minute',
      },
    },

    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['challengeToken', 'code'],
        properties: {
          challengeToken: {
            type: 'string',
            minLength: 43,
            maxLength: 43,
            pattern: '^[A-Za-z0-9_-]{43}$',
          },
          code: {
            type: 'string',
            minLength: 6,
            maxLength: 6,
            pattern: '^\\d{6}$',
          },
        },
      },
    },
  },
  async (
    request: FastifyRequest<{ Body: CompleteLoginMfaBody }>,
    reply,
  ) => {
    if (!dependencies.completeLoginMfa) {
      throw HttpError.serviceUnavailable();
    }

    try {
      const result =
        await dependencies.completeLoginMfa.execute({
          challengeToken: request.body.challengeToken,
          code: request.body.code,
        });

      reply.header('Cache-Control', 'no-store');

      return reply.code(200).send({
        success: true,
        data: result,
      });
    } catch (error) {
      if (error instanceof InvalidAuthChallengeError) {
        throw HttpError.invalidChallenge();
      }

      throw error;
    }
  },
);



  /*
   * POST /api/v1/identity/mfa/totp/enrollment/verify
   *
   * Verifica el primer código TOTP.
   *
   * Si el código es correcto:
   * - Confirma el método.
   * - Cambia el estado del usuario.
   * - Registra auditoría.
   * - Consume el desafío.
   */
  app.post<{ Body: VerifyTotpEnrollmentBody }>(
    '/mfa/totp/enrollment/verify',
    {
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
        },
      },

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: [
            'challengeToken',
            'code',
          ],
          properties: {
            challengeToken: {
              type: 'string',
              minLength: 43,
              maxLength: 43,
              pattern: '^[A-Za-z0-9_-]{43}$',
            },
            code: {
              type: 'string',
              minLength: 6,
              maxLength: 6,
              pattern: '^\\d{6}$',
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: VerifyTotpEnrollmentBody }>,
      reply,
    ) => {
      if (!dependencies.verifyTotpEnrollment) {
        throw HttpError.serviceUnavailable();
      }

      try {
        const result =
          await dependencies.verifyTotpEnrollment.execute({
            challengeToken: request.body.challengeToken,
            code: request.body.code,
          });

        return reply.code(200).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidAuthChallengeError) {
          throw HttpError.invalidChallenge();
        }

        if (error instanceof MfaEnrollmentNotAllowedError) {
          throw HttpError.invalidChallenge();
        }

        throw error;
      }
    },
  );


  /*
 * POST /api/v1/identity/session/refresh
 *
 * Cliente web.
 *
 * El refresh token se recibe exclusivamente desde la cookie.
 * El cliente no puede enviar el token mediante el body.
 */
app.post(
  '/session/refresh',
  {
    config: {
      rateLimit: {
        max: 10,
        timeWindow: '1 minute',
      },
    },
  },
  async (request, reply) => {
    if (!dependencies.refreshSession) {
      throw HttpError.serviceUnavailable();
    }

    /*
     * La cookie se utiliza para autenticación automática
     * del navegador. Por ello exigimos un Origin permitido.
     */
    const origin = request.headers.origin;

    const allowedOrigins =
      (dependencies as IdentityHttpDependencies & {
        webAllowedOrigins?: readonly string[];
      }).webAllowedOrigins ?? [];

    if (
      typeof origin !== 'string' ||
      !allowedOrigins.includes(origin)
    ) {
      throw HttpError.unauthorized();
    }

    if (
      request.headers['sec-fetch-site'] === 'cross-site'
    ) {
      throw HttpError.unauthorized();
    }

    const cookieHeader = request.headers.cookie ?? '';

    const cookieValues = cookieHeader
      .split(';')
      .map((value) => value.trim())
      .filter((value) =>
        value.startsWith('hortigen_refresh='),
      );

    /*
     * Se rechazan cookies ausentes o duplicadas.
     */
    if (cookieValues.length !== 1) {
      throw HttpError.unauthorized();
    }

    const refreshToken =
      cookieValues[0]?.slice(
        'hortigen_refresh='.length,
      );

    if (
      !refreshToken ||
      !/^[A-Za-z0-9_-]{43}$/.test(refreshToken)
    ) {
      throw HttpError.unauthorized();
    }

    try {
      const result =
        await dependencies.refreshSession.execute({
          refreshToken,
        });

      const maxAge = Math.max(
        0,
        Math.floor(
          (
            result.refreshTokenExpiresAtUtc.getTime() -
            Date.now()
          ) / 1000,
        ),
      );

      reply.header(
        'Set-Cookie',
        [
          `hortigen_refresh=${result.refreshToken}`,
          'Path=/api/v1/identity/session/refresh',
          'HttpOnly',
          'Secure',
          'SameSite=Strict',
          `Max-Age=${maxAge}`,
          `Expires=${result.refreshTokenExpiresAtUtc.toUTCString()}`,
        ].join('; '),
      );

      reply.header('Cache-Control', 'no-store');
      reply.header('Pragma', 'no-cache');

      return reply.code(200).send({
        success: true,
        data: {
          userId: result.userId,
          sessionId: result.sessionId,
          accessToken: result.accessToken,
          accessTokenExpiresAtUtc:
            result.accessTokenExpiresAtUtc,
          refreshTokenExpiresAtUtc:
            result.refreshTokenExpiresAtUtc,
        },
      });
    } catch (error) {
      if (error instanceof InvalidRefreshTokenError) {
        throw HttpError.unauthorized();
      }

      throw error;
    }
  },
);


  /*
 * POST /api/v1/identity/session/refresh/mobile
 *
 * Cliente móvil.
 *
 * El refresh token debe almacenarse en Keychain
 * o Android Keystore, nunca en almacenamiento plano.
 */
app.post<{ Body: RefreshSessionBody }>(
  '/session/refresh/mobile',
  {
    config: {
      rateLimit: {
        max: 10,
        timeWindow: '1 minute',
      },
    },

    schema: {
      body: {
        type: 'object',
        additionalProperties: false,
        required: ['refreshToken'],
        properties: {
          refreshToken: {
            type: 'string',
            minLength: 43,
            maxLength: 43,
            pattern: '^[A-Za-z0-9_-]{43}$',
          },
        },
      },
    },
  },
  async (request, reply) => {
    if (!dependencies.refreshSession) {
      throw HttpError.serviceUnavailable();
    }

    try {
      const result =
        await dependencies.refreshSession.execute({
          refreshToken: request.body.refreshToken,
        });

      reply.header('Cache-Control', 'no-store');
      reply.header('Pragma', 'no-cache');

      return reply.code(200).send({
        success: true,
        data: result,
      });
    } catch (error) {
      if (error instanceof InvalidRefreshTokenError) {
        throw HttpError.unauthorized();
      }

      throw error;
    }
  },
);


  /*
   * POST /api/v1/identity/users
   *
   * Creación de usuarios protegida por JWT
   * y permiso users.create.
   */
  app.post<{ Body: CreateUserBody }>(
    '/users',
    {
      preHandler: [
        app.security.authenticate,
        app.security.requirePermissions('users.create'),
      ],

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: [
            'email',
            'displayName',
            'temporaryPassword',
          ],
          properties: {
            email: {
              type: 'string',
              minLength: 5,
              maxLength: 320,
              pattern: '^\\S+@\\S+\\.\\S+$',
            },
            displayName: {
              type: 'string',
              minLength: 2,
              maxLength: 160,
            },
            temporaryPassword: {
              type: 'string',
              minLength: 12,
              maxLength: 1024,
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: CreateUserBody }>,
      reply,
    ) => {
      const principal = request.auth;

      if (!principal) {
        throw HttpError.unauthorized();
      }

      try {
        const result = await dependencies.createUser.execute({
          actorUserId: principal.subject,
          email: request.body.email,
          displayName: request.body.displayName,
          temporaryPassword: request.body.temporaryPassword,
        });

        return reply.code(201).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidUserDataError) {
          throw HttpError.badRequest();
        }

        if (error instanceof EmailAlreadyExistsError) {
          throw HttpError.conflict();
        }

        if (error instanceof UserNotEligibleToCreateUsersError) {
          throw HttpError.forbidden();
        }

        throw error;
      }
    },
  );
}
