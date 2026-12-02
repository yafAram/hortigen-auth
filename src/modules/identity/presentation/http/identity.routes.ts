
import type {
  FastifyInstance,
  FastifyRequest,
} from 'fastify';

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
  HttpError,
} from '../../../../shared/presentation/http/http-error.js';

/**
 * Contrato HTTP para creación de usuarios.
 */
interface CreateUserBody {
  email: string;
  displayName: string;
  temporaryPassword: string;
}

/**
 * Contrato HTTP para autenticación inicial.
 */
interface LoginBody {
  email: string;
  password: string;
}

/**
 * Registra las rutas HTTP del módulo Identity.
 *
 * Las rutas únicamente traducen solicitudes HTTP
 * a llamadas de casos de uso.
 *
 * Las reglas de negocio permanecen en Application.
 */
export async function registerIdentityRoutes(
  app: FastifyInstance,
  dependencies: IdentityHttpDependencies,
): Promise<void> {

  /*
   * POST /api/v1/identity/login
   *
   * Autenticación inicial mediante correo y contraseña.
   *
   * No emite JWT. Devuelve un desafío temporal
   * que debe completarse mediante el siguiente factor.
   */
  app.post<{ Body: LoginBody }>(
    '/login',
    {
      /*
       * Límite específico de autenticación.
       *
       * El plugin utiliza Redis cuando está configurado.
       * La clave predeterminada se basa en la IP del cliente.
       */
      config: {
        rateLimit: {
          max: 5,
          timeWindow: '1 minute',
        },
      },

      /*
       * Contrato estricto de entrada.
       */
      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: [
            'email',
            'password',
          ],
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

        /*
         * El desafío se devuelve una sola vez.
         * En SQL Server únicamente se conserva su hash.
         */
        return reply.code(200).send({
          success: true,
          data: result,
        });
      } catch (error) {
        /*
         * Se utiliza una respuesta idéntica para:
         * - Usuario inexistente.
         * - Contraseña incorrecta.
         * - Cuenta bloqueada.
         * - Cuenta suspendida o deshabilitada.
         *
         * No exponemos información sobre el estado
         * o la existencia de una cuenta.
         */
        if (error instanceof InvalidLoginError) {
          throw HttpError.invalidCredentials();
        }

        /*
         * Los errores inesperados se propagan
         * al manejador HTTP centralizado.
         */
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
