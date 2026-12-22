
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import type { AppConfig } from '../../app/config/environment.js';

import type {
  IdentityHttpDependencies,
} from '../../app/composition-root/create-identity-http-dependencies.js';

import type {
  LoginInput,
  LoginOutput,
} from '../../modules/identity/application/use-cases/login.use-case.js';

import {
  InvalidLoginError,
} from '../../modules/identity/application/use-cases/login.use-case.js';

import {
  createApp,
} from '../../app/composition-root/create-app.js';

type LoginExecutor = (
  input: LoginInput,
) => Promise<LoginOutput>;

/**
 * Configuración aislada para las pruebas HTTP.
 */
function createTestConfig(): AppConfig {
  return {
    appName: 'hortigen-auth-login-tests',
    nodeEnv: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',

    database: {
      enabled: false,
      server: '127.0.0.1',
      port: 1433,
      name: 'HORTIGEN',
      user: 'hortigen_test_user',
      password: 'test-only-password',
      encrypt: true,
      trustServerCertificate: false,
      poolMax: 2,
      poolMin: 0,
      connectionTimeoutMs: 1000,
      requestTimeoutMs: 1000,
    },

    jwt: {
      issuer: 'https://auth.hortigen.local',
      audience: 'hortigen-api',
      publicKey: '',
      privateKey: '',
      accessTokenTtlSeconds: 300,
      sessionTtlDays: 30,
      refreshTokenTtlDays: 30,
    },

    rateLimit: {
      redisUrl: '',
      trustedProxyIps: [],
    },

    openBao: {
      enabled: false,
      address: 'https://localhost:8200',
      tokenFile: '.secrets/openbao-token',
      keyName: 'hortigen-mfa',
      timeoutMs: 5000,
    },
  };
}

/**
 * Construye una aplicación HTTP aislada.
 *
 * Las dependencias del caso de uso se simulan porque
 * aquí se prueban las responsabilidades de Presentation.
 */
async function createHarness(
  loginExecutor: LoginExecutor,
) {
  const identity = {
    createUser: {
      execute: async () => {
        throw new Error(
          'No se esperaba una llamada a createUser.',
        );
      },
    },

    login: {
      execute: loginExecutor,
    },

    verifyTotpEnrollment: null,
    mfaSecretProtector: null,
    startTotpEnrollment: null,
    close: () => undefined,
  } as unknown as IdentityHttpDependencies;

  const app = await createApp({
    config: createTestConfig(),

    database: {
      ping: async () => true,
      close: async () => undefined,
    },

    identity,
  });

  return app;
}

/**
 * Simula una respuesta satisfactoria del login.
 */
function createSuccessfulLogin(): LoginOutput {
  return {
    challengeId: '00000000-0000-4000-8000-000000000001',
    challengeType: 'LOGIN_MFA',
    challengeToken: 'A'.repeat(43),
    expiresAtUtc: new Date(
      Date.now() + 5 * 60 * 1000,
    ),
  };
}

describe('HORTIGEN AUTH | Login HTTP', () => {

  test(
    '01. Permite iniciar sesión y devuelve un desafío temporal',
    async () => {
      const app = await createHarness(
        async () => createSuccessfulLogin(),
      );

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/login',
          payload: {
            email: 'operator@hortigen.local',
            password: 'Correct-Password-2026!',
          },
        });

        assert.equal(response.statusCode, 200);

        const body = response.json();

        assert.equal(body.success, true);

        assert.equal(
          body.data.challengeType,
          'LOGIN_MFA',
        );

        assert.equal(
          body.data.challengeToken,
          'A'.repeat(43),
        );

        assert.ok(body.data.challengeId);
        assert.ok(body.data.expiresAtUtc);
      } finally {
        await app.close();
      }
    },
  );

  test(
    '02. Devuelve una respuesta genérica ante credenciales incorrectas',
    async () => {
      const app = await createHarness(
        async () => {
          throw new InvalidLoginError();
        },
      );

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/login',
          payload: {
            email: 'operator@hortigen.local',
            password: 'Incorrect-Password-2026!',
          },
        });

        assert.equal(response.statusCode, 401);

        assert.equal(
          response.json().message,
          'Correo o contraseña no válidos.',
        );

        assert.ok(
          !response.body.includes(
            'Incorrect-Password-2026!',
          ),
        );

        assert.ok(
          !response.body.includes(
            'operator@hortigen.local',
          ),
        );
      } finally {
        await app.close();
      }
    },
  );

  test(
    '03. Rechaza propiedades adicionales en el body',
    async () => {
      const app = await createHarness(
        async () => createSuccessfulLogin(),
      );

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/login',
          payload: {
            email: 'operator@hortigen.local',
            password: 'Correct-Password-2026!',
            role: 'ROOT_ADMIN',
            isAdmin: true,
          },
        });

        assert.equal(response.statusCode, 400);

        assert.equal(
          response.json().message,
          'La solicitud no es válida.',
        );
      } finally {
        await app.close();
      }
    },
  );

  test(
    '04. Rechaza solicitudes sin correo o contraseña',
    async () => {
      const app = await createHarness(
        async () => createSuccessfulLogin(),
      );

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/login',
          payload: {
            email: 'operator@hortigen.local',
          },
        });

        assert.equal(response.statusCode, 400);

        assert.equal(
          response.json().message,
          'La solicitud no es válida.',
        );
      } finally {
        await app.close();
      }
    },
  );

  test(
    '05. Limita el endpoint a cinco solicitudes por minuto e IP',
    async () => {
      let loginCalls = 0;

      const app = await createHarness(
        async () => {
          loginCalls += 1;
          return createSuccessfulLogin();
        },
      );

      try {
        const payload = {
          email: 'operator@hortigen.local',
          password: 'Correct-Password-2026!',
        };

        const responses = [];

        for (let index = 0; index < 6; index += 1) {
          const response = await app.inject({
            method: 'POST',
            url: '/api/v1/identity/login',
            payload,
          });

          responses.push(response);
        }

        assert.deepEqual(
          responses
            .slice(0, 5)
            .map((response) => response.statusCode),
          [200, 200, 200, 200, 200],
        );

        assert.equal(
          responses[5]?.statusCode,
          429,
        );

                const rateLimitBody = responses[5]?.json();

        assert.equal(
          rateLimitBody?.error,
          'Too Many Requests',
          'Debe devolver el tipo de error esperado.',
        );

        assert.equal(
          rateLimitBody?.message,
          'Demasiadas solicitudes. Inténtalo más tarde.',
          'Debe devolver un mensaje específico y seguro.',
        );

        assert.equal(
          rateLimitBody?.statusCode,
          429,
          'El cuerpo debe coincidir con el estado HTTP.',
        );

        assert.equal(
          typeof rateLimitBody?.requestId,
          'string',
          'La respuesta debe incluir un identificador de seguimiento.',
        );

        assert.ok(
          rateLimitBody.requestId.length > 0,
          'El identificador de seguimiento no debe estar vacío.',
        );

        assert.equal(
          loginCalls,
          5,
          'La sexta solicitud no debe llegar al caso de uso.',
        );
      } finally {
        await app.close();
      }
    },
  );
});
