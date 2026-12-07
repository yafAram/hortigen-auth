import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import type { AppConfig } from '../../app/config/environment.js';

import type { IdentityHttpDependencies } from '../../app/composition-root/create-identity-http-dependencies.js';

import type {
  ChangePasswordInput,
  ChangePasswordOutput,
} from '../../modules/identity/application/use-cases/change-password.use-case.js';

import {
  InvalidAuthChallengeError,
  InvalidNewPasswordError,
} from '../../modules/identity/domain/auth-challenge.errors.js';

import { createApp } from '../../app/composition-root/create-app.js';

type ChangePasswordExecutor = (
  input: ChangePasswordInput,
) => Promise<ChangePasswordOutput>;

const VALID_TOKEN = 'A'.repeat(43);
const VALID_PASSWORD = 'Brand-New-Passphrase-2026!';

function createTestConfig(): AppConfig {
  return {
    appName: 'hortigen-auth-password-change-tests',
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

async function createHarness(executor: ChangePasswordExecutor) {
  const identity = {
    createUser: {
      execute: async () => {
        throw new Error('No se esperaba createUser.');
      },
    },

    login: {
      execute: async () => {
        throw new Error('No se esperaba login.');
      },
    },

    changePassword: { execute: executor },

    verifyTotpEnrollment: null,
    mfaSecretProtector: null,
    startTotpEnrollment: null,
    close: () => undefined,
  } as unknown as IdentityHttpDependencies;

  return createApp({
    config: createTestConfig(),
    database: {
      ping: async () => true,
      close: async () => undefined,
    },
    identity,
  });
}

const successOutput = (): ChangePasswordOutput => ({
  nextChallenge: {
    challengeId: '00000000-0000-4000-8000-000000000002',
    challengeType: 'MFA_ENROLLMENT',
    challengeToken: 'B'.repeat(43),
    expiresAtUtc: new Date(Date.now() + 5 * 60 * 1000),
  },
});

describe('HORTIGEN AUTH | POST /api/v1/identity/password/change', () => {
  test('01. Devuelve 200 con el siguiente desafío y sin JWT', async () => {
    const app = await createHarness(async () => successOutput());

    try {
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/identity/password/change',
        payload: {
          challengeToken: VALID_TOKEN,
          newPassword: VALID_PASSWORD,
        },
      });

      assert.equal(response.statusCode, 200);

      const body = response.json();

      assert.equal(body.success, true);
      assert.equal(body.data.nextChallenge.challengeType, 'MFA_ENROLLMENT');
      assert.equal(JSON.stringify(body).includes('accessToken'), false);
    } finally {
      await app.close();
    }
  });

  test('02. Traduce InvalidAuthChallengeError a un 401 uniforme', async () => {
    const reasons = ['NOT_FOUND', 'EXPIRED', 'ALREADY_CONSUMED', 'WRONG_TYPE'] as const;

    const messages = new Set<string>();

    for (const reason of reasons) {
      const app = await createHarness(async () => {
        throw new InvalidAuthChallengeError(reason);
      });

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/password/change',
          payload: {
            challengeToken: VALID_TOKEN,
            newPassword: VALID_PASSWORD,
          },
        });

        assert.equal(response.statusCode, 401);

        messages.add(response.json().message);
        assert.equal(response.body.includes(reason), false);
      } finally {
        await app.close();
      }
    }

    // La respuesta no permite distinguir el motivo del rechazo.
    assert.equal(messages.size, 1);
  });

  test('03. Traduce la política de contraseñas a un 400 con mensaje del catálogo', async () => {
    const app = await createHarness(async () => {
      throw new InvalidNewPasswordError('PASSWORD_REUSED');
    });

    try {
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/identity/password/change',
        payload: {
          challengeToken: VALID_TOKEN,
          newPassword: VALID_PASSWORD,
        },
      });

      assert.equal(response.statusCode, 400);
      assert.match(response.json().message, /distinta de la contraseña actual/);
    } finally {
      await app.close();
    }
  });

  
  test('04. Rechaza cuerpos inválidos antes de llegar al caso de uso', async () => {
    let called = false;

    const invalidPayloads = [
      {},
      { challengeToken: VALID_TOKEN },
      { newPassword: VALID_PASSWORD },
      { challengeToken: 'corto', newPassword: VALID_PASSWORD },
      { challengeToken: `${'A'.repeat(42)}+`, newPassword: VALID_PASSWORD },
      { challengeToken: VALID_TOKEN, newPassword: 'corta' },
      { challengeToken: VALID_TOKEN, newPassword: 'a'.repeat(1025) },
      {
        challengeToken: VALID_TOKEN,
        newPassword: VALID_PASSWORD,
        role: 'ROOT_ADMIN',
      },
    ];

    for (const payload of invalidPayloads) {
      // Cada caso tiene su propio rate limiter aislado.
      const app = await createHarness(async () => {
        called = true;
        return successOutput();
      });

      try {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/password/change',
          payload,
        });

        assert.equal(
          response.statusCode,
          400,
          `Payload inválido: ${JSON.stringify(payload)}`,
        );
      } finally {
        await app.close();
      }
    }

    assert.equal(
      called,
      false,
      'El caso de uso no debe ejecutarse ante cuerpos inválidos.',
    );
  });


  test('05. Aplica un límite de 5 solicitudes por minuto', async () => {
    const app = await createHarness(async () => {
      throw new InvalidAuthChallengeError('NOT_FOUND');
    });

    try {
      const statuses: number[] = [];

      for (let i = 0; i < 7; i += 1) {
        const response = await app.inject({
          method: 'POST',
          url: '/api/v1/identity/password/change',
          payload: {
            challengeToken: VALID_TOKEN,
            newPassword: VALID_PASSWORD,
          },
        });

        statuses.push(response.statusCode);
      }

      assert.deepEqual(statuses.slice(0, 5), [401, 401, 401, 401, 401]);
      assert.equal(statuses[5], 429);
    } finally {
      await app.close();
    }
  });

  test('06. Propaga errores inesperados como 500 sin detalles internos', async () => {
    const app = await createHarness(async () => {
      throw new Error('detalle interno secreto');
    });

    try {
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/identity/password/change',
        payload: {
          challengeToken: VALID_TOKEN,
          newPassword: VALID_PASSWORD,
        },
      });

      assert.equal(response.statusCode, 500);
      assert.equal(response.body.includes('detalle interno secreto'), false);
    } finally {
      await app.close();
    }
  });
});
