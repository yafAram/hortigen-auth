
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import {
  after,
  before,
  describe,
  test,
} from 'node:test';

import {
  exportSPKI,
  generateKeyPair,
  SignJWT,
} from 'jose';

import type { AppConfig } from '../../app/config/environment.js';
import type { IdentityHttpDependencies } from '../../app/composition-root/create-identity-http-dependencies.js';
import type { CreateUserUseCase } from '../../modules/identity/application/use-cases/create-user.use-case.js';

import { createApp } from '../../app/composition-root/create-app.js';

const ISSUER = 'https://auth.hortigen.local';
const AUDIENCE = 'hortigen-api';

const ACTOR_ID = '11111111-1111-4111-8111-111111111111';

let app: Awaited<ReturnType<typeof createApp>>;
let privateKey: CryptoKey;

let calls = 0;
let failNextExecution = false;

const actorIds: string[] = [];

const fakeCreateUser = {
  execute: async (input: {
    actorUserId: string;
    email: string;
    displayName: string;
    temporaryPassword: string;
  }) => {
    calls += 1;
    actorIds.push(input.actorUserId);

    if (failNextExecution) {
      failNextExecution = false;
      throw new Error('INTERNAL_DATABASE_SECRET_SENTINEL');
    }

    return {
      userId: randomUUID(),
      email: input.email,
      displayName: input.displayName,
      status: 'MFA_ENROLLMENT_REQUIRED',
      managerUserId: input.actorUserId,
    };
  },
} as unknown as CreateUserUseCase;

/**
 * Genera JWT válidos para las pruebas HTTP.
 *
 * El permiso predeterminado es users.create porque es el
 * permiso requerido por el endpoint de creación de usuarios.
 */
async function createToken(
  permissions: readonly string[] = ['users.create'],
  subject: string = ACTOR_ID,
): Promise<string> {
  return new SignJWT({
    sid: 'test-session-001',
    roles: ['admin'],
    permissions: [...permissions],
  })
    .setProtectedHeader({
      alg: 'RS256',
      kid: 'test-key',
    })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(subject)
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(privateKey);
}

function validPayload(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    email: 'operator@hortigen.local',
    displayName: 'Operator Test',
    temporaryPassword: 'Temporary-Password-2026!',
    ...overrides,
  };
}

describe('HORTIGEN | Create User HTTP Security', () => {
  before(async () => {
    calls = 0;
    failNextExecution = false;
    actorIds.length = 0;

    const keyPair = await generateKeyPair('RS256', {
      modulusLength: 2048,
    });

    privateKey = keyPair.privateKey;

    const publicKey = await exportSPKI(keyPair.publicKey);

    const config: AppConfig = {
      appName: 'hortigen-auth-security-tests',
      nodeEnv: 'test',
      host: '127.0.0.1',
      port: 3000,
      logLevel: 'silent',

      database: {
        enabled: false,
        server: 'localhost',
        port: 1433,
        name: 'HORTIGEN',
        user: 'test',
        password: 'not-a-real-secret',
        encrypt: true,
        trustServerCertificate: false,
        poolMax: 2,
        poolMin: 0,
        connectionTimeoutMs: 1000,
        requestTimeoutMs: 1000,
      },

      openBao: {
        enabled: false,
        address: 'https://localhost:8200',
        tokenFile: '.secrets/openbao-token',
        keyName: 'hortigen-mfa',
        timeoutMs: 5000,
      },

      rateLimit: {
        redisUrl: '',
        trustedProxyIps: [],
      },

      jwt: {
        issuer: ISSUER,
        audience: AUDIENCE,
        publicKey,
        privateKey: '',
        accessTokenTtlSeconds: 300,
        sessionTtlDays: 30,
        refreshTokenTtlDays: 30,
      },
    };

    const identity: IdentityHttpDependencies = {
      createUser: fakeCreateUser,

      login: {
        execute: async () => {
          throw new Error(
            'No se esperaba una llamada al caso de uso Login.',
          );
        },
      } as unknown as IdentityHttpDependencies['login'],

      changePassword:
        null as unknown as IdentityHttpDependencies['changePassword'],

      mfaSecretProtector: null,
      startTotpEnrollment: null,
      verifyTotpEnrollment: null,
      completeLoginMfa: null,
      refreshSession: null,
      logoutSession: null,
webAllowedOrigins: [],

      sessions: {
        create: async () => undefined,

        isActive: async (
          sessionId: string,
          userId: string,
        ): Promise<boolean> => {
          return (
            sessionId === 'test-session-001' &&
            userId === ACTOR_ID
          );
        },
      } as IdentityHttpDependencies['sessions'],
    close: () => undefined,
    };
    
    app = await createApp({
      config,
      identity,
      database: {
        ping: async () => true,
        close: async () => undefined,
      },
    });
  });

  after(async () => {
    await app.close();
  });

  test('01. Rechaza solicitudes sin autenticación', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      payload: validPayload(),
    });

    assert.equal(response.statusCode, 401);
  });

  test('02. Rechaza un JWT sin el permiso users.create', async () => {
    const token = await createToken(['users.read']);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload(),
    });

    assert.equal(response.statusCode, 403);
  });

  test('03. Rechaza un token modificado', async () => {
    const token = await createToken();

    const parts = token.split('.');
    assert.equal(parts.length, 3);

    const header = parts[0]!;
    const payload = parts[1]!;
    const signature = parts[2]!;

    const modifiedSignature =
      `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;

    const modifiedToken =
      `${header}.${payload}.${modifiedSignature}`;

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${modifiedToken}`,
      },
      payload: validPayload(),
    });

    assert.equal(response.statusCode, 401);
  });

  test('04. Permite crear usuario con JWT y permiso válido', async () => {
    const token = await createToken();

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload(),
    });

    assert.equal(response.statusCode, 201);
    assert.equal(response.json().success, true);
    assert.equal(
      response.json().data.status,
      'MFA_ENROLLMENT_REQUIRED',
    );

    assert.equal(actorIds.at(-1), ACTOR_ID);
  });

  test('05. No permite asignación masiva de roles o permisos', async () => {
    const token = await createToken();
    const previousCalls = calls;

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        role: 'ROOT_ADMIN',
        permissions: ['*'],
        isAdmin: true,
        managerUserId: '22222222-2222-4222-8222-222222222222',
      }),
    });

    assert.equal(response.statusCode, 400);
    assert.equal(calls, previousCalls);
  });

  test('06. El actor no puede ser reemplazado desde el body', async () => {
    const token = await createToken();
    const previousCalls = calls;

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        actorUserId: '22222222-2222-4222-8222-222222222222',
      }),
    });

    assert.equal(response.statusCode, 400);
    assert.equal(calls, previousCalls);
  });

  test('07. Rechaza correo inválido', async () => {
    const token = await createToken();

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        email: 'correo-no-valido',
      }),
    });

    assert.equal(response.statusCode, 400);
  });

  test('08. Rechaza contraseña inferior al mínimo', async () => {
    const token = await createToken();

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        temporaryPassword: '12345678901',
      }),
    });

    assert.equal(response.statusCode, 400);
  });

  test('09. Rechaza propiedades adicionales y tipos incorrectos', async () => {
    const token = await createToken();

    const invalidPayloads: unknown[] = [
      validPayload({ unexpected: true }),
      validPayload({ email: 123 }),
      validPayload({ displayName: '' }),
      validPayload({ displayName: 'A'.repeat(161) }),
      validPayload({ temporaryPassword: 'A'.repeat(1025) }),
      { email: 'operator@hortigen.local' },
      null,
      [],
    ];

    for (const invalidPayload of invalidPayloads) {
      const response = await app.inject({
        method: 'POST',
        url: '/api/v1/identity/users',
        headers: {
          authorization: `Bearer ${token}`,
          'content-type': 'application/json',
        },
        payload: JSON.stringify(invalidPayload) ?? 'null',
      });

      assert.equal(
        response.statusCode,
        400,
        `El payload inválido debería rechazarse: ${JSON.stringify(invalidPayload)}`,
      );
    }
  });

  test('10. Rechaza JSON malformado', async () => {
    const token = await createToken();

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      payload: '{"email":',
    });

    assert.equal(response.statusCode, 400);
    assert.ok(!response.body.includes('SyntaxError'));
  });

  test('11. Rechaza cuerpos que superan el límite HTTP', async () => {
    const token = await createToken();

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        displayName: 'A'.repeat(20_000),
      }),
    });

    assert.equal(response.statusCode, 413);
    assert.ok(!response.body.includes('stack'));
  });

  test('12. Rechaza SQL Injection y comprueba el tratamiento de contenido HTML', async () => {
    const token = await createToken();
    const previousCalls = calls;

    const sqlInjectionPayload = validPayload({
      email: "' OR 1=1; DROP TABLE identity.Users;--",
    });

    const sqlInjectionResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      payload: JSON.stringify(sqlInjectionPayload),
    });

    assert.equal(sqlInjectionResponse.statusCode, 400);

    assert.equal(
      calls,
      previousCalls,
      'El caso de uso no debe ejecutarse con un correo inválido.',
    );

    const xssPayload = validPayload({
      displayName: '<script>alert("HORTIGEN")</script>',
    });

    const xssResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
      },
      payload: JSON.stringify(xssPayload),
    });

    assert.equal(xssResponse.statusCode, 201);

    assert.match(
      xssResponse.headers['content-type'] ?? '',
      /application\/json/,
    );

    assert.equal(calls, previousCalls + 1);
  });

  test('13. Un error interno no revela secretos y el servidor sigue disponible', async () => {
    const token = await createToken();

    failNextExecution = true;

    const failedResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        email: 'failure@hortigen.local',
      }),
    });

    assert.equal(failedResponse.statusCode, 500);
    assert.ok(
      !failedResponse.body.includes(
        'INTERNAL_DATABASE_SECRET_SENTINEL',
      ),
    );

    const recoveryResponse = await app.inject({
      method: 'POST',
      url: '/api/v1/identity/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
      payload: validPayload({
        email: 'recovery@hortigen.local',
      }),
    });

    assert.equal(recoveryResponse.statusCode, 201);
  });

  test('14. Prueba de carga HTTP: 150 solicitudes concurrentes', async () => {
    const token = await createToken();
    const total = 150;

    const start = performance.now();

    const responses = await Promise.all(
      Array.from({ length: total }, (_, index) =>
        app.inject({
          method: 'POST',
          url: '/api/v1/identity/users',
          headers: {
            authorization: `Bearer ${token}`,
          },
          payload: validPayload({
            email: `http-load-${index}@hortigen.local`,
            displayName: `HTTP Load ${index}`,
          }),
        }),
      ),
    );

    const durationMs = performance.now() - start;

    const successCount = responses.filter(
      (response) => response.statusCode === 201,
    ).length;

    assert.equal(successCount, total);

    console.log(
      `[LOAD] ${total} solicitudes completadas en ${durationMs.toFixed(2)} ms`,
    );
  });
});
