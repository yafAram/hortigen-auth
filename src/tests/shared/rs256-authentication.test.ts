
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';

import {
  exportSPKI,
  generateKeyPair,
  SignJWT,
} from 'jose';

import { randomUUID } from 'node:crypto';

import type {
  UserSessionRepositoryPort,
} from '../../modules/identity/application/ports/user-session.repository.port.js';

import type { AppConfig } from '../../app/config/environment.js';
import { createApp } from '../../app/composition-root/create-app.js';

const ISSUER = 'https://auth.hortigen.local';
const AUDIENCE = 'hortigen-api';

let app: Awaited<ReturnType<typeof createApp>>;
let privateKey: CryptoKey;

async function createAccessToken(
  permissions: readonly string[],
): Promise<string> {
  return new SignJWT({
    sid: 'test-session-001',
    roles: ['admin'],
    permissions: [...permissions],
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
    .setIssuer('hortigen-auth')
    .setAudience('hortigen-api')
    .setSubject('test-user-001')
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(privateKey);
}

describe('RS256 Authentication Guards', () => {
  before(async () => {
    const keyPair = await generateKeyPair('RS256', {
      modulusLength: 2048,
    });

    privateKey = keyPair.privateKey;

    const publicKey = await exportSPKI(keyPair.publicKey);

    const config: AppConfig = {
      appName: 'hortigen-auth-tests',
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
        password: 'test',
        encrypt: true,
        trustServerCertificate: false,
        poolMax: 2,
        poolMin: 0,
        connectionTimeoutMs: 1000,
        requestTimeoutMs: 1000,
      },

      openBao: {
  enabled: false,
  address: "https://localhost:8200",
  tokenFile: ".secrets/openbao-token",
  keyName: "hortigen-mfa",
  timeoutMs: 5000,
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


      
        rateLimit: {
      redisUrl: '',
      trustedProxyIps: [],
    },
    };

    const sessionRepository: UserSessionRepositoryPort = {
  create: async () => undefined,

  isActive: async (
    sessionId: string,
    userId: string,
  ): Promise<boolean> => {
    return (
      sessionId === 'test-session-001' &&
      userId === 'test-user-001'
    );
  },
};

app = await createApp({
  config,
  sessionRepository,
  database: {
    ping: async () => true,
    close: async () => undefined,
  },
});

    app.get(
      '/__test/protected',
      {
        preHandler: [
          app.security.authenticate,
        ],
      },
      async (request) => ({
        authenticated: true,
        subject: request.auth?.subject,
      }),
    );

    app.get(
      '/__test/users',
      {
        preHandler: [
          app.security.authenticate,
          app.security.requirePermissions(
            'identity.users.read',
          ),
        ],
      },
      async () => ({
        result: 'authorized',
      }),
    );
  });

  after(async () => {
    await app.close();
  });

  test('Rechaza solicitudes sin token (401)', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/__test/protected',
    });

    assert.equal(response.statusCode, 401);
  });

  test('Acepta un token válido firmado con RS256', async () => {
    const token = await createAccessToken([
      'identity.users.read',
    ]);

    const response = await app.inject({
      method: 'GET',
      url: '/__test/protected',
      headers: {
        authorization: `Bearer ${token}`,
      },
    });

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      authenticated: true,
      subject: 'test-user-001',
    });
  });

  
test('Rechaza tokens modificados o con firma inválida', async () => {
  const token = await createAccessToken([
    'identity.users.read',
  ]);

  const [header, payload, signature] = token.split('.');

  assert.ok(header);
  assert.ok(payload);
  assert.ok(signature);

  // Alteramos el primer carácter de la firma.
  // Esto modifica los bytes representados por Base64URL.
  const modifiedSignature =
    `${signature[0] === 'A' ? 'B' : 'A'}${signature.slice(1)}`;

  const modifiedToken =
    `${header}.${payload}.${modifiedSignature}`;

  assert.notEqual(modifiedToken, token);

  const response = await app.inject({
    method: 'GET',
    url: '/__test/protected',
    headers: {
      authorization: `Bearer ${modifiedToken}`,
    },
  });

  assert.equal(response.statusCode, 401);
});


test('Rechaza un token expirado', async () => {
  const token = await new SignJWT({
    sid: 'test-session-001',
    roles: ['admin'],
    permissions: ['users:read'],
  })
    .setProtectedHeader({
      alg: 'RS256',
      typ: 'JWT',
    })
    .setIssuer('hortigen-auth')
    .setAudience('hortigen-api')
    .setSubject('test-user-001')
    .setJti(randomUUID())
    .setIssuedAt()
    .setExpirationTime('1s')
    .sign(privateKey);

  test('Rechaza el acceso cuando falta el permiso requerido (403)', async () => {
    const token = await createAccessToken([
      'identity.users.write',
    ]);

    const response = await app.inject({
      method: 'GET',
      url: '/__test/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
    });

    assert.equal(response.statusCode, 403);
  });

  test('Permite el acceso cuando existe el permiso requerido', async () => {
    const token = await createAccessToken([
      'identity.users.read',
    ]);

    const response = await app.inject({
      method: 'GET',
      url: '/__test/users',
      headers: {
        authorization: `Bearer ${token}`,
      },
    });

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      result: 'authorized',
    });
  });
});

})


