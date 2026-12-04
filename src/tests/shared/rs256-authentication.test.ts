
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

import type {
  UserSessionRepositoryPort,
} from '../../modules/identity/application/ports/user-session.repository.port.js';

import type { AppConfig } from '../../app/config/environment.js';

import { createApp } from '../../app/composition-root/create-app.js';

const ISSUER = 'https://auth.hortigen.local';
const AUDIENCE = 'hortigen-api';

const TEST_SESSION_ID = 'test-session-001';
const TEST_USER_ID = 'test-user-001';

let app: Awaited<ReturnType<typeof createApp>>;
let privateKey: CryptoKey;

/**
 * Genera un JWT de acceso firmado con RS256.
 */
async function createAccessToken(
  permissions: readonly string[],
): Promise<string> {
  return new SignJWT({
    sid: TEST_SESSION_ID,
    roles: ['admin'],
    permissions: [...permissions],
  })
    .setProtectedHeader({
      alg: 'RS256',
      typ: 'JWT',
    })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(TEST_USER_ID)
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
        address: 'https://localhost:8200',
        tokenFile: '.secrets/openbao-token',
        keyName: 'hortigen-mfa',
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

    /**
     * Repositorio de sesiones simulado.
     * Solamente reconoce la sesión y usuario de esta prueba.
     */
    const sessionRepository: UserSessionRepositoryPort = {
      create: async () => undefined,

      isActive: async (
        sessionId: string,
        userId: string,
      ): Promise<boolean> => {
        return (
          sessionId === TEST_SESSION_ID &&
          userId === TEST_USER_ID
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

    /**
     * Endpoint protegido únicamente por autenticación.
     */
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

    /**
     * Endpoint protegido por autenticación y permiso.
     */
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
      subject: TEST_USER_ID,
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

    // Modifica la firma para simular un token manipulado.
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
    const now = Math.floor(Date.now() / 1000);

    /**
     * El token se emite con iat y exp en el pasado.
     * Así evitamos depender de una espera de tiempo
     * durante la ejecución de la prueba.
     */
    const token = await new SignJWT({
      sid: TEST_SESSION_ID,
      roles: ['admin'],
      permissions: ['identity.users.read'],
    })
      .setProtectedHeader({
        alg: 'RS256',
        typ: 'JWT',
      })
      .setIssuer(ISSUER)
      .setAudience(AUDIENCE)
      .setSubject(TEST_USER_ID)
      .setJti(randomUUID())
      .setIssuedAt(now - 120)
      .setExpirationTime(now - 60)
      .sign(privateKey);

    const response = await app.inject({
      method: 'GET',
      url: '/__test/protected',
      headers: {
        authorization: `Bearer ${token}`,
      },
    });

    assert.equal(response.statusCode, 401);
  });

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
