import test from 'node:test';
import assert from 'node:assert/strict';
import type { AppConfig } from '../app/config/environment.js';
import { createApp } from '../app/composition-root/create-app.js';


const testConfig: AppConfig = {
  appName: 'hortigen-test',
  nodeEnv: 'test',
  host: '127.0.0.1',
  port: 3000,
  logLevel: 'silent',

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
  address: "https://localhost:8200",
  tokenFile: ".secrets/openbao-token",
  keyName: "hortigen-mfa",
  timeoutMs: 5000,
 },

  database: {
    enabled: false,
    server: 'localhost',
    port: 1433,
    name: 'HORTIGEN',
    user: 'sa',
    password: '',
    encrypt: true,
    trustServerCertificate: false,
    poolMax: 10,
    poolMin: 0,
    connectionTimeoutMs: 15000,
    requestTimeoutMs: 15000,
  },
};


test('GET /health/live responde 200 y estado ok', async (t) => {
  const app = await createApp({ config: testConfig });
  t.after(async () => app.close());

  const response = await app.inject({ method: 'GET', url: '/health/live' });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    status: 'ok',
    service: 'hortigen-auth'
  });
});

test('GET /health/ready responde ready cuando SQL está deshabilitado', async (t) => {
  const app = await createApp({ config: testConfig });
  t.after(async () => app.close());

  const response = await app.inject({ method: 'GET', url: '/health/ready' });
  assert.equal(response.statusCode, 200);
  assert.deepEqual(response.json(), {
    status: 'ready',
    dependencies: { database: 'disabled' }
  });
});

test('GET /health/ready responde 503 si SQL está habilitado pero no disponible', async (t) => {
  const config: AppConfig = {
    ...testConfig,
    database: { ...testConfig.database, enabled: true }
  };

  const database = {
    ping: async () => false,
    close: async () => undefined
  };

  const app = await createApp({
    config,
    database
  });
  t.after(async () => app.close());

  const response = await app.inject({ method: 'GET', url: '/health/ready' });
  assert.equal(response.statusCode, 503);
  assert.equal(response.json().status, 'not_ready');
});
