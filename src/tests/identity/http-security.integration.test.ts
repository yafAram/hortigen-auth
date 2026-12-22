
import assert from 'node:assert/strict';
import { describe, test, type TestContext } from 'node:test';
import type { AppConfig } from '../../app/config/environment.js';
import { createApp } from '../../app/composition-root/create-app.js';

type PingBehavior = 'connected' | 'unavailable' | 'throws';

interface HarnessOptions {
  readonly databaseEnabled?: boolean;
  readonly pingBehavior?: PingBehavior;
}

interface TestState {
  pingCalls: number;
  closeCalls: number;
}

interface InvalidPayloadCase {
  readonly name: string;
  readonly payload: Record<string, unknown>;
}

function createTestConfig(databaseEnabled: boolean): AppConfig {
  return {
    appName: 'hortigen-auth-tests',
    nodeEnv: 'test',
    host: '127.0.0.1',
    port: 3000,
    logLevel: 'silent',
    database: {
      enabled: databaseEnabled,
      server: '127.0.0.1',
      port: 1433,
      name: 'HORTIGEN',
      user: 'hortigen_test_user',
      password: 'not-a-real-secret-used-only-by-tests',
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
  address: "https://localhost:8200",
  tokenFile: ".secrets/openbao-token",
  keyName: "hortigen-mfa",
  timeoutMs: 5000,
},

  };
}

/**
 * Construye la aplicación real con una dependencia de base de datos simulada.
 *
 * No abre conexiones SQL ni utiliza credenciales del .env.
 * Los endpoints /__test/* son sondas exclusivas del entorno de pruebas:
 * nunca se registran en createApp ni se despliegan en producción.
 */
async function createHarness(
  t: TestContext,
  options: HarnessOptions = {},
) {
  const databaseEnabled = options.databaseEnabled ?? true;
  const pingBehavior = options.pingBehavior ?? 'connected';

  const state: TestState = {
    pingCalls: 0,
    closeCalls: 0,
  };

  const app = await createApp({
    config: createTestConfig(databaseEnabled),
    database: {
      ping: async (): Promise<boolean> => {
        state.pingCalls += 1;

        if (pingBehavior === 'throws') {
          throw new Error('INTERNAL_DATABASE_DIAGNOSTIC_SENTINEL');
        }

        return pingBehavior === 'connected';
      },
      close: async (): Promise<void> => {
        state.closeCalls += 1;
      },
    },
  });

  // Sonda de parser JSON para comprobar JSON malformado.
  app.post('/__test/parser-probe', async () => ({
    accepted: true,
  }));

  // Sonda de validación con un esquema estricto.
  app.post<{ Body: { name: string } }>(
    '/__test/schema-probe',
    {
      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: ['name'],
          properties: {
            name: {
              type: 'string',
              minLength: 3,
              maxLength: 40,
            },
          },
        },
      },
    },
    async (request) => ({
      accepted: true,
      nameLength: request.body.name.length,
    }),
  );

  // Sonda para verificar que los errores inesperados no filtran detalles.
  app.get('/__test/internal-error', async () => {
    throw new Error('INTERNAL_SECRET_SENTINEL_DO_NOT_EXPOSE');
  });

  t.diagnostic(
    `[SETUP] Aplicación creada | DB enabled=${databaseEnabled} | ping behavior=${pingBehavior} | SQL real=no`,
  );

  t.after(async () => {
    await app.close();

    t.diagnostic(
      `[CLEANUP] Aplicación cerrada | database.close calls=${state.closeCalls}`,
    );
  });

  return { app, state };
}

function diagnostic(
  t: TestContext,
  message: string,
): void {
  t.diagnostic(`[HORTIGEN SECURITY] ${message}`);
}

describe('HORTIGEN Auth | Pruebas HTTP, validación y seguridad', () => {
  test('01. GET /health/live responde correctamente y no depende de SQL', async (t) => {
    const { app, state } = await createHarness(t, {
      databaseEnabled: true,
      pingBehavior: 'unavailable',
    });

    diagnostic(t, 'Solicitando endpoint de liveness.');

    const response = await app.inject({
      method: 'GET',
      url: '/health/live',
    });

    diagnostic(t, `Respuesta recibida: HTTP ${response.statusCode}.`);

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      status: 'ok',
      service: 'hortigen-auth',
    });

    assert.equal(
      state.pingCalls,
      0,
      'Liveness no debe consultar SQL.',
    );

    diagnostic(t, 'PASS: proceso vivo; no se consultó la base de datos.');
  });

  test('02. GET /health/ready devuelve ready cuando SQL responde', async (t) => {
    const { app, state } = await createHarness(t, {
      databaseEnabled: true,
      pingBehavior: 'connected',
    });

    diagnostic(t, 'Simulando una dependencia SQL disponible.');

    const response = await app.inject({
      method: 'GET',
      url: '/health/ready',
    });

    diagnostic(t, `Respuesta recibida: HTTP ${response.statusCode}.`);

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      status: 'ready',
      dependencies: {
        database: 'connected',
      },
    });

    assert.equal(state.pingCalls, 1);

    diagnostic(t, 'PASS: readiness confirmó la disponibilidad de SQL.');
  });

  test('03. GET /health/ready no consulta SQL cuando la base está deshabilitada', async (t) => {
    const { app, state } = await createHarness(t, {
      databaseEnabled: false,
      pingBehavior: 'throws',
    });

    diagnostic(t, 'Probando modo sin base de datos configurada.');

    const response = await app.inject({
      method: 'GET',
      url: '/health/ready',
    });

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      status: 'ready',
      dependencies: {
        database: 'disabled',
      },
    });

    assert.equal(state.pingCalls, 0);

    diagnostic(
      t,
      'PASS: SQL deshabilitado se informa explícitamente y no se invoca ping().',
    );
  });

  test('04. GET /health/ready devuelve 503 cuando SQL no está disponible', async (t) => {
    const { app, state } = await createHarness(t, {
      databaseEnabled: true,
      pingBehavior: 'unavailable',
    });

    diagnostic(t, 'Simulando SQL desconectado.');

    const response = await app.inject({
      method: 'GET',
      url: '/health/ready',
    });

    assert.equal(response.statusCode, 503);

    assert.deepEqual(response.json(), {
      status: 'not_ready',
      dependencies: {
        database: 'unavailable',
      },
    });

    assert.equal(state.pingCalls, 1);

    diagnostic(
      t,
      'PASS: la API no se declara lista cuando SQL no responde.',
    );
  });

  test('05. Un error interno de SQL no expone detalles al consumidor HTTP', async (t) => {
    const { app } = await createHarness(t, {
      databaseEnabled: true,
      pingBehavior: 'throws',
    });

    diagnostic(
      t,
      'Provocando un fallo controlado en la dependencia simulada.',
    );

    const response = await app.inject({
      method: 'GET',
      url: '/health/ready',
    });

    const responseText = response.body;

    diagnostic(t, `Respuesta recibida: HTTP ${response.statusCode}.`);

    assert.equal(response.statusCode, 500);

    assert.equal(
      response.json().message,
      'Ocurrió un error interno.',
    );

    assert.ok(
      !responseText.includes('INTERNAL_DATABASE_DIAGNOSTIC_SENTINEL'),
    );

    assert.ok(!responseText.toLowerCase().includes('stack'));
    assert.ok(!responseText.toLowerCase().includes('password'));

    diagnostic(t, 'PASS: el detalle interno no se filtró en la respuesta.');
  });

  test('06. El esquema HTTP acepta un objeto válido', async (t) => {
    const { app } = await createHarness(t);

    diagnostic(t, 'Enviando body válido a la sonda de esquema.');

    const response = await app.inject({
      method: 'POST',
      url: '/__test/schema-probe',
      headers: {
        'content-type': 'application/json',
      },
      payload: {
        name: 'HORTIGEN',
      },
    });

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      accepted: true,
      nameLength: 8,
    });

    diagnostic(t, 'PASS: el body válido cumple el contrato de prueba.');
  });

  test('07. El esquema rechaza campos ausentes, tipos incorrectos y propiedades extra', async (t) => {
    const { app } = await createHarness(t);

    const invalidPayloads: InvalidPayloadCase[] = [
      {
        name: 'campo obligatorio ausente',
        payload: {},
      },
      {
        name: 'tipo incorrecto',
        payload: {
          name: 123,
        },
      },
      {
        name: 'cadena por debajo del mínimo',
        payload: {
          name: 'AB',
        },
      },
      {
        name: 'cadena por encima del máximo',
        payload: {
          name: 'A'.repeat(41),
        },
      },
      {
        name: 'propiedad no permitida',
        payload: {
          name: 'HORTIGEN',
          isAdmin: true,
        },
      },
      {
        name: 'intento de asignación masiva de privilegios',
        payload: {
          name: 'HORTIGEN',
          role: 'ROOT_ADMIN',
          permissions: ['*'],
          isAdmin: true,
        },
      },
    ];

    for (const invalidCase of invalidPayloads) {
      diagnostic(
        t,
        `Enviando caso inválido: ${invalidCase.name}.`,
      );

      const response = await app.inject({
        method: 'POST',
        url: '/__test/schema-probe',
        headers: {
          'content-type': 'application/json',
        },
        payload: invalidCase.payload,
      });

      assert.equal(
        response.statusCode,
        400,
        `El caso "${invalidCase.name}" debe rechazarse con HTTP 400.`,
      );

      assert.equal(
        response.json().message,
        'La solicitud no es válida.',
        'La respuesta de validación debe mantener el formato centralizado.',
      );
    }

    diagnostic(
      t,
      `PASS: ${invalidPayloads.length} entradas inválidas fueron rechazadas.`,
    );
  });

  test('08. El parser rechaza JSON malformado', async (t) => {
    const { app } = await createHarness(t);

    diagnostic(t, 'Enviando JSON truncado deliberadamente.');

    const response = await app.inject({
      method: 'POST',
      url: '/__test/parser-probe',
      headers: {
        'content-type': 'application/json',
      },
      payload: '{"name":',
    });

    assert.equal(response.statusCode, 400);

    assert.equal(
      response.json().message,
      'La solicitud no es válida.',
    );

    assert.ok(!response.body.includes('SyntaxError'));

    diagnostic(
      t,
      'PASS: JSON malformado rechazado sin filtrar detalles del parser.',
    );
  });

  test('09. El límite predeterminado de body rechaza payloads excesivos', async (t) => {
    const { app } = await createHarness(t);

    diagnostic(
      t,
      'Enviando un body superior al límite predeterminado de Fastify (1 MiB).',
    );

    const oversizedPayload = JSON.stringify({
      data: 'A'.repeat(1024 * 1024 + 32),
    });

    const response = await app.inject({
      method: 'POST',
      url: '/__test/parser-probe',
      headers: {
        'content-type': 'application/json',
      },
      payload: oversizedPayload,
    });

   assert.equal(
  response.statusCode,
  413,
  'El servidor debe rechazar los payloads que superen el límite permitido.',
);

assert.equal(
  response.json().message,
  'El contenido de la solicitud es demasiado grande.',
  'Debe devolver un mensaje controlado que no revele información interna.',
);

    diagnostic(t, 'PASS: payload excesivo rechazado con HTTP 413.');
  });

  test('10. Una cadena de SQL injection en query no altera el endpoint de salud', async (t) => {
    const { app } = await createHarness(t);

    const attack = "' OR 1=1; DROP TABLE identity.Users;--";

    diagnostic(
      t,
      'Enviando una cadena de prueba SQLi como parámetro HTTP; no se ejecuta SQL.',
    );

    const response = await app.inject({
      method: 'GET',
      url: `/health/live?probe=${encodeURIComponent(attack)}`,
    });

    assert.equal(response.statusCode, 200);

    assert.deepEqual(response.json(), {
      status: 'ok',
      service: 'hortigen-auth',
    });

    assert.ok(!response.body.includes(attack));

    diagnostic(
      t,
      'PASS: el parámetro no se refleja ni modifica el resultado del endpoint.',
    );
  });

  test('11. Un payload XSS en query no se refleja en la respuesta', async (t) => {
    const { app } = await createHarness(t);

    const attack = '<script>alert("HORTIGEN_XSS_TEST")</script>';

    diagnostic(
      t,
      'Enviando payload XSS inocuo como parámetro de consulta.',
    );

    const response = await app.inject({
      method: 'GET',
      url: `/health/live?search=${encodeURIComponent(attack)}`,
    });

    assert.equal(response.statusCode, 200);

    assert.ok(!response.body.includes('<script>'));

    assert.ok(
      !response.body.includes('HORTIGEN_XSS_TEST'),
    );

    diagnostic(
      t,
      'PASS: el payload XSS no se refleja en la respuesta JSON.',
    );
  });

  test('12. Rutas inexistentes y métodos no permitidos no acceden a recursos internos', async (t) => {
    const { app } = await createHarness(t);

    const probes = [
      {
        name: 'ruta administrativa inexistente',
        method: 'GET' as const,
        url: '/admin/configuration',
      },
      {
        name: 'método POST no habilitado en liveness',
        method: 'POST' as const,
        url: '/health/live',
      },
      {
        name: 'ruta interna inexistente',
        method: 'GET' as const,
        url: '/.env',
      },
    ];

    for (const probe of probes) {
      diagnostic(
        t,
        `Probando ${probe.method} ${probe.url}.`,
      );

      const response = await app.inject({
        method: probe.method,
        url: probe.url,
      });

      assert.ok(
        response.statusCode >= 400 && response.statusCode < 500,
        `${probe.name} debe ser rechazado como solicitud no válida o ruta inexistente.`,
      );

      assert.ok(!response.body.includes('DB_PASSWORD'));
      assert.ok(!response.body.includes('INTERNAL_SECRET'));
    }

    diagnostic(
      t,
      `PASS: ${probes.length} rutas/métodos no habilitados fueron rechazados.`,
    );
  });

  test('13. Los errores inesperados no revelan mensajes internos ni stack traces', async (t) => {
    const { app } = await createHarness(t);

    diagnostic(
      t,
      'Invocando una ruta de prueba que lanza una excepción interna.',
    );

    const response = await app.inject({
      method: 'GET',
      url: '/__test/internal-error',
    });

    assert.equal(response.statusCode, 500);

    const responseBody = response.json();

    assert.deepEqual(
      {
        error: responseBody.error,
        message: responseBody.message,
        statusCode: responseBody.statusCode,
      },
      {
        error: 'Internal Server Error',
        message: 'Ocurrió un error interno.',
        statusCode: 500,
      },
    );

    assert.ok(
      !response.body.includes('INTERNAL_SECRET_SENTINEL_DO_NOT_EXPOSE'),
    );

    assert.ok(!response.body.includes('at '));

    diagnostic(
      t,
      'PASS: excepción controlada y respuesta genérica sin información sensible.',
    );
  });
});
