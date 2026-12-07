
import test, { type TestContext } from 'node:test';
import assert from 'node:assert/strict';

import {
  mkdtemp,
  writeFile,
  rm,
} from 'node:fs/promises';

import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  OpenBaoTokenLifecycle,
  OpenBaoTokenLifecycleError,
} from '../../modules/identity/infrastructure/cryptography/openbao-token-lifecycle.js';

/**
 * Genera una respuesta JSON simulada de OpenBao.
 */
function jsonResponse(
  body: unknown,
  status = 200,
): Response {
  return new Response(
    JSON.stringify(body),
    {
      status,
      headers: {
        'content-type': 'application/json',
      },
    },
  );
}

/**
 * Crea un administrador de token con un archivo temporal.
 *
 * La implementación de fetch se sustituye para evitar
 * conexiones contra un servidor OpenBao real.
 */
async function createTestLifecycle(
  t: TestContext,
  fakeFetch: typeof fetch,
): Promise<OpenBaoTokenLifecycle> {
  const directory = await mkdtemp(
    join(tmpdir(), 'hortigen-openbao-token-test-'),
  );

  const tokenFile = join(directory, 'service-token');

  await writeFile(
    tokenFile,
    'test-service-token\n',
    {
      encoding: 'utf8',
      mode: 0o600,
    },
  );

  const originalFetch = globalThis.fetch;

  globalThis.fetch = fakeFetch;

  t.after(async () => {
    globalThis.fetch = originalFetch;

    await rm(directory, {
      recursive: true,
      force: true,
    });
  });

  return OpenBaoTokenLifecycle.create({
    address: 'https://localhost:8200',
    tokenFile,
    timeoutMs: 5000,
  });
}

test(
  'carga el token sin iniciar automáticamente la renovación',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      throw new Error(
        'No debería realizarse una solicitud antes de start().',
      );
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    assert.throws(
      () => lifecycle.getToken(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'renueva el token al iniciar y permite obtener la credencial activa',
  async (t) => {
    let requestCount = 0;

    const fakeFetch: typeof fetch = async (
      input,
      init,
    ) => {
      requestCount++;

      assert.equal(
        String(input),
        'https://localhost:8200/v1/auth/token/renew-self',
      );

      assert.equal(init?.method, 'POST');
      assert.equal(init?.redirect, 'error');
      assert.equal(init?.cache, 'no-store');
      assert.equal(init?.body, '{}');

      const headers = new Headers(init?.headers);

      assert.equal(
        headers.get('x-vault-token'),
        'test-service-token',
      );

      return jsonResponse({
        auth: {
          lease_duration: 3600,
          renewable: true,
        },
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await lifecycle.start();

    assert.equal(requestCount, 1);

    assert.equal(
      lifecycle.getToken(),
      'test-service-token',
    );

    lifecycle.stop();
  },
);

test(
  'no permite iniciar con un token no renovable',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        auth: {
          lease_duration: 3600,
          renewable: false,
        },
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => lifecycle.start(),
      OpenBaoTokenLifecycleError,
    );

    assert.throws(
      () => lifecycle.getToken(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'rechaza una respuesta HTTP no exitosa durante la renovación',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse(
        {
          errors: ['permission denied'],
        },
        403,
      );
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => lifecycle.start(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'rechaza una respuesta que no contiene JSON',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return new Response(
        'invalid response',
        {
          status: 200,
          headers: {
            'content-type': 'text/plain',
          },
        },
      );
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => lifecycle.start(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'rechaza una duración de renovación inválida',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        auth: {
          lease_duration: 0,
          renewable: true,
        },
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => lifecycle.start(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'rechaza una respuesta JSON sin información de autenticación',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        data: {},
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => lifecycle.start(),
      OpenBaoTokenLifecycleError,
    );

    lifecycle.stop();
  },
);

test(
  'detiene el ciclo de vida e impide utilizar el token',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        auth: {
          lease_duration: 3600,
          renewable: true,
        },
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await lifecycle.start();

    assert.equal(
      lifecycle.getToken(),
      'test-service-token',
    );

    lifecycle.stop();

    assert.throws(
      () => lifecycle.getToken(),
      OpenBaoTokenLifecycleError,
    );
  },
);

test(
  'permite detener el ciclo de vida varias veces',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        auth: {
          lease_duration: 3600,
          renewable: true,
        },
      });
    };

    const lifecycle = await createTestLifecycle(
      t,
      fakeFetch,
    );

    await lifecycle.start();

    assert.doesNotThrow(() => {
      lifecycle.stop();
      lifecycle.stop();
    });
  },
);

test(
  'rechaza direcciones que no utilizan HTTPS',
  async () => {
    await assert.rejects(
      () => OpenBaoTokenLifecycle.create({
        address: 'http://localhost:8200',
        tokenFile: 'token-inexistente',
        timeoutMs: 5000,
      }),
      OpenBaoTokenLifecycleError,
    );
  },
);
