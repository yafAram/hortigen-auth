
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
  OpenBaoTransitSecretProtector,
  OpenBaoConfigurationError,
  OpenBaoUnavailableError,
} from '../../modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.js';

interface TestProtectorContext {
  readonly protector: OpenBaoTransitSecretProtector;
  readonly getRenewalRequestCount: () => number;
}

/**
 * Genera una respuesta HTTP JSON simulada.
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
 * Crea un adaptador con un token temporal y una implementación
 * de fetch simulada.
 *
 * Las solicitudes renew-self se responden automáticamente.
 * Las solicitudes Transit se delegan a la implementación recibida.
 */
async function createTestProtector(
  t: TestContext,
  fetchImplementation: typeof fetch,
): Promise<TestProtectorContext> {
  const directory = await mkdtemp(
    join(tmpdir(), 'hortigen-openbao-test-'),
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

  let renewalRequestCount = 0;

  globalThis.fetch = async (input, init) => {
    const requestedUrl = String(input);

    if (
      requestedUrl.endsWith('/v1/auth/token/renew-self')
    ) {
      renewalRequestCount++;

      assert.equal(init?.method, 'POST');
      assert.equal(init?.redirect, 'error');
      assert.equal(init?.cache, 'no-store');

      const headers = new Headers(init?.headers);

      assert.equal(
        headers.get('x-vault-token'),
        'test-service-token',
      );

      assert.equal(
        headers.get('content-type'),
        'application/json',
      );

      return jsonResponse({
        auth: {
          lease_duration: 3600,
          renewable: true,
        },
      });
    }

    return fetchImplementation(input, init);
  };

  t.after(async () => {
    globalThis.fetch = originalFetch;

    await rm(directory, {
      recursive: true,
      force: true,
    });
  });

  const protector = await OpenBaoTransitSecretProtector.create({
    address: 'https://localhost:8200',
    tokenFile,
    keyName: 'hortigen-mfa',
    timeoutMs: 5000,
  });

  return {
    protector,
    getRenewalRequestCount: () => renewalRequestCount,
  };
}

test(
  'OpenBao renueva el token antes de habilitar Transit',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        data: {
          ciphertext: 'vault:v1:VEVTVA==',
        },
      });
    };

    const context = await createTestProtector(
      t,
      fakeFetch,
    );

    assert.equal(
      context.getRenewalRequestCount(),
      1,
    );

    const ciphertext = await context.protector.protect(
      'HORTIGEN_TEST_SECRET',
    );

    assert.equal(
      ciphertext,
      'vault:v1:VEVTVA==',
    );
  },
);

test(
  'OpenBao cifra un secreto y devuelve ciphertext',
  async (t) => {
    let requestedUrl = '';
    let requestedToken = '';
    let requestedBody = '';

    const fakeFetch: typeof fetch = async (input, init) => {
      requestedUrl = String(input);

      requestedToken = new Headers(
        init?.headers,
      ).get('x-vault-token') ?? '';

      requestedBody = String(init?.body ?? '');

      assert.equal(init?.method, 'POST');
      assert.equal(init?.redirect, 'error');
      assert.equal(init?.cache, 'no-store');

      return jsonResponse({
        data: {
          ciphertext: 'vault:v1:VEVTVA==',
        },
      });
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    const ciphertext = await protector.protect(
      'HORTIGEN_TEST_SECRET',
    );

    assert.equal(
      ciphertext,
      'vault:v1:VEVTVA==',
    );

    assert.equal(
      requestedUrl,
      'https://localhost:8200/v1/transit/encrypt/hortigen-mfa',
    );

    assert.equal(
      requestedToken,
      'test-service-token',
    );

    const body = JSON.parse(requestedBody) as {
      plaintext: string;
    };

    assert.equal(
      Buffer.from(body.plaintext, 'base64').toString('utf8'),
      'HORTIGEN_TEST_SECRET',
    );
  },
);

test(
  'OpenBao descifra un ciphertext y recupera el secreto original',
  async (t) => {
    const originalSecret = 'HORTIGEN_TEST_SECRET';

    const encodedSecret = Buffer
      .from(originalSecret, 'utf8')
      .toString('base64');

    const fakeFetch: typeof fetch = async () => {
      return jsonResponse({
        data: {
          plaintext: encodedSecret,
        },
      });
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    const plaintext = await protector.unprotect(
      'vault:v1:VEVTVA==',
    );

    assert.equal(plaintext, originalSecret);
  },
);

test(
  'OpenBao rechaza respuestas HTTP no exitosas',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return jsonResponse(
        { errors: ['permission denied'] },
        403,
      );
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => protector.protect('TEST_SECRET'),
      OpenBaoUnavailableError,
    );
  },
);

test(
  'OpenBao rechaza respuestas que no son JSON',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return new Response(
        '<html>invalid response</html>',
        {
          status: 200,
          headers: {
            'content-type': 'text/html',
          },
        },
      );
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => protector.protect('TEST_SECRET'),
      OpenBaoUnavailableError,
    );
  },
);

test(
  'OpenBao rechaza respuestas que exceden el tamaño permitido',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      return new Response(
        JSON.stringify({
          data: {
            ciphertext: 'A'.repeat(20000),
          },
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
          },
        },
      );
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => protector.protect('TEST_SECRET'),
      OpenBaoUnavailableError,
    );
  },
);

test(
  'OpenBao no acepta secretos vacíos',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      throw new Error(
        'No debería realizarse una solicitud Transit.',
      );
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => protector.protect(''),
      /no puede estar vacío/,
    );
  },
);

test(
  'OpenBao rechaza ciphertext con formato inválido',
  async (t) => {
    const fakeFetch: typeof fetch = async () => {
      throw new Error(
        'No debería realizarse una solicitud Transit.',
      );
    };

    const { protector } = await createTestProtector(
      t,
      fakeFetch,
    );

    await assert.rejects(
      () => protector.unprotect('ciphertext-invalido'),
      /formato inválido/,
    );
  },
);

test(
  'OpenBao rechaza una dirección HTTP sin TLS',
  async () => {
    await assert.rejects(
      () => OpenBaoTransitSecretProtector.create({
        address: 'http://localhost:8200',
        tokenFile: 'token-inexistente',
        keyName: 'hortigen-mfa',
        timeoutMs: 5000,
      }),
      OpenBaoConfigurationError,
    );
  },
);
