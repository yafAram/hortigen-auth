
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  OpenBaoTransitSecretProtector,
} from '../../modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.js';

const integrationEnabled =
  process.env.OPENBAO_INTEGRATION_TEST === 'true';

test(
  'OpenBao real cifra y descifra un secreto de prueba',
  {
    skip: !integrationEnabled
      ? 'Integración real deshabilitada.'
      : false,
  },
  async () => {
    const protector = await OpenBaoTransitSecretProtector.create({
      address:
        process.env.OPENBAO_ADDRESS ??
        'https://localhost:8200',

      tokenFile:
        process.env.OPENBAO_TOKEN_FILE ??
        '.secrets/openbao-token',

      keyName:
        process.env.OPENBAO_KEY_NAME ??
        'hortigen-mfa',

      timeoutMs: Number(
        process.env.OPENBAO_TIMEOUT_MS ?? 5000,
      ),
    });

    // Dato sintético: nunca utilizar un secreto TOTP real.
    const original = 'HORTIGEN_OPENBAO_INTEGRATION_TEST';

    const ciphertext = await protector.protect(original);

    assert.match(
      ciphertext,
      /^vault:v\d+:/,
    );

    assert.notEqual(ciphertext, original);

    const recovered = await protector.unprotect(ciphertext);

    assert.equal(recovered, original);
  },
);
