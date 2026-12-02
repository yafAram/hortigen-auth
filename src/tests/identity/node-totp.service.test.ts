
import test from 'node:test';
import assert from 'node:assert/strict';

import { NodeTotpService } from '../../modules/identity/infrastructure/cryptography/node-totp.service.js';

const service = new NodeTotpService();

/*
 * Vector RFC 6238:
 * Secreto original: 12345678901234567890
 * Secreto codificado: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
 * Timestamp: 59 segundos
 * Resultado RFC SHA-1 de 8 dígitos: 94287082
 * Resultado configurado de 6 dígitos: 287082
 */
const RFC_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('genera un secreto Base32 de 160 bits', () => {
  const secret = service.generateSecret();

  assert.match(secret, /^[A-Z2-7]{32}$/);
});

test('genera el código esperado del vector RFC 6238', () => {
  const code = service.generateCode(
    RFC_SECRET,
    59_000,
  );

  assert.equal(code, '287082');
});

test('acepta un código del intervalo actual', () => {
  const timestampMs = 59_000;

  const code = service.generateCode(
    RFC_SECRET,
    timestampMs,
  );

  const result = service.verifyCode(
    RFC_SECRET,
    code,
    timestampMs,
  );

  assert.equal(result.accepted, true);
  assert.equal(result.timeStep, 1);
});

test('acepta un código del intervalo anterior', () => {
  const timestampMs = 60_000;

  const previousCode = service.generateCode(
    RFC_SECRET,
    59_000,
  );

  const result = service.verifyCode(
    RFC_SECRET,
    previousCode,
    timestampMs,
  );

  assert.equal(result.accepted, true);
  assert.equal(result.timeStep, 1);
});

test('rechaza un código de formato incorrecto', () => {
  const result = service.verifyCode(
    RFC_SECRET,
    '12AB56',
    59_000,
  );

  assert.equal(result.accepted, false);
  assert.equal(result.timeStep, null);
});

test('rechaza un código de longitud incorrecta', () => {
  const result = service.verifyCode(
    RFC_SECRET,
    '12345',
    59_000,
  );

  assert.equal(result.accepted, false);
});

test('rechaza un secreto Base32 inválido', () => {
  assert.throws(
    () => service.generateCode('INVALID0', 59_000),
    /secreto TOTP no es válido/,
  );
});

test('rechaza marcas de tiempo inválidas', () => {
  assert.throws(
    () => service.generateCode(RFC_SECRET, -1),
    /marca de tiempo TOTP no es válida/,
  );
});