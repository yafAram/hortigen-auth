import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { resolveCorsHeaders } from '../../shared/presentation/http/cors.js';

const ALLOWED = ['http://localhost:5173'];

describe('CORS', () => {
  test('refleja un origen permitido y habilita credenciales', () => {
    const headers = resolveCorsHeaders('http://localhost:5173', ALLOWED, false);
    assert.equal(headers?.['Access-Control-Allow-Origin'], 'http://localhost:5173');
    assert.equal(headers?.['Access-Control-Allow-Credentials'], 'true');
    assert.equal(headers?.Vary, 'Origin');
  });

  test('el preflight incluye métodos y cabeceras', () => {
    const headers = resolveCorsHeaders('http://localhost:5173', ALLOWED, true);
    assert.match(headers?.['Access-Control-Allow-Methods'] ?? '', /PATCH/);
    assert.match(headers?.['Access-Control-Allow-Headers'] ?? '', /Authorization/);
  });

  test('no concede nada a orígenes ajenos, sin origen o con lista vacía', () => {
    assert.equal(resolveCorsHeaders('https://evil.example', ALLOWED, false), null);
    assert.equal(resolveCorsHeaders(undefined, ALLOWED, false), null);
    assert.equal(resolveCorsHeaders('http://localhost:5173', [], false), null);
  });

  test('el comodín permite cualquier origen sin credenciales', () => {
    const headers = resolveCorsHeaders('https://cualquiera.test', ['*'], false);
    assert.equal(headers?.['Access-Control-Allow-Origin'], '*');
    assert.equal(headers?.['Access-Control-Allow-Credentials'], undefined);
  });
});
