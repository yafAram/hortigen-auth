
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createAppResourceShutdown,
} from '../app/composition-root/app-resource-shutdown.js';

test(
  'cierra los recursos en el orden establecido',
  async () => {
    const calls: string[] = [];

    const shutdown = createAppResourceShutdown({
      closeDatabase: async () => {
        calls.push('database');
      },

      closeRateLimitStore: async () => {
        calls.push('redis');
      },

      closeIdentity: () => {
        calls.push('identity');
      },
    });

    await shutdown();

    assert.deepEqual(calls, [
      'database',
      'redis',
      'identity',
    ]);
  },
);

test(
  'libera Redis e Identity aunque falle el cierre de SQL',
  async () => {
    const calls: string[] = [];

    const shutdown = createAppResourceShutdown({
      closeDatabase: async () => {
        calls.push('database');
        throw new Error('Database close failure');
      },

      closeRateLimitStore: async () => {
        calls.push('redis');
      },

      closeIdentity: () => {
        calls.push('identity');
      },
    });

    await assert.rejects(
      shutdown(),
      /Database close failure/,
    );

    assert.deepEqual(calls, [
      'database',
      'redis',
      'identity',
    ]);
  },
);

test(
  'libera Identity aunque falle el cierre de Redis',
  async () => {
    const calls: string[] = [];

    const shutdown = createAppResourceShutdown({
      closeDatabase: async () => {
        calls.push('database');
      },

      closeRateLimitStore: async () => {
        calls.push('redis');
        throw new Error('Redis close failure');
      },

      closeIdentity: () => {
        calls.push('identity');
      },
    });

    await assert.rejects(
      shutdown(),
      /Redis close failure/,
    );

    assert.deepEqual(calls, [
      'database',
      'redis',
      'identity',
    ]);
  },
);

test(
  'no ejecuta dos veces el procedimiento de apagado',
  async () => {
    const calls: string[] = [];

    const shutdown = createAppResourceShutdown({
      closeDatabase: async () => {
        calls.push('database');
      },

      closeRateLimitStore: async () => {
        calls.push('redis');
      },

      closeIdentity: () => {
        calls.push('identity');
      },
    });

    await Promise.all([
      shutdown(),
      shutdown(),
      shutdown(),
    ]);

    assert.deepEqual(calls, [
      'database',
      'redis',
      'identity',
    ]);
  },
);
