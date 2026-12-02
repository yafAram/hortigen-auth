
import test from 'node:test';
import assert from 'node:assert/strict';

import { User } from '../../modules/identity/domain/user.entity.js';

import {
  MfaEnrollmentNotAllowedError,
  MfaMethodAlreadyExistsError,
} from '../../modules/identity/domain/mfa.errors.js';

import {
  StartTotpEnrollmentUseCase,
} from '../../modules/identity/application/use-cases/start-totp-enrollment.use-case.js';

import type {
  StartTotpEnrollmentDependencies,
} from '../../modules/identity/application/use-cases/start-totp-enrollment.use-case.js';

const USER_ID = '11111111-1111-4111-8111-111111111111';
const METHOD_ID = '22222222-2222-4222-8222-222222222222';

const TEST_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function createUser(status: 'MFA_ENROLLMENT_REQUIRED' | 'ACTIVE' = 'MFA_ENROLLMENT_REQUIRED') {
  return User.create({
    id: USER_ID,
    email: 'admin@hortigen.local',
    displayName: 'Root Administrator',
    status,
  });
}

function createDependencies(
  overrides: Partial<StartTotpEnrollmentDependencies> = {},
): StartTotpEnrollmentDependencies {

  const user = createUser();

  return {
    users: {
      findById: async () => user,
      findByNormalizedEmail: async () => null,
      existsByNormalizedEmail: async () => false,
      save: async () => undefined,
    },

    mfaMethods: {
      createPending: async () => undefined,
      findPendingByUserId: async () => null,
      confirmPending: async () => false,
    },

    secretProtector: {
      protect: async () => 'vault:v1:YWJjZA==',
      unprotect: async () => TEST_SECRET,
    },

    totpService: {
      generateSecret: () => TEST_SECRET,
      generateCode: () => '123456',
      verifyCode: () => ({
        accepted: false,
        timeStep: null,
      }),
    },

    unitOfWork: {
      execute: async (operation) =>
        operation({ transactionId: 'test-transaction' }),
    },

    audit: {
      record: async () => undefined,
    },

    ...overrides,
  };
}

test('inicia una inscripción TOTP correctamente', async () => {
  let persisted = false;
  let audited = false;

  const dependencies = createDependencies({
    mfaMethods: {
      createPending: async (input) => {
        persisted = true;

        assert.equal(input.userId, USER_ID);
        assert.equal(input.secretCiphertext, 'vault:v1:YWJjZA==');
        assert.equal(input.encryptionKeyVersion, 'v1');
      },
      findPendingByUserId: async () => null,
      confirmPending: async () => false,
    },

    audit: {
      record: async (entry) => {
        audited = true;

        assert.equal(
          entry.eventType,
          'IDENTITY.MFA_ENROLLMENT_STARTED',
        );

        assert.equal(entry.actorUserId, USER_ID);
        assert.equal(entry.result, 'SUCCESS');

        assert.equal(
          JSON.stringify(entry.metadata).includes(TEST_SECRET),
          false,
        );
      },
    },
  });

  const useCase = new StartTotpEnrollmentUseCase(dependencies);

  const result = await useCase.execute({
    userId: USER_ID,
  });

  assert.equal(persisted, true);
  assert.equal(audited, true);

  assert.equal(result.mfaMethodId.length > 0, true);
  assert.equal(result.secret, TEST_SECRET);
  assert.equal(result.expiresInSeconds, 600);

  assert.match(
    result.provisioningUri,
    /^otpauth:\/\/totp\//,
  );

  assert.match(
    result.provisioningUri,
    /algorithm=SHA1/,
  );
});

test('rechaza usuarios que no requieren inscripción MFA', async () => {
  let protectorCalled = false;

  const dependencies = createDependencies({
    users: {
      findById: async () => createUser('ACTIVE'),
      findByNormalizedEmail: async () => null,
      existsByNormalizedEmail: async () => false,
      save: async () => undefined,
    },

    secretProtector: {
      protect: async () => {
        protectorCalled = true;
        return 'vault:v1:YWJjZA==';
      },
      unprotect: async () => TEST_SECRET,
    },
  });

  const useCase = new StartTotpEnrollmentUseCase(dependencies);

  await assert.rejects(
    () => useCase.execute({ userId: USER_ID }),
    MfaEnrollmentNotAllowedError,
  );

  assert.equal(protectorCalled, false);
});

test('vuelve a validar el estado del usuario dentro de la transacción', async () => {
  let calls = 0;

  const dependencies = createDependencies({
    users: {
      findById: async () => {
        calls += 1;

        return calls === 1
          ? createUser('MFA_ENROLLMENT_REQUIRED')
          : createUser('ACTIVE');
      },
      findByNormalizedEmail: async () => null,
      existsByNormalizedEmail: async () => false,
      save: async () => undefined,
    },
  });

  const useCase = new StartTotpEnrollmentUseCase(dependencies);

  await assert.rejects(
    () => useCase.execute({ userId: USER_ID }),
    MfaEnrollmentNotAllowedError,
  );

  assert.equal(calls, 2);
});

test('propaga el conflicto cuando ya existe un método MFA', async () => {
  const dependencies = createDependencies({
    mfaMethods: {
      createPending: async () => {
        throw new MfaMethodAlreadyExistsError();
      },
      findPendingByUserId: async () => null,
      confirmPending: async () => false,
    },
  });

  const useCase = new StartTotpEnrollmentUseCase(dependencies);

  await assert.rejects(
    () => useCase.execute({ userId: USER_ID }),
    MfaMethodAlreadyExistsError,
  );
});

test('propaga errores de auditoría para provocar rollback', async () => {
  const dependencies = createDependencies({
    audit: {
      record: async () => {
        throw new Error('AUDIT_FAILURE');
      },
    },
  });

  const useCase = new StartTotpEnrollmentUseCase(dependencies);

  await assert.rejects(
    () => useCase.execute({ userId: USER_ID }),
    /AUDIT_FAILURE/,
  );
});
