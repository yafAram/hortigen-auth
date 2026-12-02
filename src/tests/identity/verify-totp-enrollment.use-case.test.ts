
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  VerifyTotpEnrollmentUseCase,
} from '../../modules/identity/application/use-cases/verify-totp-enrollment.use-case.js';

import type {
  VerifyTotpEnrollmentDependencies,
} from '../../modules/identity/application/use-cases/verify-totp-enrollment.use-case.js';

import {
  InvalidTotpCodeError,
  MfaEnrollmentExpiredError,
  MfaEnrollmentNotAllowedError,
} from '../../modules/identity/domain/mfa.errors.js';

import type {
  PendingMfaMethod,
} from '../../modules/identity/application/ports/mfa-method.repository.port.js';

import type {
  TransactionContext,
} from '../../shared/application/ports/transaction-context.port.js';

const USER_ID = '11111111-1111-4111-8111-111111111111';
const METHOD_ID = '22222222-2222-4222-8222-222222222222';

const TEST_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const TEST_CIPHERTEXT = 'vault:v1:YWJjZA==';
const TEST_TIME_STEP = 123456;

const TEST_CONTEXT: TransactionContext = {
  transactionId: 'test-transaction',
};

function createPendingMethod(): PendingMfaMethod {
  return {
    mfaMethodId: METHOD_ID,
    userId: USER_ID,
    secretCiphertext: TEST_CIPHERTEXT,
    encryptionKeyVersion: 'v1',
    createdAtUtc: new Date('2026-12-02T10:00:00.000Z'),
  };
}

interface TestState {
  executions: number;
  commits: number;
  rollbacks: number;
  decryptions: number;
  verifications: number;
  confirmations: number;
  transitions: number;
  audits: number;
}

interface TestFixture {
  useCase: VerifyTotpEnrollmentUseCase;
  dependencies: VerifyTotpEnrollmentDependencies;
  state: TestState;
}

function createFixture(
  overrides: Partial<VerifyTotpEnrollmentDependencies> = {},
): TestFixture {
  const state: TestState = {
    executions: 0,
    commits: 0,
    rollbacks: 0,
    decryptions: 0,
    verifications: 0,
    confirmations: 0,
    transitions: 0,
    audits: 0,
  };

  const dependencies: VerifyTotpEnrollmentDependencies = {
    mfaMethods: {
      createPending: async () => undefined,

      findPendingByUserId: async () => createPendingMethod(),

      confirmPending: async () => {
        state.confirmations += 1;
        return true;
      },
    },

    secretProtector: {
      protect: async () => TEST_CIPHERTEXT,

      unprotect: async (ciphertext) => {
        state.decryptions += 1;

        assert.equal(ciphertext, TEST_CIPHERTEXT);

        return TEST_SECRET;
      },
    },

    totpService: {
      generateSecret: () => TEST_SECRET,

      generateCode: () => '123456',

      verifyCode: (secret, code) => {
        state.verifications += 1;

        assert.equal(secret, TEST_SECRET);

        return {
          accepted: code === '123456',
          timeStep: code === '123456'
            ? TEST_TIME_STEP
            : null,
        };
      },
    },

    userStatus: {
      transitionStatus: async (
        userId,
        expectedStatus,
        nextStatus,
      ) => {
        state.transitions += 1;

        assert.equal(userId, USER_ID);
        assert.equal(expectedStatus, 'MFA_ENROLLMENT_REQUIRED');
        assert.equal(nextStatus, 'MFA_VERIFIED');

        return true;
      },
    },

    unitOfWork: {
      execute: async <T>(
        operation: (context: TransactionContext) => Promise<T>,
      ): Promise<T> => {
        state.executions += 1;

        try {
          const result = await operation(TEST_CONTEXT);

          state.commits += 1;

          return result;
        } catch (error) {
          state.rollbacks += 1;

          throw error;
        }
      },
    },

    audit: {
      record: async (entry) => {
        state.audits += 1;

        assert.equal(entry.actorUserId, USER_ID);
        assert.equal(
          entry.eventType,
          'IDENTITY.MFA_ENROLLMENT_VERIFIED',
        );
        assert.equal(entry.resourceType, 'MFA_METHOD');
        assert.equal(entry.resourceId, METHOD_ID);
        assert.equal(entry.result, 'SUCCESS');
      },
    },

    ...overrides,
  };

  return {
    useCase: new VerifyTotpEnrollmentUseCase(dependencies),
    dependencies,
    state,
  };
}

/**
 * 01. Verificación correcta del código TOTP.
 */
test('01. Confirma correctamente una inscripción TOTP', async () => {
  const fixture = createFixture();

  const result = await fixture.useCase.execute({
    userId: USER_ID,
    code: '123456',
  });

  assert.equal(result.mfaMethodId, METHOD_ID);
  assert.equal(result.status, 'MFA_VERIFIED');

  assert.equal(fixture.state.decryptions, 1);
  assert.equal(fixture.state.verifications, 1);
  assert.equal(fixture.state.confirmations, 1);
  assert.equal(fixture.state.transitions, 1);
  assert.equal(fixture.state.audits, 1);

  assert.equal(fixture.state.executions, 1);
  assert.equal(fixture.state.commits, 1);
  assert.equal(fixture.state.rollbacks, 0);
});

/**
 * 02. Rechazo de un código incorrecto.
 */
test('02. Rechaza un código TOTP incorrecto', async () => {
  const fixture = createFixture();

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '999999',
      }),
    InvalidTotpCodeError,
  );

  assert.equal(fixture.state.decryptions, 1);
  assert.equal(fixture.state.verifications, 1);

  // Un código inválido nunca debe abrir una transacción.
  assert.equal(fixture.state.executions, 0);
  assert.equal(fixture.state.confirmations, 0);
  assert.equal(fixture.state.transitions, 0);
  assert.equal(fixture.state.audits, 0);
});

/**
 * 03. Rechazo cuando no existe una inscripción pendiente.
 */
test('03. Rechaza cuando no existe una inscripción pendiente', async () => {
  const fixture = createFixture({
    mfaMethods: {
      createPending: async () => undefined,

      findPendingByUserId: async () => null,

      confirmPending: async () => false,
    },
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '123456',
      }),
    MfaEnrollmentExpiredError,
  );

  // No debe intentar descifrar un secreto inexistente.
  assert.equal(fixture.state.decryptions, 0);
  assert.equal(fixture.state.verifications, 0);
  assert.equal(fixture.state.executions, 0);
});

/**
 * 04. Rechazo cuando el método ya fue confirmado.
 */
test('04. Rechaza un método MFA que ya fue confirmado', async () => {
  const fixture = createFixture({
    mfaMethods: {
      createPending: async () => undefined,

      findPendingByUserId: async () => createPendingMethod(),

      confirmPending: async () => {
        fixtureState.confirmations += 1;
        return false;
      },
    },
  });

  const fixtureState = fixture.state;

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '123456',
      }),
    MfaEnrollmentExpiredError,
  );

  assert.equal(fixtureState.confirmations, 1);
  assert.equal(fixtureState.transitions, 0);
  assert.equal(fixtureState.audits, 0);

  assert.equal(fixtureState.rollbacks, 1);
  assert.equal(fixtureState.commits, 0);
});

/**
 * 05. Rechazo cuando el estado del usuario cambió.
 */
test('05. Revierte cuando el usuario ya no requiere enrolamiento MFA', async () => {
  const fixture = createFixture({
    userStatus: {
      transitionStatus: async (
        userId,
        expectedStatus,
        nextStatus,
      ) => {
        fixtureState.transitions += 1;

        assert.equal(userId, USER_ID);
        assert.equal(expectedStatus, 'MFA_ENROLLMENT_REQUIRED');
        assert.equal(nextStatus, 'MFA_VERIFIED');

        // Simula que otro proceso modificó el estado.
        return false;
      },
    },
  });

  const fixtureState = fixture.state;

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '123456',
      }),
    MfaEnrollmentNotAllowedError,
  );

  assert.equal(fixtureState.confirmations, 1);
  assert.equal(fixtureState.transitions, 1);

  // La auditoría no debe registrarse como exitosa.
  assert.equal(fixtureState.audits, 0);

  // El UnitOfWork debe ejecutar rollback.
  assert.equal(fixtureState.rollbacks, 1);
  assert.equal(fixtureState.commits, 0);
});

/**
 * 06. Reversión ante un fallo de auditoría.
 */
test('06. Revierte la transacción cuando falla la auditoría', async () => {
  const fixture = createFixture({
    audit: {
      record: async () => {
        fixtureState.audits += 1;

        throw new Error('AUDIT_FAILURE_TEST');
      },
    },
  });

  const fixtureState = fixture.state;

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '123456',
      }),
    /AUDIT_FAILURE_TEST/,
  );

  assert.equal(fixtureState.confirmations, 1);
  assert.equal(fixtureState.transitions, 1);
  assert.equal(fixtureState.audits, 1);

  // El fallo de auditoría debe provocar rollback.
  assert.equal(fixtureState.rollbacks, 1);
  assert.equal(fixtureState.commits, 0);
});

/**
 * 07. Prevención de reutilización del intervalo TOTP.
 *
 * El repositorio SQL debe rechazar la confirmación cuando
 * LastAcceptedTotpStep sea mayor o igual al intervalo recibido.
 */
test('07. No permite reutilizar un intervalo TOTP previamente consumido', async () => {
  const fixture = createFixture({
    mfaMethods: {
      createPending: async () => undefined,

      findPendingByUserId: async () => createPendingMethod(),

      confirmPending: async (input) => {
        fixtureState.confirmations += 1;

        assert.equal(input.userId, USER_ID);
        assert.equal(input.mfaMethodId, METHOD_ID);
        assert.equal(input.timeStep, TEST_TIME_STEP);

        // Simula que SQL detectó que el intervalo
        // ya había sido utilizado anteriormente.
        return false;
      },
    },
  });

  const fixtureState = fixture.state;

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        userId: USER_ID,
        code: '123456',
      }),
    MfaEnrollmentExpiredError,
  );

  assert.equal(fixtureState.confirmations, 1);

  // No debe continuar con la transición de estado.
  assert.equal(fixtureState.transitions, 0);
  assert.equal(fixtureState.audits, 0);

  assert.equal(fixtureState.rollbacks, 1);
  assert.equal(fixtureState.commits, 0);
});
