
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  VerifyTotpEnrollmentUseCase,
  type VerifyTotpEnrollmentDependencies,
} from '../../modules/identity/application/use-cases/verify-totp-enrollment.use-case.js';

import {
  InvalidAuthChallengeError,
} from '../../modules/identity/domain/auth-challenge.errors.js';

import {
  MfaEnrollmentNotAllowedError,
} from '../../modules/identity/domain/mfa.errors.js';

import type {
  AuthChallengeRecord,
} from '../../modules/identity/application/ports/auth-challenge.repository.port.js';

import type {
  PendingMfaMethod,
} from '../../modules/identity/application/ports/mfa-method.repository.port.js';

import {
  createMfaChallengeHarness,
  DEFAULT_CHALLENGE,
  TEST_CHALLENGE_TOKEN,
  TEST_CONTEXT,
  TEST_METHOD_ID,
  TEST_USER_ID,
} from './support/mfa-challenge-test-harness.js';

const TEST_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

const TEST_CIPHERTEXT = 'vault:v1:YWJjZA==';

const TEST_TIME_STEP = 123456;

function createPendingMethod(): PendingMfaMethod {
  return {
    mfaMethodId: TEST_METHOD_ID,
    userId: TEST_USER_ID,
    secretCiphertext: TEST_CIPHERTEXT,
    encryptionKeyVersion: 'v1',
    createdAtUtc: new Date('2026-12-02T10:00:00.000Z'),
  };
}

interface FixtureOptions {
  readonly challenge?: AuthChallengeRecord | null;
  readonly pending?: PendingMfaMethod | null;
  readonly confirmationResult?: boolean;
  readonly transitionResult?: boolean;
  readonly failAudit?: boolean;
}

function createFixture(
  options: FixtureOptions = {},
) {
  const harness = createMfaChallengeHarness({
  ...(options.challenge !== undefined
    ? { challenge: options.challenge }
    : {}),

  ...(options.failAudit !== undefined
    ? { failAudit: options.failAudit }
    : {}),
});

  let decryptions = 0;
  let verifications = 0;
  let confirmations = 0;
  let transitions = 0;

  const pending =
    options.pending === undefined
      ? createPendingMethod()
      : options.pending;

  const dependencies: VerifyTotpEnrollmentDependencies = {
    mfaMethods: {
      createPending: async () => undefined,
      findVerifiedTotpByUserId: async () => null,
      updateLastAcceptedTotpStep: async () => false,
      findPendingByUserId: async () => pending,

      confirmPending: async (input) => {
        confirmations += 1;

        assert.equal(input.userId, TEST_USER_ID);
        assert.equal(input.mfaMethodId, TEST_METHOD_ID);
        assert.equal(input.timeStep, TEST_TIME_STEP);

        return options.confirmationResult ?? true;
      },
    },

    authChallenges: harness.authChallenges,

    secretProtector: {
      protect: async () => TEST_CIPHERTEXT,

      unprotect: async (ciphertext) => {
        decryptions += 1;

        assert.equal(ciphertext, TEST_CIPHERTEXT);

        return TEST_SECRET;
      },
    },

    totpService: {
      generateSecret: () => TEST_SECRET,
      generateCode: () => '123456',

      verifyCode: (secret, code) => {
        verifications += 1;

        assert.equal(secret, TEST_SECRET);

        const accepted = code === '123456';

        return {
          accepted,
          timeStep: accepted ? TEST_TIME_STEP : null,
        };
      },
    },

    userStatus: {
      transitionStatus: async (
        userId,
        expectedStatus,
        nextStatus,
        context,
      ) => {
        transitions += 1;

        assert.equal(userId, TEST_USER_ID);
        assert.equal(expectedStatus, 'MFA_ENROLLMENT_REQUIRED');
        assert.equal(nextStatus, 'MFA_VERIFIED');
        assert.equal(context.transactionId, TEST_CONTEXT.transactionId);

        return options.transitionResult ?? true;
      },
    },

    tokenHasher: harness.tokenHasher,
    challengeEngine: harness.challengeEngine,
    unitOfWork: harness.unitOfWork,
    audit: harness.audit,
  };

  return {
    useCase: new VerifyTotpEnrollmentUseCase(dependencies),
    state: harness.state,
    decryptions: () => decryptions,
    verifications: () => verifications,
    confirmations: () => confirmations,
    transitions: () => transitions,
  };
}

test('01. Confirma una inscripción TOTP y consume el desafío', async () => {
  const fixture = createFixture();

  const result = await fixture.useCase.execute({
    challengeToken: TEST_CHALLENGE_TOKEN,
    code: '123456',
  });

  assert.equal(result.mfaMethodId, TEST_METHOD_ID);
  assert.equal(result.status, 'MFA_VERIFIED');

  assert.equal(fixture.decryptions(), 1);
  assert.equal(fixture.verifications(), 1);
  assert.equal(fixture.confirmations(), 1);
  assert.equal(fixture.transitions(), 1);

  assert.equal(fixture.state.consumed, true);
  assert.equal(fixture.state.consumeCalls, 1);

  assert.ok(
    fixture.state.auditEntries.some(
      (entry) =>
        entry.eventType === 'IDENTITY.MFA_ENROLLMENT_VERIFIED',
    ),
  );

  assert.ok(
    fixture.state.auditEntries.some(
      (entry) =>
        entry.eventType === 'IDENTITY.AUTH_CHALLENGE_CONSUMED',
    ),
  );
});

test('02. Un código TOTP incorrecto incrementa los intentos del desafío', async () => {
  const fixture = createFixture();

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '999999',
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.decryptions(), 1);
  assert.equal(fixture.verifications(), 1);

  assert.equal(fixture.confirmations(), 0);
  assert.equal(fixture.transitions(), 0);

  assert.equal(fixture.state.failedAttempts, 1);
  assert.equal(fixture.state.consumed, false);

  const rejection = fixture.state.auditEntries.find(
    (entry) =>
      entry.eventType === 'IDENTITY.AUTH_CHALLENGE_REJECTED',
  );

  assert.ok(rejection);
  assert.equal(rejection.result, 'FAILURE');
  assert.equal(rejection.metadata?.attemptCounted, true);
});

test('03. Rechaza desafíos sin método TOTP pendiente', async () => {
  const fixture = createFixture({
    pending: null,
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '123456',
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.decryptions(), 0);
  assert.equal(fixture.verifications(), 0);
  assert.equal(fixture.confirmations(), 0);
  assert.equal(fixture.state.transactionCalls, 0);
});

test('04. No cuenta como intento fallido un método que ya no puede confirmarse', async () => {
  const fixture = createFixture({
    confirmationResult: false,
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '123456',
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.confirmations(), 1);
  assert.equal(fixture.transitions(), 0);

  assert.equal(fixture.state.failedAttempts, 0);
  assert.equal(fixture.state.consumed, false);

  const rejection = fixture.state.auditEntries.find(
    (entry) =>
      entry.eventType === 'IDENTITY.AUTH_CHALLENGE_REJECTED',
  );

  assert.ok(rejection);
  assert.equal(rejection.metadata?.attemptCounted, false);
});

test('05. Revierte si no puede cambiar el estado del usuario', async () => {
  const fixture = createFixture({
    transitionResult: false,
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '123456',
      }),
    MfaEnrollmentNotAllowedError,
  );

  assert.equal(fixture.confirmations(), 1);
  assert.equal(fixture.transitions(), 1);

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});

test('06. Revierte si falla la auditoría de confirmación MFA', async () => {
  const fixture = createFixture({
    failAudit: true,
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '123456',
      }),
    /AUDIT_FAILURE_TEST/,
  );

  assert.equal(fixture.confirmations(), 1);
  assert.equal(fixture.transitions(), 1);

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});

test('07. Rechaza un desafío de tipo incorrecto antes de descifrar', async () => {
  const fixture = createFixture({
    challenge: {
      ...DEFAULT_CHALLENGE,
      challengeType: 'PASSWORD_CHANGE',
    },
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
        code: '123456',
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.decryptions(), 0);
  assert.equal(fixture.verifications(), 0);
});
