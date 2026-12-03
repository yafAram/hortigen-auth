
import test from 'node:test';
import assert from 'node:assert/strict';

import { User } from '../../modules/identity/domain/user.entity.js';

import {
  MfaMethodAlreadyExistsError,
} from '../../modules/identity/domain/mfa.errors.js';

import {
  InvalidAuthChallengeError,
} from '../../modules/identity/domain/auth-challenge.errors.js';

import {
  StartTotpEnrollmentUseCase,
  type StartTotpEnrollmentDependencies,
} from '../../modules/identity/application/use-cases/start-totp-enrollment.use-case.js';

import type {
  AuthChallengeRecord,
} from '../../modules/identity/application/ports/auth-challenge.repository.port.js';

import {
  createMfaChallengeHarness,
  DEFAULT_CHALLENGE,
  TEST_CHALLENGE_TOKEN,
  TEST_USER_ID,
} from './support/mfa-challenge-test-harness.js';

const TEST_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

const TEST_CIPHERTEXT = 'vault:v1:YWJjZA==';

function createUser(
  status: 'MFA_ENROLLMENT_REQUIRED' | 'ACTIVE' =
    'MFA_ENROLLMENT_REQUIRED',
) {
  return User.create({
    id: TEST_USER_ID,
    email: 'admin@hortigen.local',
    displayName: 'Root Administrator',
    status,
  });
}

interface FixtureOptions {
  readonly challenge?: AuthChallengeRecord | null;
  readonly initialStatus?: 'MFA_ENROLLMENT_REQUIRED' | 'ACTIVE';
  readonly transactionStatus?: 'MFA_ENROLLMENT_REQUIRED' | 'ACTIVE';
  readonly failAudit?: boolean;
  readonly createPendingError?: Error;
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

  let userLookups = 0;
  let protectCalls = 0;
  let createPendingCalls = 0;

  const initialUser = createUser(
    options.initialStatus ?? 'MFA_ENROLLMENT_REQUIRED',
  );

  const transactionUser = createUser(
    options.transactionStatus ??
      options.initialStatus ??
      'MFA_ENROLLMENT_REQUIRED',
  );

  const dependencies: StartTotpEnrollmentDependencies = {
    users: {
      findById: async () => {
        userLookups += 1;

        return userLookups === 1
          ? initialUser
          : transactionUser;
      },

      findByNormalizedEmail: async () => null,
      existsByNormalizedEmail: async () => false,
      save: async () => undefined,
    },

    mfaMethods: {
      createPending: async () => {
        createPendingCalls += 1;

        if (options.createPendingError) {
          throw options.createPendingError;
        }
      },

      findVerifiedTotpByUserId: async () => null,
      updateLastAcceptedTotpStep: async () => false,

      findPendingByUserId: async () => null,
      confirmPending: async () => false,
    },

    authChallenges: harness.authChallenges,

    secretProtector: {
      protect: async () => {
        protectCalls += 1;
        return TEST_CIPHERTEXT;
      },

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

    tokenHasher: harness.tokenHasher,
    challengeEngine: harness.challengeEngine,
    unitOfWork: harness.unitOfWork,
    audit: harness.audit,
  };

  return {
    useCase: new StartTotpEnrollmentUseCase(dependencies),
    state: harness.state,
    protectCalls: () => protectCalls,
    createPendingCalls: () => createPendingCalls,
    userLookups: () => userLookups,
  };
}

test('01. Inicia una inscripción TOTP con un desafío MFA válido', async () => {
  const fixture = createFixture();

  const result = await fixture.useCase.execute({
    challengeToken: TEST_CHALLENGE_TOKEN,
  });

  assert.equal(result.secret, TEST_SECRET);
  assert.equal(result.expiresInSeconds, 300);

  assert.ok(result.mfaMethodId.length > 0);

  assert.match(
    result.provisioningUri,
    /^otpauth:\/\/totp\//,
  );

  assert.match(
    result.provisioningUri,
    /algorithm=SHA1/,
  );

  assert.equal(fixture.protectCalls(), 1);
  assert.equal(fixture.createPendingCalls(), 1);

  assert.equal(fixture.state.consumed, false);
  assert.equal(fixture.state.consumeCalls, 0);

  const startAudit = fixture.state.auditEntries.find(
    (entry) =>
      entry.eventType === 'IDENTITY.MFA_ENROLLMENT_STARTED',
  );

  assert.ok(startAudit);

  assert.equal(startAudit.actorUserId, TEST_USER_ID);
  assert.equal(startAudit.result, 'SUCCESS');

  assert.equal(
    JSON.stringify(startAudit.metadata).includes(TEST_SECRET),
    false,
  );
});

test('02. Rechaza desafíos que no corresponden a MFA_ENROLLMENT', async () => {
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
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.protectCalls(), 0);
  assert.equal(fixture.createPendingCalls(), 0);
});

test('03. Vuelve a validar el estado del usuario dentro de la transacción', async () => {
  const fixture = createFixture({
    transactionStatus: 'ACTIVE',
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.protectCalls(), 1);
  assert.equal(fixture.createPendingCalls(), 0);

  assert.equal(fixture.state.consumed, false);

  assert.ok(
    fixture.state.auditEntries.some(
      (entry) =>
        entry.eventType === 'IDENTITY.AUTH_CHALLENGE_REJECTED',
    ),
  );
});

test('04. No permite crear un segundo método MFA pendiente', async () => {
  const fixture = createFixture({
    createPendingError: new MfaMethodAlreadyExistsError(),
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
      }),
    MfaMethodAlreadyExistsError,
  );

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});

test('05. Revierte si falla la auditoría', async () => {
  const fixture = createFixture({
    failAudit: true,
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
      }),
    /AUDIT_FAILURE_TEST/,
  );

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});

test('06. Rechaza usuarios que ya no requieren inscripción MFA', async () => {
  const fixture = createFixture({
    initialStatus: 'ACTIVE',
  });

  await assert.rejects(
    () =>
      fixture.useCase.execute({
        challengeToken: TEST_CHALLENGE_TOKEN,
      }),
    InvalidAuthChallengeError,
  );

  assert.equal(fixture.protectCalls(), 0);
  assert.equal(fixture.createPendingCalls(), 0);
});
