
import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  CompleteLoginMfaUseCase,
  type CompleteLoginMfaDependencies,
} from '../../modules/identity/application/use-cases/complete-login-mfa.use-case.js';

import {
  User,
} from '../../modules/identity/domain/user.entity.js';

import {
  createMfaChallengeHarness,
  DEFAULT_CHALLENGE,
  TEST_CHALLENGE_TOKEN,
  TEST_METHOD_ID,
  TEST_USER_ID,
} from './support/mfa-challenge-test-harness.js';

import type {
  UserStatus,
} from '../../modules/identity/domain/user-status.js';

const TEST_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

const TEST_TIME_STEP = 123456;

const TEST_ACCESS_TOKEN = 'test-access-token';

const TEST_REFRESH_TOKEN = 'test-refresh-token';

const TEST_TOKEN_HASH = Buffer.from('test-refresh-token-hash');

interface FixtureOptions {
  readonly userStatus?: UserStatus;
  readonly userExists?: boolean;
  readonly totpAccepted?: boolean;
  readonly timeStep?: number | null;
  readonly acceptedStep?: boolean;
  readonly activationResult?: boolean;
  readonly failSessionCreation?: boolean;
  readonly failRefreshTokenCreation?: boolean;
}

function createFixture(options: FixtureOptions = {}) {
  const harness = createMfaChallengeHarness({
    challenge: {
      ...DEFAULT_CHALLENGE,
      challengeType: 'LOGIN_MFA',
    },
  });

  const initialUserStatus = options.userStatus ?? 'MFA_VERIFIED';

  let currentUserStatus = initialUserStatus;

  let statusTransitions = 0;
  let sessionCreations = 0;
  let refreshTokenCreations = 0;
  let totpVerifications = 0;
  let acceptedStepCalls = 0;
  let auditCalls = 0;

  const user = User.create({
    id: TEST_USER_ID,
    email: 'operator@hortigen.local',
    displayName: 'Operator Test',
    status: initialUserStatus,
  });

  const dependencies: CompleteLoginMfaDependencies = {
    authChallenges: harness.authChallenges,

    mfaMethods: {
      createPending: async () => undefined,

      findPendingByUserId: async () => null,

      confirmPending: async () => false,

      findVerifiedTotpByUserId: async (userId) => {
        assert.equal(userId, TEST_USER_ID);

        return {
          mfaMethodId: TEST_METHOD_ID,
          userId: TEST_USER_ID,
          secretCiphertext: 'test-ciphertext',
          encryptionKeyVersion: 'v1',
        };
      },

      updateLastAcceptedTotpStep: async (
        mfaMethodId,
        userId,
        timeStep,
      ) => {
        acceptedStepCalls += 1;

        assert.equal(mfaMethodId, TEST_METHOD_ID);
        assert.equal(userId, TEST_USER_ID);
        assert.equal(timeStep, TEST_TIME_STEP);

        return options.acceptedStep ?? true;
      },
    },

    mfaAttempts: {
      findStateForUpdate: async () => ({
        failedAttempts: 0,
        lockedUntilUtc: null,
        isLocked: false,
      }),

      registerFailure: async () => ({
        failedAttempts: 1,
        lockedUntilUtc: null,
        isLocked: false,
      }),

      resetAfterSuccess: async () => undefined,
    },

    secretProtector: {
      protect: async () => 'test-ciphertext',

      unprotect: async (ciphertext) => {
        assert.equal(ciphertext, 'test-ciphertext');

        return TEST_SECRET;
      },
    },

    totpService: {
      generateSecret: () => TEST_SECRET,

      generateCode: () => '123456',

      verifyCode: (secret, code) => {
        totpVerifications += 1;

        assert.equal(secret, TEST_SECRET);

        const accepted =
          (options.totpAccepted ?? true) &&
          code === '123456';

        return {
          accepted,
          timeStep: accepted
            ? options.timeStep === undefined
              ? TEST_TIME_STEP
              : options.timeStep
            : null,
        };
      },
    },

    users: {
      findById: async (userId) => {
        assert.equal(userId, TEST_USER_ID);

        if (options.userExists === false) {
          return null;
        }

        return User.create({
          id: user.id,
          email: user.email,
          displayName: user.displayName,
          status: currentUserStatus,
        });
      },

      findByNormalizedEmail: async () => user,

      existsByNormalizedEmail: async () => true,

      save: async () => undefined,
    },

    userStatus: {
      transitionStatus: async (
        userId,
        expectedStatus,
        nextStatus,
      ) => {
        statusTransitions += 1;

        assert.equal(userId, TEST_USER_ID);
        assert.equal(expectedStatus, 'MFA_VERIFIED');
        assert.equal(nextStatus, 'ACTIVE');

        if (options.activationResult === false) {
          return false;
        }

        currentUserStatus = nextStatus;

        return true;
      },
    },

    sessions: {
      create: async (input) => {
        sessionCreations += 1;

        assert.equal(input.userId, TEST_USER_ID);

        if (options.failSessionCreation) {
          throw new Error('SESSION_CREATION_FAILURE_TEST');
        }
      },

      isActive: async () => true,
    },

    refreshTokens: {
      create: async (input) => {
        refreshTokenCreations += 1;

        assert.equal(input.sessionId.length > 0, true);

        if (options.failRefreshTokenCreation) {
          throw new Error('REFRESH_TOKEN_CREATION_FAILURE_TEST');
        }
      },

      rotate: async () => ({
        status: 'INVALID',
      }),
    },

    authorization: {
      findEffectiveAuthorization: async (userId) => {
        assert.equal(userId, TEST_USER_ID);

        return {
          roles: ['ROOT_ADMIN'],
          permissions: ['users.create'],
        };
      },
    },

    tokenGenerator: {
      generate: () => TEST_REFRESH_TOKEN,
    },

    tokenHasher: {
      hash: (token) => {
        /*
         * El caso de uso hashea el challengeToken para validar el
         * desafío y el refreshToken para persistir solo su hash.
         */
        if (token === TEST_CHALLENGE_TOKEN) {
          return Buffer.from('test-challenge-token-hash');
        }

        if (token === TEST_REFRESH_TOKEN) {
          return TEST_TOKEN_HASH;
        }

        throw new Error('UNEXPECTED_TOKEN_TO_HASH');
      },
    },

    accessTokenIssuer: {
      issue: async (input) => {
        assert.equal(input.userId, TEST_USER_ID);
        assert.ok(input.sessionId);

        return {
          accessToken: TEST_ACCESS_TOKEN,
          expiresAtUtc: new Date(
            '2027-01-01T00:00:00.000Z',
          ),
        };
      },
    },

    challengeEngine: harness.challengeEngine,

    audit: {
      record: async (entry, context) => {
        auditCalls += 1;

        await harness.audit.record(entry, context);
      },
    },

    sessionTtlDays: 30,
    refreshTokenTtlDays: 7,
  };

  const useCase = new CompleteLoginMfaUseCase(dependencies);

  return {
    useCase,
    state: harness.state,

    statusTransitions: () => statusTransitions,
    sessionCreations: () => sessionCreations,
    refreshTokenCreations: () => refreshTokenCreations,
    totpVerifications: () => totpVerifications,
    acceptedStepCalls: () => acceptedStepCalls,
    auditCalls: () => auditCalls,

    currentUserStatus: () => currentUserStatus,
  };
}

function execute(fixture: ReturnType<typeof createFixture>) {
  return fixture.useCase.execute({
    challengeToken: TEST_CHALLENGE_TOKEN,
    code: '123456',
  });
}

test('01. Activa MFA_VERIFIED al completar el primer inicio de sesión MFA', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
  });

  const result = await execute(fixture);

  assert.equal(result.userId, TEST_USER_ID);
  assert.equal(result.accessToken, TEST_ACCESS_TOKEN);
  assert.equal(result.refreshToken, TEST_REFRESH_TOKEN);

  assert.equal(fixture.statusTransitions(), 1);
  assert.equal(fixture.currentUserStatus(), 'ACTIVE');

  assert.equal(fixture.sessionCreations(), 1);
  assert.equal(fixture.refreshTokenCreations(), 1);

  assert.equal(fixture.state.consumed, true);
  assert.equal(fixture.state.commits, 1);

  assert.ok(
    fixture.state.auditEntries.some(
      (entry) =>
        entry.eventType === 'IDENTITY.USER_ACTIVATED',
    ),
  );

  assert.ok(
    fixture.state.auditEntries.some(
      (entry) =>
        entry.eventType === 'IDENTITY.LOGIN_MFA_COMPLETED',
    ),
  );
});

test('02. Un usuario ACTIVE no necesita otra transición de estado', async () => {
  const fixture = createFixture({
    userStatus: 'ACTIVE',
  });

  const result = await execute(fixture);

  assert.equal(result.userId, TEST_USER_ID);

  assert.equal(fixture.statusTransitions(), 0);
  assert.equal(fixture.currentUserStatus(), 'ACTIVE');

  assert.equal(fixture.sessionCreations(), 1);
  assert.equal(fixture.refreshTokenCreations(), 1);

  assert.equal(fixture.state.consumed, true);
});

test('03. Un código TOTP incorrecto no activa al usuario', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
    totpAccepted: false,
  });

  await assert.rejects(
    () => execute(fixture),
  );

  assert.equal(fixture.statusTransitions(), 0);
  assert.equal(fixture.currentUserStatus(), 'MFA_VERIFIED');

  assert.equal(fixture.sessionCreations(), 0);
  assert.equal(fixture.refreshTokenCreations(), 0);

  assert.equal(fixture.state.consumed, false);
  assert.equal(fixture.state.failedAttempts, 1);
});

test('04. Un intervalo TOTP reutilizado no activa al usuario', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
    acceptedStep: false,
  });

  await assert.rejects(
    () => execute(fixture),
  );

  assert.equal(fixture.acceptedStepCalls(), 1);

  assert.equal(fixture.statusTransitions(), 0);
  assert.equal(fixture.currentUserStatus(), 'MFA_VERIFIED');

  assert.equal(fixture.sessionCreations(), 0);
  assert.equal(fixture.refreshTokenCreations(), 0);

  assert.equal(fixture.state.consumed, false);
});

test('05. No crea una sesión si falla la activación del usuario', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
    activationResult: false,
  });

  await assert.rejects(
    () => execute(fixture),
  );

  assert.equal(fixture.statusTransitions(), 1);

  assert.equal(fixture.sessionCreations(), 0);
  assert.equal(fixture.refreshTokenCreations(), 0);

  assert.equal(fixture.state.consumed, false);
});

test('06. Revierte la transacción si falla la creación de sesión', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
    failSessionCreation: true,
  });

  await assert.rejects(
    () => execute(fixture),
    /SESSION_CREATION_FAILURE_TEST/,
  );

  assert.equal(fixture.statusTransitions(), 1);
  assert.equal(fixture.sessionCreations(), 1);

  assert.equal(fixture.refreshTokenCreations(), 0);

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});

test('07. No permite completar MFA cuando el usuario no existe', async () => {
  const fixture = createFixture({
    userExists: false,
  });

  await assert.rejects(
    () => execute(fixture),
  );

  assert.equal(fixture.statusTransitions(), 0);
  assert.equal(fixture.sessionCreations(), 0);
  assert.equal(fixture.refreshTokenCreations(), 0);

  assert.equal(fixture.state.consumed, false);
});

test('08. No permite iniciar sesión con un intervalo TOTP nulo', async () => {
  const fixture = createFixture({
    timeStep: null,
  });

  await assert.rejects(
    () => execute(fixture),
  );

  assert.equal(fixture.statusTransitions(), 0);
  assert.equal(fixture.sessionCreations(), 0);
  assert.equal(fixture.refreshTokenCreations(), 0);
});

test('09. Revierte la transacción si falla la creación del refresh token', async () => {
  const fixture = createFixture({
    userStatus: 'MFA_VERIFIED',
    failRefreshTokenCreation: true,
  });

  await assert.rejects(
    () => execute(fixture),
    /REFRESH_TOKEN_CREATION_FAILURE_TEST/,
  );

  assert.equal(fixture.statusTransitions(), 1);
  assert.equal(fixture.sessionCreations(), 1);
  assert.equal(fixture.refreshTokenCreations(), 1);

  assert.equal(fixture.state.rollbacks, 1);
  assert.equal(fixture.state.consumed, false);
});
