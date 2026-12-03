
import { createHash } from 'node:crypto';

import {
  CompleteAuthChallengeUseCase,
} from '../../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
} from '../../../modules/identity/application/ports/auth-challenge.repository.port.js';

import type {
  TokenHasher,
} from '../../../modules/identity/application/use-cases/login.use-case.js';

import type {
  SecurityAuditEntry,
  SecurityAuditPort,
} from '../../../shared/application/ports/security-audit.port.js';

import type {
  TransactionContext,
} from '../../../shared/application/ports/transaction-context.port.js';

import type {
  UnitOfWorkPort,
} from '../../../shared/application/ports/unit-of-work.port.js';

export const TEST_CHALLENGE_TOKEN = 'A'.repeat(43);

export const TEST_USER_ID =
  '11111111-1111-4111-8111-111111111111';

export const TEST_METHOD_ID =
  '22222222-2222-4222-8222-222222222222';

export const TEST_CONTEXT: TransactionContext = {
  transactionId: 'test-transaction',
};

export const DEFAULT_CHALLENGE: AuthChallengeRecord = {
  challengeId: '33333333-3333-4333-8333-333333333333',
  userId: TEST_USER_ID,
  challengeType: 'MFA_ENROLLMENT',
  failedAttempts: 0,
  maxAttempts: 5,
  isConsumed: false,
  isExpired: false,
};

interface HarnessOptions {
  readonly challenge?: AuthChallengeRecord | null;
  readonly failAudit?: boolean;
}

export function createMfaChallengeHarness(
  options: HarnessOptions = {},
) {
  const currentChallenge =
    options.challenge === undefined
      ? DEFAULT_CHALLENGE
      : options.challenge;

  const state = {
    failedAttempts: currentChallenge?.failedAttempts ?? 0,
    consumed: currentChallenge?.isConsumed ?? false,
    consumeCalls: 0,
    transactionCalls: 0,
    commits: 0,
    rollbacks: 0,
    auditEntries: [] as SecurityAuditEntry[],
  };

  const authChallenges: AuthChallengeRepositoryPort = {
    create: async () => {
      throw new Error('No se esperaba crear un desafío en esta prueba.');
    },

    findByTokenHash: async () => {
      if (!currentChallenge) {
        return null;
      }

      return {
        ...currentChallenge,
        failedAttempts: state.failedAttempts,
        isConsumed: state.consumed,
      };
    },

    findByTokenHashForUpdate: async () => {
      if (!currentChallenge) {
        return null;
      }

      return {
        ...currentChallenge,
        failedAttempts: state.failedAttempts,
        isConsumed: state.consumed,
      };
    },

    registerFailedAttempt: async () => {
      state.failedAttempts += 1;
    },

    consume: async () => {
      state.consumeCalls += 1;

      if (
        !currentChallenge ||
        state.consumed ||
        state.failedAttempts >= currentChallenge.maxAttempts
      ) {
        return false;
      }

      state.consumed = true;

      return true;
    },
  };

  const tokenHasher: TokenHasher = {
    hash: (token: string): Buffer => {
      if (token !== TEST_CHALLENGE_TOKEN) {
        throw new Error('INVALID_TOKEN');
      }

      return createHash('sha256')
        .update(token, 'utf8')
        .digest();
    },
  };

  const unitOfWork: UnitOfWorkPort = {
    execute: async <T>(
      operation: (context: TransactionContext) => Promise<T>,
    ): Promise<T> => {
      state.transactionCalls += 1;

      try {
        const result = await operation(TEST_CONTEXT);

        state.commits += 1;

        return result;
      } catch (error) {
        state.rollbacks += 1;

        throw error;
      }
    },
  };

  const audit: SecurityAuditPort = {
    record: async (entry) => {
      state.auditEntries.push(entry);

      if (options.failAudit) {
        throw new Error('AUDIT_FAILURE_TEST');
      }
    },
  };

  const challengeEngine = new CompleteAuthChallengeUseCase({
    authChallenges,
    tokenHasher,
    unitOfWork,
    audit,
  });

  return {
    state,
    authChallenges,
    tokenHasher,
    unitOfWork,
    audit,
    challengeEngine,
  };
}
