
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, test } from 'node:test';

import {
  InvalidSessionIdentityError,
  LogoutSessionUseCase,
} from '../../modules/identity/application/use-cases/logout-session.use-case.js';

import type {
  SessionRevocationRepositoryPort,
} from '../../modules/identity/application/ports/session-revocation.repository.port.js';

import type {
  SecurityAuditEntry,
  SecurityAuditPort,
} from '../../shared/application/ports/security-audit.port.js';

import type {
  TransactionContext,
} from '../../shared/application/ports/transaction-context.port.js';

import type {
  UnitOfWorkPort,
} from '../../shared/application/ports/unit-of-work.port.js';

describe('HORTIGEN AUTH | LogoutSessionUseCase', () => {
  test('01. Revoca la sesión actual y registra auditoría', async () => {
    const userId = randomUUID();
    const sessionId = randomUUID();

    const auditEntries: SecurityAuditEntry[] = [];

    let revokedSessionId: string | null = null;
    let revokedUserId: string | null = null;
    let revokedReason: string | null = null;

    const sessionRevocation: SessionRevocationRepositoryPort = {
      revokeAllForUser: async () => 0,

      revokeSession: async (
        receivedSessionId,
        receivedUserId,
        reason,
      ) => {
        revokedSessionId = receivedSessionId;
        revokedUserId = receivedUserId;
        revokedReason = reason;

        return true;
      },
    };

    const audit: SecurityAuditPort = {
      record: async (entry) => {
        auditEntries.push(entry);
      },
    };

    const unitOfWork: UnitOfWorkPort = {
      execute: async <T>(
        operation: (
          context: TransactionContext,
        ) => Promise<T>,
      ): Promise<T> => {
        return operation({
          transactionId: 'logout-test-transaction',
        });
      },
    };

    const useCase = new LogoutSessionUseCase({
      sessionRevocation,
      unitOfWork,
      audit,
    });

    await useCase.execute({
      userId,
      sessionId,
    });

    assert.equal(revokedSessionId, sessionId);
    assert.equal(revokedUserId, userId);
    assert.equal(revokedReason, 'LOGOUT');

    assert.equal(auditEntries.length, 1);
    assert.equal(
      auditEntries[0]?.eventType,
      'IDENTITY.SESSION_LOGOUT',
    );
    assert.equal(
      auditEntries[0]?.resourceId,
      sessionId,
    );
    assert.equal(
      auditEntries[0]?.result,
      'SUCCESS',
    );
  });

  test('02. Rechaza identificadores inválidos sin acceder a SQL', async () => {
    let repositoryCalls = 0;

    const sessionRevocation: SessionRevocationRepositoryPort = {
      revokeAllForUser: async () => 0,

      revokeSession: async () => {
        repositoryCalls += 1;
        return true;
      },
    };

    const audit: SecurityAuditPort = {
      record: async () => undefined,
    };

    const unitOfWork: UnitOfWorkPort = {
      execute: async <T>(
        operation: (
          context: TransactionContext,
        ) => Promise<T>,
      ): Promise<T> => {
        return operation({
          transactionId: 'logout-invalid-test',
        });
      },
    };

    const useCase = new LogoutSessionUseCase({
      sessionRevocation,
      unitOfWork,
      audit,
    });

    await assert.rejects(
      () =>
        useCase.execute({
          userId: 'invalid-user-id',
          sessionId: randomUUID(),
        }),
      InvalidSessionIdentityError,
    );

    assert.equal(repositoryCalls, 0);
  });

  test('03. Propaga el error de auditoría para permitir rollback', async () => {
    const userId = randomUUID();
    const sessionId = randomUUID();

    let revocationCalls = 0;

    const sessionRevocation: SessionRevocationRepositoryPort = {
      revokeAllForUser: async () => 0,

      revokeSession: async () => {
        revocationCalls += 1;
        return true;
      },
    };

    const audit: SecurityAuditPort = {
      record: async () => {
        throw new Error('Audit infrastructure failure');
      },
    };

    const unitOfWork: UnitOfWorkPort = {
      execute: async <T>(
        operation: (
          context: TransactionContext,
        ) => Promise<T>,
      ): Promise<T> => {
        return operation({
          transactionId: 'logout-audit-failure-test',
        });
      },
    };

    const useCase = new LogoutSessionUseCase({
      sessionRevocation,
      unitOfWork,
      audit,
    });

    await assert.rejects(
      () =>
        useCase.execute({
          userId,
          sessionId,
        }),
      /Audit infrastructure failure/,
    );

    assert.equal(revocationCalls, 1);
  });
});
