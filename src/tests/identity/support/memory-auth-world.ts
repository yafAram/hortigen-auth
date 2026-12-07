import { randomUUID } from 'node:crypto';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
  AuthChallengeType,
  CreateAuthChallengeInput,
  CreatedAuthChallenge,
} from '../../../modules/identity/application/ports/auth-challenge.repository.port.js';

import type {
  ChangePasswordPersistenceInput,
  UserCredentialRecord,
  UserCredentialRepositoryPort,
} from '../../../modules/identity/application/ports/user-credential.repository.port.js';

import type {
  SessionRevocationRepositoryPort,
  SessionRevokeReason,
} from '../../../modules/identity/application/ports/session-revocation.repository.port.js';

import type { PasswordHasherPort } from '../../../modules/identity/application/ports/password-hasher.port.js';
import type { UserRepositoryPort } from '../../../modules/identity/application/ports/user.repository.port.js';

import type { SecurityAuditEntry, SecurityAuditPort } from '../../../shared/application/ports/security-audit.port.js';
import type { TransactionContext } from '../../../shared/application/ports/transaction-context.port.js';
import type { UnitOfWorkPort } from '../../../shared/application/ports/unit-of-work.port.js';

import type { UserStatus } from '../../../modules/identity/domain/user-status.js';

import { User } from '../../../modules/identity/domain/user.entity.js';

interface ChallengeRow {
  challengeId: string;
  userId: string;
  challengeType: AuthChallengeType;
  tokenHashHex: string;
  failedAttempts: number;
  maxAttempts: number;
  consumed: boolean;
  expired: boolean;
}

interface WorldState {
  challenges: Map<string, ChallengeRow>;
  credential: UserCredentialRecord;
  userStatus: UserStatus;
  revokedSessions: Array<{ userId: string; reason: SessionRevokeReason }>;
  audits: SecurityAuditEntry[];
}

function cloneState(state: WorldState): WorldState {
  return {
    challenges: new Map(
      [...state.challenges].map(([key, row]) => [key, { ...row }]),
    ),
    credential: { ...state.credential },
    userStatus: state.userStatus,
    revokedSessions: state.revokedSessions.map((entry) => ({ ...entry })),
    audits: state.audits.map((entry) => ({ ...entry })),
  };
}

/**
 * Mundo en memoria con semántica transaccional real:
 * al fallar una operación se restaura la instantánea previa, y las
 * transacciones se serializan (simula el UPDLOCK de SQL Server).
 *
 * Valida la lógica de los casos de uso. NO sustituye las pruebas
 * contra SQL Server (ver auth-challenge.sqlserver.integration.test.ts).
 */
export class MemoryAuthWorld {
  public static readonly OLD_PASSWORD = 'Temporary-Password-001!';
  public static readonly EMAIL = 'operator@hortigen.local';

  public state: WorldState;

  public commits = 0;
  public rollbacks = 0;

  /** Fuerza que consume() no afecte ninguna fila. */
  public forceConsumeConflict = false;

  /** Fuerza que changePassword() detecte un cambio concurrente. */
  public forceCredentialConflict = false;

  public readonly userId = randomUUID();

  private lockTail: Promise<void> = Promise.resolve();

  public constructor(status: UserStatus = 'MFA_ENROLLMENT_REQUIRED') {
    this.state = {
      challenges: new Map(),
      credential: {
        userId: this.userId,
        passwordHash: `hash:${MemoryAuthWorld.OLD_PASSWORD}`,
        passwordAlgorithm: 'ARGON2ID',
        mustChangePassword: true,
      },
      userStatus: status,
      revokedSessions: [],
      audits: [],
    };
  }

  public seedChallenge(
    tokenHash: Buffer,
    overrides: Partial<ChallengeRow> = {},
  ): ChallengeRow {
    const row: ChallengeRow = {
      challengeId: randomUUID(),
      userId: this.userId,
      challengeType: 'PASSWORD_CHANGE',
      tokenHashHex: tokenHash.toString('hex'),
      failedAttempts: 0,
      maxAttempts: 5,
      consumed: false,
      expired: false,
      ...overrides,
    };

    this.state.challenges.set(row.tokenHashHex, row);

    return row;
  }

  public challengeById(challengeId: string): ChallengeRow | undefined {
    return [...this.state.challenges.values()].find(
      (row) => row.challengeId === challengeId,
    );
  }

  public challengesOfType(type: AuthChallengeType): ChallengeRow[] {
    return [...this.state.challenges.values()].filter(
      (row) => row.challengeType === type,
    );
  }

  public readonly unitOfWork: UnitOfWorkPort = {
    execute: async <T>(
      operation: (context: TransactionContext) => Promise<T>,
    ): Promise<T> => {
      const previous = this.lockTail;

      let release!: () => void;

      this.lockTail = new Promise<void>((resolve) => {
        release = resolve;
      });

      await previous;

      const snapshot = cloneState(this.state);

      try {
        const result = await operation({ transactionId: randomUUID() });

        this.commits += 1;

        return result;
      } catch (error) {
        this.state = snapshot;
        this.rollbacks += 1;

        throw error;
      } finally {
        release();
      }
    },
  };

  public readonly authChallenges: AuthChallengeRepositoryPort = {
    create: async (
      input: CreateAuthChallengeInput,
    ): Promise<CreatedAuthChallenge> => {
      for (const row of this.state.challenges.values()) {
        if (
          row.userId === input.userId &&
          row.challengeType === input.challengeType &&
          !row.consumed
        ) {
          row.consumed = true;
        }
      }
      
      const row = this.seedChallenge(input.tokenHash, {
        userId: input.userId,
        challengeType: input.challengeType,
      });

      return {
        challengeId: row.challengeId,
        expiresAtUtc: new Date(Date.now() + 5 * 60 * 1000),
      };
    },

    findByTokenHash: async (
      tokenHash: Buffer,
    ): Promise<AuthChallengeRecord | null> => {
      const row = this.state.challenges.get(tokenHash.toString('hex'));

      if (!row) {
        return null;
      }

      return {
        challengeId: row.challengeId,
        userId: row.userId,
        challengeType: row.challengeType,
        failedAttempts: row.failedAttempts,
        maxAttempts: row.maxAttempts,
        isConsumed: row.consumed,
        isExpired: row.expired,
      };
    },

    findByTokenHashForUpdate: async (
      tokenHash: Buffer,
    ): Promise<AuthChallengeRecord | null> => {
      const row = this.state.challenges.get(tokenHash.toString('hex'));

      if (!row) {
        return null;
      }

      return {
        challengeId: row.challengeId,
        userId: row.userId,
        challengeType: row.challengeType,
        failedAttempts: row.failedAttempts,
        maxAttempts: row.maxAttempts,
        isConsumed: row.consumed,
        isExpired: row.expired,
      };
    },

    registerFailedAttempt: async (challengeId: string): Promise<void> => {
      const row = this.challengeById(challengeId);

      if (row && !row.consumed && row.failedAttempts < row.maxAttempts) {
        row.failedAttempts += 1;
      }
    },

    consume: async (challengeId: string): Promise<boolean> => {
      const row = this.challengeById(challengeId);

      if (
        this.forceConsumeConflict ||
        !row ||
        row.consumed ||
        row.expired ||
        row.failedAttempts >= row.maxAttempts
      ) {
        return false;
      }

      row.consumed = true;

      return true;
    },
  };

  public readonly credentials: UserCredentialRepositoryPort = {
    findByUserId: async (): Promise<UserCredentialRecord> => ({
      ...this.state.credential,
    }),

    save: async (): Promise<void> => undefined,

    changePassword: async (
      input: ChangePasswordPersistenceInput,
    ): Promise<boolean> => {
      if (
        this.forceCredentialConflict ||
        this.state.credential.passwordHash !== input.expectedPreviousHash
      ) {
        return false;
      }

      this.state.credential = {
        ...this.state.credential,
        passwordHash: input.newPasswordHash,
        mustChangePassword: false,
      };

      return true;
    },
  };

  public readonly users: UserRepositoryPort = {
    findById: async (): Promise<User | null> => this.buildUser(),

    findByNormalizedEmail: async (): Promise<User | null> => this.buildUser(),

    existsByNormalizedEmail: async (): Promise<boolean> => true,

    save: async (): Promise<void> => undefined,
  };

  public readonly sessionRevocation: SessionRevocationRepositoryPort = {
  revokeAllForUser: async (
    userId: string,
    reason: SessionRevokeReason,
  ): Promise<number> => {
    this.state.revokedSessions.push({ userId, reason });

    return 2;
  },

  revokeSession: async (
    _sessionId: string,
    userId: string,
    reason: SessionRevokeReason,
  ): Promise<boolean> => {
    this.state.revokedSessions.push({ userId, reason });

    return true;
  },
};

  public readonly audit: SecurityAuditPort = {
    record: async (entry: SecurityAuditEntry): Promise<void> => {
      this.state.audits.push(entry);
    },
  };

  public readonly passwordHasher: PasswordHasherPort = {
    hash: async (plainText: string): Promise<string> => `hash:${plainText}`,

    verify: async (
      passwordHash: string,
      plainText: string,
    ): Promise<boolean> => passwordHash === `hash:${plainText}`,

    needsRehash: (): boolean => false,
  };

  private buildUser(): User {
    return User.create({
      id: this.userId,
      email: MemoryAuthWorld.EMAIL,
      displayName: 'Operator Test',
      status: this.state.userStatus,
    });
  }
}
