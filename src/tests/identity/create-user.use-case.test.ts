
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, test } from 'node:test';

import { CreateUserUseCase } from '../../modules/identity/application/use-cases/create-user.use-case.js';

import type { PasswordHasherPort } from '../../modules/identity/application/ports/password-hasher.port.js';
import type { UserRepositoryPort } from '../../modules/identity/application/ports/user.repository.port.js';
import type {
  UserCredentialRecord,
  UserCredentialRepositoryPort,
} from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { UserHierarchyRepositoryPort } from '../../modules/identity/application/ports/user-hierarchy.repository.port.js';

import type {
  SecurityAuditEntry,
  SecurityAuditPort,
} from '../../shared/application/ports/security-audit.port.js';

import type { TransactionContext } from '../../shared/application/ports/transaction-context.port.js';
import type { UnitOfWorkPort } from '../../shared/application/ports/unit-of-work.port.js';

import { User } from '../../modules/identity/domain/user.entity.js';

import {
  EmailAlreadyExistsError,
  InvalidUserDataError,
  UserNotEligibleToCreateUsersError,
} from '../../modules/identity/domain/identity.errors.js';

import type { UserStatus } from '../../modules/identity/domain/user-status.js';

interface HierarchyEntry {
  readonly managerUserId: string;
  readonly userId: string;
}

interface TransactionChanges {
  readonly users: Map<string, User>;
  readonly credentials: Map<string, UserCredentialRecord>;
  readonly hierarchy: HierarchyEntry[];
  readonly audits: SecurityAuditEntry[];
}

/**
 * Almacén transaccional en memoria.
 *
 * Los cambios solamente se publican al confirmar.
 * Si hay un error, los cambios pendientes se descartan.
 */
class MemoryTransactionStore {
  public readonly users = new Map<string, User>();
  public readonly credentials = new Map<string, UserCredentialRecord>();
  public readonly hierarchy: HierarchyEntry[] = [];
  public readonly audits: SecurityAuditEntry[] = [];

  private readonly pending = new WeakMap<
    TransactionContext,
    TransactionChanges
  >();

  public begin(): TransactionContext {
    const context: TransactionContext = {
      transactionId: randomUUID(),
    };

    this.pending.set(context, {
      users: new Map(),
      credentials: new Map(),
      hierarchy: [],
      audits: [],
    });

    return context;
  }

  public changes(context: TransactionContext): TransactionChanges {
    const changes = this.pending.get(context);

    if (!changes) {
      throw new Error('Transacción de prueba inexistente.');
    }

    return changes;
  }

  public findUser(
    userId: string,
    context?: TransactionContext,
  ): User | null {
    if (context) {
      const staged = this.changes(context).users.get(userId);

      if (staged) {
        return staged;
      }
    }

    return this.users.get(userId) ?? null;
  }

  public allUsers(context?: TransactionContext): User[] {
    const result = new Map(this.users);

    if (context) {
      for (const [id, user] of this.changes(context).users) {
        result.set(id, user);
      }
    }

    return [...result.values()];
  }

  public commit(context: TransactionContext): void {
    const changes = this.changes(context);

    // Simula la restricción UNIQUE de NormalizedEmail.
    for (const candidate of changes.users.values()) {
      const duplicate = [...this.users.values()].some(
        (existing) =>
          existing.normalizedEmail === candidate.normalizedEmail,
      );

      if (duplicate) {
        throw new EmailAlreadyExistsError();
      }
    }

    for (const [id, user] of changes.users) {
      this.users.set(id, user);
    }

    for (const [id, credential] of changes.credentials) {
      this.credentials.set(id, credential);
    }

    this.hierarchy.push(...changes.hierarchy);
    this.audits.push(...changes.audits);

    this.pending.delete(context);
  }

  public rollback(context: TransactionContext): void {
    this.pending.delete(context);
  }

  public seedUser(user: User): void {
    this.users.set(user.id, user);
  }
}

class MemoryUnitOfWork implements UnitOfWorkPort {
  public executions = 0;
  public commits = 0;
  public rollbacks = 0;

  public constructor(
    private readonly store: MemoryTransactionStore,
  ) {}

  public async execute<T>(
    operation: (context: TransactionContext) => Promise<T>,
  ): Promise<T> {
    const context = this.store.begin();

    this.executions += 1;

    try {
      const result = await operation(context);

      this.store.commit(context);
      this.commits += 1;

      return result;
    } catch (error) {
      this.store.rollback(context);
      this.rollbacks += 1;

      throw error;
    }
  }
}

class MemoryUserRepository implements UserRepositoryPort {
  public constructor(
    private readonly store: MemoryTransactionStore,
  ) {}

  public async findById(
    userId: string,
    context?: TransactionContext,
  ): Promise<User | null> {
    return this.store.findUser(userId, context);
  }

  public async findByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext,
  ): Promise<User | null> {
    return (
      this.store
        .allUsers(context)
        .find(
          (user) =>
            user.normalizedEmail === normalizedEmail.trim().toLowerCase(),
        ) ?? null
    );
  }

  public async existsByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext,
  ): Promise<boolean> {
    return (
      await this.findByNormalizedEmail(normalizedEmail, context)
    ) !== null;
  }

  public async save(
    user: User,
    context?: TransactionContext,
  ): Promise<void> {
    if (!context) {
      throw new Error('La persistencia requiere una transacción.');
    }

    this.store.changes(context).users.set(user.id, user);
  }
}

class MemoryCredentialRepository
  implements UserCredentialRepositoryPort {

  public constructor(
    private readonly store: MemoryTransactionStore,
  ) {}

  public async findByUserId(
    userId: string,
    context?: TransactionContext,
  ): Promise<UserCredentialRecord | null> {
    if (context) {
      const staged = this.store.changes(context).credentials.get(userId);

      if (staged) {
        return staged;
      }
    }

    return this.store.credentials.get(userId) ?? null;
  }

  public async save(
    credentials: UserCredentialRecord,
    context?: TransactionContext,
  ): Promise<void> {
    if (!context) {
      throw new Error('La persistencia requiere una transacción.');
    }

    this.store.changes(context).credentials.set(
      credentials.userId,
      credentials,
    );
  }

  public async changePassword(): Promise<boolean> {
    throw new Error('No se esperaba changePassword en esta prueba.');
  }
}

class MemoryHierarchyRepository
  implements UserHierarchyRepositoryPort {

  public failWith: Error | null = null;

  public constructor(
    private readonly store: MemoryTransactionStore,
  ) {}

  public async addUserUnderManager(
    managerUserId: string,
    userId: string,
    context: TransactionContext,
  ): Promise<void> {
    if (this.failWith) {
      throw this.failWith;
    }

    this.store.changes(context).hierarchy.push({
      managerUserId,
      userId,
    });
  }
}

class MemoryAuditRepository implements SecurityAuditPort {
  public failWith: Error | null = null;

  public constructor(
    private readonly store: MemoryTransactionStore,
  ) {}

  public async record(
    entry: SecurityAuditEntry,
    context: TransactionContext,
  ): Promise<void> {
    if (this.failWith) {
      throw this.failWith;
    }

    this.store.changes(context).audits.push(entry);
  }
}

class MemoryPasswordHasher implements PasswordHasherPort {
  public calls = 0;
  public failWith: Error | null = null;

  public async hash(plainText: string): Promise<string> {
    this.calls += 1;

    if (this.failWith) {
      throw this.failWith;
    }

    // Hash simulado. No se utiliza para autenticación real.
    return `argon2id-test-hash-${Buffer.byteLength(plainText, 'utf8')}`;
  }

  public async verify(): Promise<boolean> {
    return false;
  }

  public needsRehash(): boolean {
    return false;
  }
}

interface Fixture {
  readonly store: MemoryTransactionStore;
  readonly unitOfWork: MemoryUnitOfWork;
  readonly users: MemoryUserRepository;
  readonly credentials: MemoryCredentialRepository;
  readonly hierarchy: MemoryHierarchyRepository;
  readonly audit: MemoryAuditRepository;
  readonly hasher: MemoryPasswordHasher;
  readonly useCase: CreateUserUseCase;
  readonly actorId: string;
}

function createFixture(
  actorStatus: UserStatus = 'ACTIVE',
): Fixture {
  const store = new MemoryTransactionStore();
  const unitOfWork = new MemoryUnitOfWork(store);

  const users = new MemoryUserRepository(store);
  const credentials = new MemoryCredentialRepository(store);
  const hierarchy = new MemoryHierarchyRepository(store);
  const audit = new MemoryAuditRepository(store);
  const hasher = new MemoryPasswordHasher();

  const actorId = randomUUID();

  store.seedUser(
    User.create({
      id: actorId,
      email: 'root@hortigen.local',
      displayName: 'Root Administrator',
      status: actorStatus,
    }),
  );

  const useCase = new CreateUserUseCase({
    users,
    credentials,
    hierarchy,
    audit,
    unitOfWork,
    passwordHasher: hasher,
  });

  return {
    store,
    unitOfWork,
    users,
    credentials,
    hierarchy,
    audit,
    hasher,
    useCase,
    actorId,
  };
}

function createInput(
  actorUserId: string,
  overrides: Partial<{
    email: string;
    displayName: string;
    temporaryPassword: string;
  }> = {},
) {
  return {
    actorUserId,
    email: overrides.email ?? 'operator@hortigen.local',
    displayName: overrides.displayName ?? 'Operator Test',
    temporaryPassword:
      overrides.temporaryPassword ?? 'Temporary-Password-2026!',
  };
}

describe('HORTIGEN | CreateUserUseCase', () => {
  test('01. Crea usuario, credencial, jerarquía y auditoría correctamente', async () => {
    const fixture = createFixture();

    const result = await fixture.useCase.execute(
      createInput(fixture.actorId),
    );

    assert.equal(result.status, 'MFA_ENROLLMENT_REQUIRED');
    assert.equal(result.managerUserId, fixture.actorId);
    assert.equal(result.email, 'operator@hortigen.local');

    const user = fixture.store.users.get(result.userId);
    const credential = fixture.store.credentials.get(result.userId);

    assert.ok(user);
    assert.ok(credential);

    assert.equal(user.normalizedEmail, 'operator@hortigen.local');
    assert.equal(user.managerUserId, fixture.actorId);

    assert.equal(credential.passwordAlgorithm, 'ARGON2ID');
    assert.equal(credential.mustChangePassword, true);
    assert.notEqual(
      credential.passwordHash,
      'Temporary-Password-2026!',
    );

    assert.equal(fixture.store.hierarchy.length, 1);
    assert.equal(fixture.store.audits.length, 1);
    assert.equal(fixture.unitOfWork.commits, 1);
    assert.equal(fixture.unitOfWork.rollbacks, 0);
  });

  test('02. Rechaza contraseña menor de 12 caracteres', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            temporaryPassword: 'Short-123!',
          }),
        ),
      InvalidUserDataError,
    );

    assert.equal(fixture.hasher.calls, 0);
    assert.equal(fixture.unitOfWork.executions, 0);
    assert.equal(fixture.store.users.size, 1);
  });

  test('03. Rechaza contraseñas que exceden 1024 bytes UTF-8', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            temporaryPassword: 'ñ'.repeat(513),
          }),
        ),
      InvalidUserDataError,
    );

    assert.equal(fixture.hasher.calls, 0);
    assert.equal(fixture.unitOfWork.executions, 0);
  });

  test('04. Rechaza correos inválidos antes de hashear', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            email: 'correo-invalido',
          }),
        ),
      InvalidUserDataError,
    );

    assert.equal(fixture.hasher.calls, 0);
    assert.equal(fixture.unitOfWork.executions, 0);
  });

  test('05. Rechaza nombres que exceden el límite del dominio', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            displayName: 'A'.repeat(161),
          }),
        ),
      InvalidUserDataError,
    );

    assert.equal(fixture.hasher.calls, 0);
  });

  test('06. Rechaza un administrador inactivo', async () => {
    const fixture = createFixture('SUSPENDED');

    await assert.rejects(
      () => fixture.useCase.execute(createInput(fixture.actorId)),
      UserNotEligibleToCreateUsersError,
    );

    assert.equal(fixture.unitOfWork.rollbacks, 1);
    assert.equal(fixture.unitOfWork.commits, 0);
    assert.equal(fixture.store.users.size, 1);
    assert.equal(fixture.store.credentials.size, 0);
  });

  test('07. Rechaza correos duplicados', async () => {
    const fixture = createFixture();

    fixture.store.seedUser(
      User.create({
        id: randomUUID(),
        email: 'duplicate@hortigen.local',
        displayName: 'Existing User',
        status: 'ACTIVE',
      }),
    );

    await assert.rejects(
      () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            email: 'DUPLICATE@HORTIGEN.LOCAL',
          }),
        ),
      EmailAlreadyExistsError,
    );

    assert.equal(fixture.unitOfWork.rollbacks, 1);
    assert.equal(fixture.store.credentials.size, 0);
  });

  test('08. Un fallo del hasher no abre una transacción', async () => {
    const fixture = createFixture();

    fixture.hasher.failWith = new Error('HASHER_FAILURE_TEST');

    await assert.rejects(
      () => fixture.useCase.execute(createInput(fixture.actorId)),
      /HASHER_FAILURE_TEST/,
    );

    assert.equal(fixture.unitOfWork.executions, 0);
    assert.equal(fixture.store.credentials.size, 0);
  });

  test('09. Un fallo de jerarquía provoca rollback completo', async () => {
    const fixture = createFixture();

    fixture.hierarchy.failWith = new Error('HIERARCHY_FAILURE_TEST');

    await assert.rejects(
      () => fixture.useCase.execute(createInput(fixture.actorId)),
      /HIERARCHY_FAILURE_TEST/,
    );

    assert.equal(fixture.unitOfWork.rollbacks, 1);
    assert.equal(fixture.store.users.size, 1);
    assert.equal(fixture.store.credentials.size, 0);
    assert.equal(fixture.store.hierarchy.length, 0);
    assert.equal(fixture.store.audits.length, 0);
  });

  test('10. Un fallo de auditoría provoca rollback completo', async () => {
    const fixture = createFixture();

    fixture.audit.failWith = new Error('AUDIT_FAILURE_TEST');

    await assert.rejects(
      () => fixture.useCase.execute(createInput(fixture.actorId)),
      /AUDIT_FAILURE_TEST/,
    );

    assert.equal(fixture.unitOfWork.rollbacks, 1);
    assert.equal(fixture.store.users.size, 1);
    assert.equal(fixture.store.credentials.size, 0);
    assert.equal(fixture.store.hierarchy.length, 0);
    assert.equal(fixture.store.audits.length, 0);
  });

  test('11. Carga concurrente: registra 250 usuarios únicos', async () => {
    const fixture = createFixture();

    const total = 250;

    const results = await Promise.all(
      Array.from({ length: total }, (_, index) =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            email: `load-${index}@hortigen.local`,
            displayName: `Load User ${index}`,
          }),
        ),
      ),
    );

    assert.equal(results.length, total);
    assert.equal(fixture.store.users.size, total + 1);
    assert.equal(fixture.store.credentials.size, total);
    assert.equal(fixture.store.hierarchy.length, total);
    assert.equal(fixture.store.audits.length, total);
    assert.equal(fixture.unitOfWork.commits, total);
    assert.equal(fixture.unitOfWork.rollbacks, 0);
  });

  test('12. Carrera concurrente: solamente un registro gana el mismo correo', async () => {
    const fixture = createFixture();

    const attempts = 20;

    const results = await Promise.allSettled(
      Array.from({ length: attempts }, () =>
        fixture.useCase.execute(
          createInput(fixture.actorId, {
            email: 'race-condition@hortigen.local',
          }),
        ),
      ),
    );

    const successful = results.filter(
      (result) => result.status === 'fulfilled',
    );

    const rejected = results.filter(
      (result) => result.status === 'rejected',
    );

    assert.equal(successful.length, 1);
    assert.equal(rejected.length, attempts - 1);

    for (const result of rejected) {
      if (result.status === 'rejected') {
        assert.ok(
          result.reason instanceof EmailAlreadyExistsError,
        );
      }
    }

    assert.equal(fixture.store.credentials.size, 1);
    assert.equal(fixture.store.hierarchy.length, 1);
    assert.equal(fixture.store.audits.length, 1);
  });
});
