
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { describe, test } from 'node:test';

import { LoginUseCase, InvalidLoginError } from '../../modules/identity/application/use-cases/login.use-case.js';

import type { LoginUseCaseDependencies } from '../../modules/identity/application/use-cases/login.use-case.js';
import type { AuthChallengeType, CreatedAuthChallenge } from '../../modules/identity/application/ports/auth-challenge.repository.port.js';
import type { LoginAttemptState } from '../../modules/identity/application/ports/login-attempt.repository.port.js';
import type { UserCredentialRecord } from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { SecurityAuditEntry } from '../../shared/application/ports/security-audit.port.js';
import type { TransactionContext } from '../../shared/application/ports/transaction-context.port.js';

import { User } from '../../modules/identity/domain/user.entity.js';

const TEST_PASSWORD = 'Correct-Password-2026!';
const TEST_PASSWORD_HASH = 'argon2id-test-hash';
const DUMMY_PASSWORD_HASH = 'argon2id-dummy-test-hash';

interface Fixture {
  readonly useCase: LoginUseCase;
  readonly userId: string;

  readonly state: {
    passwordValid: boolean;
    lockoutEndAtUtc: Date | null;
    mustChangePassword: boolean;
    userStatus: 'MFA_ENROLLMENT_REQUIRED' | 'MFA_VERIFIED' | 'ACTIVE' | 'SUSPENDED' | 'DISABLED';
    successAllowed: boolean;
    failAudit: boolean;
    failChallenge: boolean;
    failWith: Error | null;
  };

  readonly calls: {
    normalizedEmails: string[];
    passwordVerifications: Array<{
      hash: string;
      password: string;
    }>;
    failedAttempts: string[];
    successfulAttempts: string[];
    challenges: Array<{
      userId: string;
      challengeType: AuthChallengeType;
      tokenHash: Buffer;
    }>;
    audits: SecurityAuditEntry[];
    transactions: number;
    commits: number;
    rollbacks: number;
  };
}

function createFixture(): Fixture {
  const userId = randomUUID();

  const state = {
    passwordValid: true,
    lockoutEndAtUtc: null as Date | null,
    mustChangePassword: false,
    userStatus: 'ACTIVE' as Fixture['state']['userStatus'],
    successAllowed: true,
    failAudit: false,
    failChallenge: false,
    failWith: null as Error | null,
  };

  const calls: Fixture['calls'] = {
    normalizedEmails: [],
    passwordVerifications: [],
    failedAttempts: [],
    successfulAttempts: [],
    challenges: [],
    audits: [],
    transactions: 0,
    commits: 0,
    rollbacks: 0,
  };

  const user = User.create({
    id: userId,
    email: 'operator@hortigen.local',
    displayName: 'Operator Test',
    status: 'ACTIVE',
  });

  const users: LoginUseCaseDependencies['users'] = {
    findById: async () => user,

    findByNormalizedEmail: async (email) => {
      calls.normalizedEmails.push(email);

      if (email !== user.normalizedEmail) {
        return null;
      }

      return User.create({
        id: userId,
        email: user.email,
        displayName: user.displayName,
        status: state.userStatus,
      });
    },

    existsByNormalizedEmail: async () => true,

    save: async () => undefined,
  };

  const credentials: LoginUseCaseDependencies['credentials'] = {
    findByUserId: async (): Promise<UserCredentialRecord> => ({
      userId,
      passwordHash: TEST_PASSWORD_HASH,
      passwordAlgorithm: 'ARGON2ID',
      mustChangePassword: state.mustChangePassword,
    }),

    save: async () => undefined,

    changePassword: async () => {
      throw new Error('No se esperaba changePassword en esta prueba.');
    },
  };

  const passwordHasher: LoginUseCaseDependencies['passwordHasher'] = {
    hash: async () => TEST_PASSWORD_HASH,

    verify: async (hash, password) => {
      calls.passwordVerifications.push({
        hash,
        password,
      });

      if (hash === DUMMY_PASSWORD_HASH) {
        return false;
      }

      return state.passwordValid;
    },

    needsRehash: () => false,
  };

  const loginAttempts: LoginUseCaseDependencies['loginAttempts'] = {
    findState: async (): Promise<LoginAttemptState> => ({
      failedLoginCount: 0,
      lockoutEndAtUtc: state.lockoutEndAtUtc,
    }),

    recordFailure: async (id) => {
      calls.failedAttempts.push(id);
    },

    recordSuccess: async (id) => {
      calls.successfulAttempts.push(id);
      return state.successAllowed;
    },
  };

  const authChallenges: LoginUseCaseDependencies['authChallenges'] = {
    create: async (input): Promise<CreatedAuthChallenge> => {
      if (state.failChallenge) {
        throw new Error('Simulated challenge persistence failure.');
      }

      calls.challenges.push(input);

      return {
        challengeId: randomUUID(),
        expiresAtUtc: new Date(Date.now() + 5 * 60 * 1000),
      };
    },

    findByTokenHash: async () => null,

    findByTokenHashForUpdate: async () => {
      throw new Error('No se esperaba findByTokenHashForUpdate en esta prueba.');
    },

    registerFailedAttempt: async () => {
      throw new Error('No se esperaba registerFailedAttempt en esta prueba.');
    },

    consume: async () => {
      throw new Error('No se esperaba consume en esta prueba.');
    },
  };

  const tokenGenerator: LoginUseCaseDependencies['tokenGenerator'] = {
    generate: () => 'A'.repeat(43),
  };

  const tokenHasher: LoginUseCaseDependencies['tokenHasher'] = {
    hash: () => Buffer.alloc(32, 7),
  };

  const unitOfWork: LoginUseCaseDependencies['unitOfWork'] = {
    execute: async <T>(
      operation: (context: TransactionContext) => Promise<T>,
    ): Promise<T> => {
      calls.transactions += 1;

      const context: TransactionContext = {
        transactionId: randomUUID(),
      };

      try {
        const result = await operation(context);
        calls.commits += 1;
        return result;
      } catch (error) {
        calls.rollbacks += 1;
        throw error;
      }
    },
  };

  const audit: LoginUseCaseDependencies['audit'] = {
    record: async (
      entry: SecurityAuditEntry,
      _context: TransactionContext,
    ) => {
      if (state.failAudit) {
        throw new Error('Simulated audit persistence failure.');
      }

      calls.audits.push(entry);
    },
  };

  const dependencies: LoginUseCaseDependencies = {
    users,
    credentials,
    passwordHasher,
    loginAttempts,
    authChallenges,
    tokenGenerator,
    tokenHasher,
    unitOfWork,
    audit,
    dummyPasswordHash: DUMMY_PASSWORD_HASH,
    maxFailedAttempts: 5,
    lockoutMinutes: 15,
  };

  return {
    useCase: new LoginUseCase(dependencies),
    userId,
    state,
    calls,
  };
}

function validInput() {
  return {
    email: 'operator@hortigen.local',
    password: TEST_PASSWORD,
  };
}

describe('HORTIGEN AUTH | LoginUseCase', () => {
  test('01. Autentica correctamente y emite un desafío LOGIN_MFA', async () => {
    const fixture = createFixture();

    const result = await fixture.useCase.execute(validInput());

    assert.equal(result.challengeType, 'LOGIN_MFA');
    assert.equal(result.challengeToken, 'A'.repeat(43));
    assert.ok(result.challengeId);
    assert.ok(result.expiresAtUtc instanceof Date);

    assert.equal(fixture.calls.challenges.length, 1);
    assert.equal(fixture.calls.successfulAttempts.length, 1);
    assert.equal(fixture.calls.commits, 1);
    assert.equal(fixture.calls.rollbacks, 0);

    assert.equal(
      fixture.calls.audits[0]?.eventType,
      'IDENTITY.LOGIN_CHALLENGE_ISSUED',
    );
  });

  test('02. Normaliza el correo antes de buscar al usuario', async () => {
    const fixture = createFixture();

    await fixture.useCase.execute({
      email: '  OPERATOR@HORTIGEN.LOCAL  ',
      password: TEST_PASSWORD,
    });

    assert.deepEqual(
      fixture.calls.normalizedEmails,
      ['operator@hortigen.local'],
    );
  });


  test('03. Rechaza contraseña incorrecta y registra intento fallido', async () => {
    const fixture = createFixture();

    fixture.state.passwordValid = false;

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      InvalidLoginError,
    );

    const failedAudit = fixture.calls.audits[0];

    assert.deepEqual(
      fixture.calls.failedAttempts,
      [fixture.userId],
    );

    assert.equal(failedAudit?.eventType, 'IDENTITY.LOGIN_FAILED');
    assert.equal(failedAudit?.result, 'FAILURE');
    assert.equal(failedAudit?.actorUserId, fixture.userId);
    assert.equal(failedAudit?.resourceType, 'USER');
    assert.equal(failedAudit?.resourceId, fixture.userId);
    assert.equal(failedAudit?.metadata, undefined);

    assert.equal(fixture.calls.challenges.length, 0);
    assert.equal(fixture.calls.commits, 1);
    assert.equal(fixture.calls.rollbacks, 0);
  });


  test('04. Usuario inexistente: verifica hash ficticio y rechaza', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute({
          email: 'unknown@hortigen.local',
          password: TEST_PASSWORD,
        }),
      InvalidLoginError,
    );

    assert.equal(
      fixture.calls.passwordVerifications.length,
      1,
    );

    assert.equal(
      fixture.calls.passwordVerifications[0]?.hash,
      DUMMY_PASSWORD_HASH,
    );

    assert.equal(fixture.calls.challenges.length, 0);
    assert.equal(fixture.calls.transactions, 0);
  });

  test('05. Rechaza una cuenta con bloqueo vigente', async () => {
    const fixture = createFixture();

    fixture.state.lockoutEndAtUtc = new Date(
      Date.now() + 10 * 60 * 1000,
    );

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      InvalidLoginError,
    );

    assert.equal(
      fixture.calls.passwordVerifications[0]?.hash,
      DUMMY_PASSWORD_HASH,
    );

    assert.equal(fixture.calls.challenges.length, 0);
    assert.equal(fixture.calls.transactions, 0);
  });

  test('06. Emite PASSWORD_CHANGE cuando la contraseña debe cambiarse', async () => {
    const fixture = createFixture();

    fixture.state.mustChangePassword = true;

    const result = await fixture.useCase.execute(validInput());

    assert.equal(result.challengeType, 'PASSWORD_CHANGE');
    assert.equal(
      fixture.calls.challenges[0]?.challengeType,
      'PASSWORD_CHANGE',
    );
  });

  test('07. Emite MFA_ENROLLMENT cuando el usuario debe registrar MFA', async () => {
    const fixture = createFixture();

    fixture.state.userStatus = 'MFA_ENROLLMENT_REQUIRED';

    const result = await fixture.useCase.execute(validInput());

    assert.equal(result.challengeType, 'MFA_ENROLLMENT');
  });

  test('08. Emite LOGIN_MFA para usuarios con MFA verificado', async () => {
    const fixture = createFixture();

    fixture.state.userStatus = 'MFA_VERIFIED';

    const result = await fixture.useCase.execute(validInput());

    assert.equal(result.challengeType, 'LOGIN_MFA');
  });

  test('09. No emite desafío si el usuario fue bloqueado concurrentemente', async () => {
    const fixture = createFixture();

    fixture.state.successAllowed = false;

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      InvalidLoginError,
    );

    assert.equal(fixture.calls.challenges.length, 0);
    assert.equal(fixture.calls.commits, 0);
    assert.equal(fixture.calls.rollbacks, 1);
  });

  test('10. Revierte la transacción cuando falla la auditoría', async () => {
    const fixture = createFixture();

    fixture.state.failAudit = true;

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      /Simulated audit persistence failure/,
    );

    assert.equal(fixture.calls.challenges.length, 1);
    assert.equal(fixture.calls.commits, 0);
    assert.equal(fixture.calls.rollbacks, 1);
  });

  test('11. Propaga error de persistencia del desafío y revierte', async () => {
    const fixture = createFixture();

    fixture.state.failChallenge = true;

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      /Simulated challenge persistence failure/,
    );

    assert.equal(fixture.calls.commits, 0);
    assert.equal(fixture.calls.rollbacks, 1);
  });

  test('12. Rechaza cuentas suspendidas aunque la contraseña sea correcta', async () => {
    const fixture = createFixture();

    fixture.state.userStatus = 'SUSPENDED';

    await assert.rejects(
      () => fixture.useCase.execute(validInput()),
      InvalidLoginError,
    );

    assert.equal(fixture.calls.challenges.length, 0);
    assert.equal(fixture.calls.transactions, 0);
  });

  test('13. Rechaza entradas inválidas sin consultar dependencias', async () => {
    const fixture = createFixture();

    await assert.rejects(
      () =>
        fixture.useCase.execute({
          email: '',
          password: TEST_PASSWORD,
        }),
      InvalidLoginError,
    );

    assert.equal(fixture.calls.normalizedEmails.length, 0);
    assert.equal(fixture.calls.passwordVerifications.length, 0);
    assert.equal(fixture.calls.transactions, 0);
  });
});
