import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { ChangePasswordUseCase } from '../../modules/identity/application/use-cases/change-password.use-case.js';
import { CompleteAuthChallengeUseCase } from '../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';

import {
  InvalidAuthChallengeError,
  InvalidNewPasswordError,
} from '../../modules/identity/domain/auth-challenge.errors.js';

import type { UserStatus } from '../../modules/identity/domain/user-status.js';

import { OpaqueTokenService } from '../../shared/infrastructure/cryptography/opaque-token.service.js';
import { Sha256TokenHasher } from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

import { MemoryAuthWorld } from './support/memory-auth-world.js';

const NEW_PASSWORD = 'Brand-New-Passphrase-2026!';

const tokenHasher = new Sha256TokenHasher();
const tokenGenerator = new OpaqueTokenService();

function createFixture(status: UserStatus = 'MFA_ENROLLMENT_REQUIRED') {
  const world = new MemoryAuthWorld(status);

  const challengeEngine = new CompleteAuthChallengeUseCase({
    authChallenges: world.authChallenges,
    tokenHasher,
    unitOfWork: world.unitOfWork,
    audit: world.audit,
  });

  const useCase = new ChangePasswordUseCase({
    challengeEngine,
    users: world.users,
    credentials: world.credentials,
    passwordHasher: world.passwordHasher,
    sessionRevocation: world.sessionRevocation,
    authChallenges: world.authChallenges,
    tokenGenerator,
    tokenHasher,
    audit: world.audit,
  });

  const token = tokenGenerator.generate();
  const challenge = world.seedChallenge(tokenHasher.hash(token));

  return { world, useCase, token, challenge };
}

describe('HORTIGEN AUTH | ChangePasswordUseCase', () => {
  test('01. Cambia la contraseña, elimina MustChangePassword y consume el desafío', async () => {
    const { world, useCase, token, challenge } = createFixture();

    await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    assert.equal(
      world.state.credential.passwordHash,
      `hash:${NEW_PASSWORD}`,
    );

    assert.equal(world.state.credential.mustChangePassword, false);
    assert.equal(challenge.consumed, true);
    assert.equal(world.rollbacks, 0);
  });

  test('02. Usuario pendiente de MFA: emite un desafío MFA_ENROLLMENT y ningún JWT', async () => {
    const { world, useCase, token } = createFixture('MFA_ENROLLMENT_REQUIRED');

    const result = await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    assert.equal(result.nextChallenge.challengeType, 'MFA_ENROLLMENT');
    assert.match(result.nextChallenge.challengeToken, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(Object.keys(result).join(','), 'nextChallenge');

    // Solo se almacena el hash del nuevo token.
    const stored = world.challengesOfType('MFA_ENROLLMENT');

    assert.equal(stored.length, 1);

    assert.equal(
      stored[0]?.tokenHashHex,
      tokenHasher.hash(result.nextChallenge.challengeToken).toString('hex'),
    );
  });

  test('03. Usuario con MFA verificado: emite un desafío LOGIN_MFA', async () => {
    const { useCase, token } = createFixture('ACTIVE');

    const result = await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    assert.equal(result.nextChallenge.challengeType, 'LOGIN_MFA');
  });

  test('04. Revoca las sesiones anteriores con motivo PASSWORD_CHANGE', async () => {
    const { world, useCase, token } = createFixture();

    await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    assert.deepEqual(world.state.revokedSessions, [
      { userId: world.userId, reason: 'PASSWORD_CHANGE' },
    ]);
  });

  test('05. Audita el cambio sin incluir contraseñas ni tokens', async () => {
    const { world, useCase, token } = createFixture();

    const result = await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    const events = world.state.audits.map((entry) => entry.eventType);

    assert.ok(events.includes('IDENTITY.PASSWORD_CHANGED'));
    assert.ok(events.includes('IDENTITY.AUTH_CHALLENGE_CONSUMED'));

    const serialized = JSON.stringify(world.state.audits);

    assert.equal(serialized.includes(NEW_PASSWORD), false);
    assert.equal(serialized.includes(token), false);
    assert.equal(serialized.includes(result.nextChallenge.challengeToken), false);
  });

  test('06. El token no puede reutilizarse tras un cambio exitoso', async () => {
    const { useCase, token } = createFixture();

    await useCase.execute({
      challengeToken: token,
      newPassword: NEW_PASSWORD,
    });

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: 'Another-Passphrase-2027!',
        }),
      InvalidAuthChallengeError,
    );
  });

  test('07. Política: rechaza contraseñas cortas, enormes o en blanco sin tocar el desafío', async () => {
    const { world, useCase, token, challenge } = createFixture();

    const cases: Array<[string, string]> = [
      ['short', 'PASSWORD_TOO_SHORT'],
      ['a'.repeat(1025), 'PASSWORD_TOO_LONG'],
      [' '.repeat(16), 'PASSWORD_BLANK'],
    ];

    for (const [password, violation] of cases) {
      await assert.rejects(
        () =>
          useCase.execute({
            challengeToken: token,
            newPassword: password,
          }),
        (error: unknown) =>
          error instanceof InvalidNewPasswordError &&
          error.violation === violation,
      );
    }

    assert.equal(challenge.consumed, false);
    assert.equal(challenge.failedAttempts, 0);
    assert.equal(world.commits, 0);
  });

  test('08. Rechaza reutilizar la contraseña actual y no consume el desafío', async () => {
    const { world, useCase, token, challenge } = createFixture();

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: MemoryAuthWorld.OLD_PASSWORD,
        }),
      (error: unknown) =>
        error instanceof InvalidNewPasswordError &&
        error.violation === 'PASSWORD_REUSED',
    );

    assert.equal(challenge.consumed, false);
    assert.equal(challenge.failedAttempts, 0);
    assert.equal(world.state.credential.mustChangePassword, true);
    assert.equal(world.state.revokedSessions.length, 0);
  });

  test('09. Rechaza contraseñas que contienen la parte local del correo', async () => {
    const { useCase, token } = createFixture();

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: 'My-Operator-Secret-2026',
        }),
      (error: unknown) =>
        error instanceof InvalidNewPasswordError &&
        error.violation === 'PASSWORD_CONTAINS_EMAIL',
    );
  });

  test('10. Un desafío de otro tipo no sirve para cambiar la contraseña', async () => {
    const { world, useCase } = createFixture();

    const mfaToken = tokenGenerator.generate();

    world.seedChallenge(tokenHasher.hash(mfaToken), {
      challengeType: 'LOGIN_MFA',
    });

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: mfaToken,
          newPassword: NEW_PASSWORD,
        }),
      InvalidAuthChallengeError,
    );

    assert.equal(world.state.credential.mustChangePassword, true);
  });

  test('11. Cuentas suspendidas o deshabilitadas no pueden cambiar la contraseña', async () => {
    for (const status of ['SUSPENDED', 'DISABLED'] as const) {
      const { world, useCase, token } = createFixture(status);

      await assert.rejects(
        () =>
          useCase.execute({
            challengeToken: token,
            newPassword: NEW_PASSWORD,
          }),
        InvalidAuthChallengeError,
      );

      assert.equal(world.state.credential.mustChangePassword, true);
    }
  });

  test('12. Si el cambio ya no está pendiente, rechaza con respuesta genérica', async () => {
    const { world, useCase, token } = createFixture();

    world.state.credential = {
      ...world.state.credential,
      mustChangePassword: false,
    };

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: NEW_PASSWORD,
        }),
      InvalidAuthChallengeError,
    );
  });

  test('13. Cambio concurrente de la credencial: no se aplica ni se consume el desafío', async () => {
    const { world, useCase, token, challenge } = createFixture();

    world.forceCredentialConflict = true;

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: NEW_PASSWORD,
        }),
      InvalidAuthChallengeError,
    );

    assert.equal(challenge.consumed, false);
    assert.equal(world.state.revokedSessions.length, 0);
  });

  test('14. Fallo de auditoría: revierte contraseña, sesiones, desafío siguiente y consumo', async () => {
    const { world, useCase, token, challenge } = createFixture();

    const originalRecord = world.audit.record;

    (world.audit as { record: typeof originalRecord }).record = async () => {
      throw new Error('auditoría no disponible');
    };

    await assert.rejects(
      () =>
        useCase.execute({
          challengeToken: token,
          newPassword: NEW_PASSWORD,
        }),
      /auditoría no disponible/,
    );

    assert.equal(world.rollbacks, 1);
    assert.equal(world.state.credential.mustChangePassword, true);
    assert.equal(
      world.state.credential.passwordHash,
      `hash:${MemoryAuthWorld.OLD_PASSWORD}`,
    );
    assert.equal(world.state.revokedSessions.length, 0);
    assert.equal(world.challengesOfType('MFA_ENROLLMENT').length, 0);
    assert.equal(world.challengeById(challenge.challengeId)?.consumed, false);
  });

  test('15. Dos solicitudes simultáneas: solo una cambia la contraseña', async () => {
    const { world, useCase, token } = createFixture();

    const results = await Promise.allSettled([
      useCase.execute({ challengeToken: token, newPassword: NEW_PASSWORD }),
      useCase.execute({
        challengeToken: token,
        newPassword: 'Competing-Passphrase-2026!',
      }),
    ]);

    assert.equal(
      results.filter((result) => result.status === 'fulfilled').length,
      1,
    );

    assert.equal(world.challengesOfType('MFA_ENROLLMENT').length, 1);
    assert.equal(world.state.revokedSessions.length, 1);
  });
});
