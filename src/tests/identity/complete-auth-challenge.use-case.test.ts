import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import {
  CompleteAuthChallengeUseCase,
  type ChallengeRequirementResult,
} from '../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';

import { InvalidAuthChallengeError } from '../../modules/identity/domain/auth-challenge.errors.js';

import { OpaqueTokenService } from '../../shared/infrastructure/cryptography/opaque-token.service.js';
import { Sha256TokenHasher } from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

import { MemoryAuthWorld } from './support/memory-auth-world.js';

const tokenHasher = new Sha256TokenHasher();
const tokenGenerator = new OpaqueTokenService();

function createFixture() {
  const world = new MemoryAuthWorld();

  const engine = new CompleteAuthChallengeUseCase({
    authChallenges: world.authChallenges,
    tokenHasher,
    unitOfWork: world.unitOfWork,
    audit: world.audit,
  });

  const token = tokenGenerator.generate();
  const challenge = world.seedChallenge(tokenHasher.hash(token));

  return { world, engine, token, challenge };
}

const satisfied = async (): Promise<ChallengeRequirementResult<string>> => ({
  satisfied: true,
  value: 'ok',
});

async function reasonOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof InvalidAuthChallengeError);
    return error.reason;
  }

  assert.fail('Se esperaba InvalidAuthChallengeError.');
}

describe('HORTIGEN AUTH | CompleteAuthChallengeUseCase', () => {
  test('01. Completa el desafío, lo consume y audita el éxito', async () => {
    const { world, engine, token, challenge } = createFixture();

    const result = await engine.execute({
      challengeToken: token,
      expectedType: 'PASSWORD_CHANGE',
      requirement: satisfied,
    });

    assert.equal(result.value, 'ok');
    assert.equal(result.challengeId, challenge.challengeId);
    assert.equal(result.userId, world.userId);
    assert.equal(challenge.consumed, true);
    assert.equal(world.commits, 1);

    assert.equal(
      world.state.audits[0]?.eventType,
      'IDENTITY.AUTH_CHALLENGE_CONSUMED',
    );
  });

  test('02. Consumo único: el segundo uso del mismo token se rechaza', async () => {
    const { world, engine, token } = createFixture();

    await engine.execute({
      challengeToken: token,
      expectedType: 'PASSWORD_CHANGE',
      requirement: satisfied,
    });

    const reason = await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: satisfied,
      }),
    );

    assert.equal(reason, 'ALREADY_CONSUMED');

    const rejection = world.state.audits.at(-1);

    assert.equal(rejection?.eventType, 'IDENTITY.AUTH_CHALLENGE_REJECTED');
    assert.equal(rejection?.result, 'FAILURE');
  });

  test('03. Solicitudes concurrentes: solo una completa el desafío', async () => {
    const { engine, token } = createFixture();

    let executions = 0;

    const attempt = () =>
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: async () => {
          executions += 1;
          return { satisfied: true, value: 'ok' } as const;
        },
      });

    const results = await Promise.allSettled([
      attempt(),
      attempt(),
      attempt(),
      attempt(),
    ]);

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    const rejected = results.filter((r) => r.status === 'rejected');

    assert.equal(fulfilled.length, 1);
    assert.equal(rejected.length, 3);
    assert.equal(executions, 1);
  });

  test('04. Rechaza un desafío vencido sin ejecutar el requisito', async () => {
    const { engine, token, challenge } = createFixture();

    challenge.expired = true;

    let called = false;

    const reason = await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: async () => {
          called = true;
          return satisfied();
        },
      }),
    );

    assert.equal(reason, 'EXPIRED');
    assert.equal(called, false);
    assert.equal(challenge.consumed, false);
  });

  test('05. Rechaza un desafío con intentos agotados', async () => {
    const { engine, token, challenge } = createFixture();

    challenge.failedAttempts = challenge.maxAttempts;

    const reason = await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: satisfied,
      }),
    );

    assert.equal(reason, 'ATTEMPTS_EXCEEDED');
  });

  test('06. Rechaza un tipo de desafío distinto sin consumirlo ni contar intento', async () => {
    const { world, engine, token } = createFixture();

    const otherToken = tokenGenerator.generate();
    const other = world.seedChallenge(tokenHasher.hash(otherToken), {
      challengeType: 'LOGIN_MFA',
    });

    const reason = await reasonOf(
      engine.execute({
        challengeToken: otherToken,
        expectedType: 'PASSWORD_CHANGE',
        requirement: satisfied,
      }),
    );

    assert.equal(reason, 'WRONG_TYPE');
    assert.equal(other.consumed, false);
    assert.equal(other.failedAttempts, 0);

    // El token PASSWORD_CHANGE original sigue siendo utilizable.
    const ok = await engine.execute({
      challengeToken: token,
      expectedType: 'PASSWORD_CHANGE',
      requirement: satisfied,
    });

    assert.equal(ok.value, 'ok');
  });

  test('07. Token desconocido o malformado: rechazo genérico', async () => {
    const { world, engine } = createFixture();

    assert.equal(
      await reasonOf(
        engine.execute({
          challengeToken: tokenGenerator.generate(),
          expectedType: 'PASSWORD_CHANGE',
          requirement: satisfied,
        }),
      ),
      'NOT_FOUND',
    );

    assert.equal(
      await reasonOf(
        engine.execute({
          challengeToken: 'no-es-un-token',
          expectedType: 'PASSWORD_CHANGE',
          requirement: satisfied,
        }),
      ),
      'MALFORMED_TOKEN',
    );

    // Un token anónimo desconocido no genera auditoría.
    assert.equal(world.state.audits.length, 0);
  });

  test('08. Requisito no cumplido con intento: incrementa y CONFIRMA el contador', async () => {
    const { world, engine, token, challenge } = createFixture();

    const reason = await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: async () => ({
          satisfied: false,
          countsAsFailedAttempt: true,
        }),
      }),
    );

    assert.equal(reason, 'REQUIREMENT_NOT_MET');
    assert.equal(challenge.failedAttempts, 1);
    assert.equal(challenge.consumed, false);

    // El incremento se confirmó: no hubo rollback.
    assert.equal(world.rollbacks, 0);
    assert.equal(world.commits, 1);

    assert.equal(world.state.audits[0]?.metadata?.['attemptCounted'], true);
  });

  test('09. Tras agotar los intentos el desafío deja de funcionar', async () => {
    const { engine, token, challenge } = createFixture();

    const failing = () =>
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: async () => ({
          satisfied: false,
          countsAsFailedAttempt: true,
        }),
      });

    for (let i = 0; i < challenge.maxAttempts; i += 1) {
      assert.equal(await reasonOf(failing()), 'REQUIREMENT_NOT_MET');
    }

    assert.equal(challenge.failedAttempts, challenge.maxAttempts);

    // Incluso un requisito correcto ya no puede completarlo.
    const reason = await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: satisfied,
      }),
    );

    assert.equal(reason, 'ATTEMPTS_EXCEEDED');
  });

  test('10. Requisito no cumplido sin intento: no incrementa el contador', async () => {
    const { engine, token, challenge } = createFixture();

    await reasonOf(
      engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: async () => ({
          satisfied: false,
          countsAsFailedAttempt: false,
        }),
      }),
    );

    assert.equal(challenge.failedAttempts, 0);
  });

  test('11. Si el requisito lanza un error, se revierte todo y no se cuenta intento', async () => {
    const { world, engine, token, challenge } = createFixture();

    await assert.rejects(
      () =>
        engine.execute({
          challengeToken: token,
          expectedType: 'PASSWORD_CHANGE',
          requirement: async () => {
            throw new Error('fallo de validación');
          },
        }),
      /fallo de validación/,
    );

    assert.equal(world.rollbacks, 1);
    assert.equal(challenge.consumed, false);
    assert.equal(world.challengeById(challenge.challengeId)?.consumed, false);
    assert.equal(world.challengeById(challenge.challengeId)?.failedAttempts, 0);
  });

  
  test('12. Mantiene activo el desafío cuando consumeOnSuccess es false', async () => {
  const { world, engine, token, challenge } = createFixture();

  // El fixture crea PASSWORD_CHANGE; para esta prueba se necesita
  // un desafío MFA_ENROLLMENT independiente.
  const mfaToken = tokenGenerator.generate();

  const mfaChallenge = world.seedChallenge(
    tokenHasher.hash(mfaToken),
    {
      challengeType: 'MFA_ENROLLMENT',
    },
  );

  const result = await engine.execute({
    challengeToken: mfaToken,
    expectedType: 'MFA_ENROLLMENT',
    consumeOnSuccess: false,
    requirement: satisfied,
  });

  assert.equal(result.value, 'ok');
  assert.equal(result.challengeId, mfaChallenge.challengeId);
  assert.equal(mfaChallenge.consumed, false);
  assert.equal(world.commits, 1);

  assert.equal(
    world.state.audits.some(
      (entry) =>
        entry.eventType === 'IDENTITY.AUTH_CHALLENGE_CONSUMED',
    ),
    false,
  );

  assert.equal(world.state.audits.length, 0);

  // El mismo desafío continúa siendo utilizable.
  const secondResult = await engine.execute({
    challengeToken: mfaToken,
    expectedType: 'MFA_ENROLLMENT',
    requirement: satisfied,
  });

  assert.equal(secondResult.value, 'ok');
  assert.equal(mfaChallenge.consumed, true);

  // El desafío original del fixture no fue modificado.
  assert.equal(challenge.consumed, false);
});

  test('13. Consume el desafío por defecto cuando no se especifica la opción', async () => {
    const { world, engine, token, challenge } = createFixture();

    await engine.execute({
      challengeToken: token,
      expectedType: 'PASSWORD_CHANGE',
      requirement: satisfied,
    });

    assert.equal(challenge.consumed, true);

    assert.equal(
      world.state.audits.filter(
        (entry) =>
          entry.eventType === 'IDENTITY.AUTH_CHALLENGE_CONSUMED',
      ).length,
      1,
    );
  });
})
