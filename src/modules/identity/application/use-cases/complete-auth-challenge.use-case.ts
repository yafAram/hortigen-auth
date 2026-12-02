import { randomUUID } from 'node:crypto';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
  AuthChallengeType,
} from '../ports/auth-challenge.repository.port.js';

import type { TokenHasher } from './login.use-case.js';

import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import {
  InvalidAuthChallengeError,
  type AuthChallengeRejectionReason,
} from '../../domain/auth-challenge.errors.js';

/**
 * Resultado de evaluar el requisito asociado a un desafío.
 *
 * - satisfied: true  -> el desafío se consume y la transacción se confirma.
 * - satisfied: false -> el desafío NO se consume. Si countsAsFailedAttempt
 *   es true se incrementa FailedAttempts y ese incremento SÍ se confirma
 *   (no se pierde por un rollback).
 *
 * Si el requisito lanza una excepción, toda la transacción se revierte:
 * no se consume el desafío ni se cuenta intento. Úselo para errores de
 * validación que no deben agotar los intentos del usuario.
 */
export type ChallengeRequirementResult<T> =
  | { readonly satisfied: true; readonly value: T }
  | { readonly satisfied: false; readonly countsAsFailedAttempt: boolean };

/**
 * Requisito que debe cumplirse para completar el desafío
 * (cambiar contraseña, validar TOTP, confirmar inscripción...).
 *
 * Se ejecuta dentro de la misma transacción que consume el desafío,
 * con la fila del desafío bloqueada.
 */
export type ChallengeRequirement<T> = (
  challenge: AuthChallengeRecord,
  context: TransactionContext,
) => Promise<ChallengeRequirementResult<T>>;

export interface CompleteAuthChallengeInput<T> {
  /** Token opaco recibido del cliente (43 caracteres Base64URL). */
  readonly challengeToken: string;

  /** Tipo de desafío que acepta la operación que invoca al motor. */
  readonly expectedType: AuthChallengeType;

  readonly requirement: ChallengeRequirement<T>;
}

export interface CompleteAuthChallengeOutput<T> {
  readonly challengeId: string;
  readonly userId: string;
  readonly challengeType: AuthChallengeType;
  readonly value: T;
}

export interface CompleteAuthChallengeDependencies {
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly tokenHasher: TokenHasher;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

type Outcome<T> =
  | { readonly kind: 'completed'; readonly output: CompleteAuthChallengeOutput<T> }
  | { readonly kind: 'rejected'; readonly reason: AuthChallengeRejectionReason };

/**
 * Señal interna para revertir los cambios del requisito si la
 * escritura atómica de consumo no afecta ninguna fila.
 */
class ChallengeConsumptionConflictError extends Error {
  public constructor() {
    super('El desafío ya no podía consumirse.');
    this.name = 'ChallengeConsumptionConflictError';
  }
}

/**
 * Motor de desafíos de autenticación (Etapa 1).
 *
 * Garantiza, para cualquier operación que dependa de un desafío:
 *  1. Consumo único: el token solo funciona una vez, incluso con
 *     solicitudes concurrentes (bloqueo UPDLOCK + UPDATE condicional).
 *  2. Expiración evaluada con el reloj de SQL Server.
 *  3. Intentos acotados (FailedAttempts / MaxAttempts).
 *  4. Tipo esperado: un token LOGIN_MFA no sirve para cambiar contraseña.
 *  5. Atomicidad: el requisito y el consumo se confirman juntos o
 *     no se confirma ninguno. Solo el contador de intentos fallidos
 *     se confirma de forma independiente del requisito.
 *  6. Respuesta uniforme: todo rechazo es InvalidAuthChallengeError;
 *     el motivo real únicamente queda en auditoría.
 *
 * No emite JWT ni sesiones. Las etapas siguientes (TOTP, JWT, sesiones)
 * reutilizan este motor aportando su propio requisito.
 */
export class CompleteAuthChallengeUseCase {
  public constructor(
    private readonly dependencies: CompleteAuthChallengeDependencies,
  ) {}

  public async execute<T>(
    input: CompleteAuthChallengeInput<T>,
  ): Promise<CompleteAuthChallengeOutput<T>> {
    let tokenHash: Buffer;

    try {
      tokenHash = this.dependencies.tokenHasher.hash(
        input.challengeToken,
      );
    } catch {
      throw new InvalidAuthChallengeError('MALFORMED_TOKEN');
    }

    const correlationId = randomUUID();

    let outcome: Outcome<T>;

    try {
      outcome = await this.dependencies.unitOfWork.execute(
        (context) =>
          this.runInTransaction(
            input,
            tokenHash,
            correlationId,
            context,
          ),
      );
    } catch (error) {
      if (error instanceof ChallengeConsumptionConflictError) {
        throw new InvalidAuthChallengeError('CONSUMPTION_CONFLICT');
      }

      throw error;
    }

    if (outcome.kind === 'rejected') {
      throw new InvalidAuthChallengeError(outcome.reason);
    }

    return outcome.output;
  }

  private async runInTransaction<T>(
    input: CompleteAuthChallengeInput<T>,
    tokenHash: Buffer,
    correlationId: string,
    context: TransactionContext,
  ): Promise<Outcome<T>> {
    const { authChallenges } = this.dependencies;

    const challenge = await authChallenges.findByTokenHashForUpdate(
      tokenHash,
      context,
    );

    /*
     * Token desconocido: no hay usuario al que atribuir el evento,
     * por lo que no se audita (evita llenar la auditoría con ruido
     * generado por cualquier cliente anónimo).
     */
    if (!challenge) {
      return { kind: 'rejected', reason: 'NOT_FOUND' };
    }

    const stateRejection = this.evaluateState(
      challenge,
      input.expectedType,
    );

    if (stateRejection) {
      await this.auditRejection(
        challenge,
        stateRejection,
        correlationId,
        context,
      );

      return { kind: 'rejected', reason: stateRejection };
    }

    const result = await input.requirement(challenge, context);

    if (!result.satisfied) {
      if (result.countsAsFailedAttempt) {
        await authChallenges.registerFailedAttempt(
          challenge.challengeId,
          context,
        );
      }

      await this.auditRejection(
        challenge,
        'REQUIREMENT_NOT_MET',
        correlationId,
        context,
        result.countsAsFailedAttempt,
      );

      return { kind: 'rejected', reason: 'REQUIREMENT_NOT_MET' };
    }

    const consumed = await authChallenges.consume(
      challenge.challengeId,
      context,
    );

    if (!consumed) {
      /*
       * Revierte también los cambios realizados por el requisito.
       */
      throw new ChallengeConsumptionConflictError();
    }

    await this.dependencies.audit.record(
      {
        actorUserId: challenge.userId,
        eventType: 'IDENTITY.AUTH_CHALLENGE_CONSUMED',
        resourceType: 'AUTH_CHALLENGE',
        resourceId: challenge.challengeId,
        result: 'SUCCESS',
        correlationId,
        metadata: {
          challengeType: challenge.challengeType,
        },
      },
      context,
    );

    return {
      kind: 'completed',
      output: {
        challengeId: challenge.challengeId,
        userId: challenge.userId,
        challengeType: challenge.challengeType,
        value: result.value,
      },
    };
  }

  private evaluateState(
    challenge: AuthChallengeRecord,
    expectedType: AuthChallengeType,
  ): AuthChallengeRejectionReason | null {
    if (challenge.isConsumed) {
      return 'ALREADY_CONSUMED';
    }

    if (challenge.isExpired) {
      return 'EXPIRED';
    }

    if (challenge.failedAttempts >= challenge.maxAttempts) {
      return 'ATTEMPTS_EXCEEDED';
    }

    if (challenge.challengeType !== expectedType) {
      return 'WRONG_TYPE';
    }

    return null;
  }

  private async auditRejection(
    challenge: AuthChallengeRecord,
    reason: AuthChallengeRejectionReason,
    correlationId: string,
    context: TransactionContext,
    attemptCounted = false,
  ): Promise<void> {
    await this.dependencies.audit.record(
      {
        actorUserId: challenge.userId,
        eventType: 'IDENTITY.AUTH_CHALLENGE_REJECTED',
        resourceType: 'AUTH_CHALLENGE',
        resourceId: challenge.challengeId,
        result: 'FAILURE',
        correlationId,
        metadata: {
          challengeType: challenge.challengeType,
          reason,
          attemptCounted,
        },
      },
      context,
    );
  }
}
