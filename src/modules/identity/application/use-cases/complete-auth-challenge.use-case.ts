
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
 * Si no se satisface, puede registrarse un intento fallido.
 * El incremento y su auditoría se confirman dentro de la transacción.
 */
export type ChallengeRequirementResult<T> =
  | { readonly satisfied: true; readonly value: T }
  | { readonly satisfied: false; readonly countsAsFailedAttempt: boolean };

/**
 * Requisito que debe cumplirse para completar una operación
 * asociada a un desafío de autenticación.
 *
 * Se ejecuta dentro de la transacción y con el desafío bloqueado.
 *
 * IMPORTANTE:
 * No realizar llamadas a OpenBao ni a otros servicios externos
 * dentro de este callback.
 */
export type ChallengeRequirement<T> = (
  challenge: AuthChallengeRecord,
  context: TransactionContext,
) => Promise<ChallengeRequirementResult<T>>;

export interface CompleteAuthChallengeInput<T> {
  /** Token opaco recibido del cliente. */
  readonly challengeToken: string;

  /** Tipo de desafío esperado por la operación. */
  readonly expectedType: AuthChallengeType;

  readonly requirement: ChallengeRequirement<T>;

  /**
   * Controla si el desafío se consume después de satisfacer
   * el requisito.
   *
   * true (predeterminado): consumo único y auditoría de consumo.
   * false: mantiene el desafío activo para una operación posterior.
   *
   * Se utiliza false al iniciar el enrolamiento TOTP, ya que
   * el mismo desafío debe permitir confirmar el código generado.
   */
  readonly consumeOnSuccess?: boolean;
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
  | {
      readonly kind: 'completed';
      readonly output: CompleteAuthChallengeOutput<T>;
    }
  | {
      readonly kind: 'rejected';
      readonly reason: AuthChallengeRejectionReason;
    };

/**
 * Error interno para forzar el rollback cuando el consumo
 * condicional del desafío no afecta ninguna fila.
 */
class ChallengeConsumptionConflictError extends Error {
  public constructor() {
    super('El desafío ya no podía consumirse.');
    this.name = 'ChallengeConsumptionConflictError';
  }
}

/**
 * Motor centralizado de desafíos de autenticación.
 *
 * Responsabilidades:
 * - Validar el formato y hash del token.
 * - Bloquear y validar el desafío dentro de una transacción.
 * - Verificar tipo, expiración y límite de intentos.
 * - Ejecutar el requisito de la operación.
 * - Registrar intentos fallidos.
 * - Consumir el desafío cuando corresponda.
 * - Registrar auditoría transaccional.
 *
 * No genera JWT ni crea sesiones.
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
     * Un token desconocido no tiene un usuario atribuible.
     * No generamos auditoría para solicitudes anónimas inválidas.
     */
    if (!challenge) {
      return {
        kind: 'rejected',
        reason: 'NOT_FOUND',
      };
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

      return {
        kind: 'rejected',
        reason: stateRejection,
      };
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

      return {
        kind: 'rejected',
        reason: 'REQUIREMENT_NOT_MET',
      };
    }

    /*
     * El consumo es opcional.
     *
     * Para el inicio de enrolamiento TOTP se mantiene activo
     * el desafío hasta verificar el primer código.
     */
    const consumeOnSuccess = input.consumeOnSuccess ?? true;

    if (consumeOnSuccess) {
      const consumed = await authChallenges.consume(
        challenge.challengeId,
        context,
      );

      if (!consumed) {
        /*
         * Revierte también las modificaciones realizadas
         * por el requisito.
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
    }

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
