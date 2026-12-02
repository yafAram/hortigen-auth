
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export type AuthChallengeType =
  | 'PASSWORD_CHANGE'
  | 'MFA_ENROLLMENT'
  | 'LOGIN_MFA';

export interface CreateAuthChallengeInput {
  readonly userId: string;
  readonly challengeType: AuthChallengeType;
  readonly tokenHash: Buffer;
}

export interface CreatedAuthChallenge {
  readonly challengeId: string;
  readonly expiresAtUtc: Date;
}

/**
 * Puerto de persistencia para desafíos temporales de autenticación.
 */
export interface AuthChallengeRepositoryPort {
  /**
   * Crea un desafío y revoca los desafíos anteriores
   * todavía activos del mismo usuario y tipo.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  create(
    input: CreateAuthChallengeInput,
    context: TransactionContext,
  ): Promise<CreatedAuthChallenge>;
}
