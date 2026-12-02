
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

export interface AuthChallengeRecord {
  readonly challengeId: string;
  readonly userId: string;
  readonly challengeType: AuthChallengeType;
  readonly failedAttempts: number;
  readonly maxAttempts: number;
  readonly isConsumed: boolean;
  readonly isExpired: boolean;
}

/**
 * Puerto de persistencia para desafíos temporales de autenticación.
 */
export interface AuthChallengeRepositoryPort {
  /**
   * Crea un desafío e invalida los anteriores activos
   * del mismo usuario y tipo.
   */
  create(
    input: CreateAuthChallengeInput,
    context: TransactionContext,
  ): Promise<CreatedAuthChallenge>;

  /**
   * Consulta preliminar sin bloqueo.
   *
   * Se utiliza exclusivamente para preparar operaciones
   * externas antes de iniciar una transacción.
   *
   * El resultado nunca debe considerarse autorización:
   * findByTokenHashForUpdate debe volver a validar el estado
   * dentro de la transacción definitiva.
   */
  findByTokenHash(
    tokenHash: Buffer,
  ): Promise<AuthChallengeRecord | null>;

  /**
   * Busca un desafío y bloquea su fila hasta finalizar
   * la transacción.
   */
  findByTokenHashForUpdate(
    tokenHash: Buffer,
    context: TransactionContext,
  ): Promise<AuthChallengeRecord | null>;

  registerFailedAttempt(
    challengeId: string,
    context: TransactionContext,
  ): Promise<void>;

  consume(
    challengeId: string,
    context: TransactionContext,
  ): Promise<boolean>;
}
