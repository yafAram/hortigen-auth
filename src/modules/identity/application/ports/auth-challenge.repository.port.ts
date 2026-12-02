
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
 * Estado de un desafío leído y bloqueado dentro de una transacción.
 *
 * La expiración se evalúa con el reloj de SQL Server para evitar
 * diferencias entre el reloj de la aplicación y el de la base de datos.
 */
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
   * Crea un desafío y revoca los desafíos anteriores
   * todavía activos del mismo usuario y tipo.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  create(
    input: CreateAuthChallengeInput,
    context: TransactionContext,
  ): Promise<CreatedAuthChallenge>;

  /**
   * Busca un desafío por el hash de su token y lo bloquea
   * hasta el final de la transacción (UPDLOCK).
   *
   * El bloqueo serializa solicitudes concurrentes con el mismo
   * token: la segunda espera y luego observa el desafío consumido.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  findByTokenHashForUpdate(
    tokenHash: Buffer,
    context: TransactionContext,
  ): Promise<AuthChallengeRecord | null>;

  /**
   * Incrementa FailedAttempts de un desafío activo.
   * No modifica desafíos consumidos ni agotados.
   */
  registerFailedAttempt(
    challengeId: string,
    context: TransactionContext,
  ): Promise<void>;

  /**
   * Consume el desafío de forma atómica.
   *
   * Devuelve true únicamente si el desafío seguía sin consumir,
   * vigente y con intentos disponibles en el momento de la escritura.
   */
  consume(
    challengeId: string,
    context: TransactionContext,
  ): Promise<boolean>;
}
