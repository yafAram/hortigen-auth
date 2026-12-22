
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Estado persistente de intentos MFA de un usuario.
 */
export interface MfaAttemptState {
  readonly failedAttempts: number;
  readonly lockedUntilUtc: Date | null;
  readonly isLocked: boolean;
}

/**
 * Puerto para controlar intentos MFA de forma independiente
 * de los desafíos temporales de autenticación.
 */
export interface MfaAttemptRepositoryPort {
  /**
   * Obtiene y bloquea el estado del usuario dentro de la transacción.
   * Crea la fila de control de forma segura si aún no existe.
   */
  findStateForUpdate(
    userId: string,
    context: TransactionContext,
  ): Promise<MfaAttemptState>;

  /**
   * Registra un fallo MFA. Si el umbral se alcanza, activa el bloqueo.
   * Una cuenta bloqueada no acumula más fallos durante el bloqueo.
   */
  registerFailure(
    userId: string,
    maxFailedAttempts: number,
    lockoutMinutes: number,
    context: TransactionContext,
  ): Promise<MfaAttemptState>;

  /**
   * Restablece el contador después de una autenticación MFA exitosa.
   */
  resetAfterSuccess(
    userId: string,
    context: TransactionContext,
  ): Promise<void>;
}
