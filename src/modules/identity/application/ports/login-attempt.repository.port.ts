
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export interface LoginAttemptState {
  readonly failedLoginCount: number;
  readonly lockoutEndAtUtc: Date | null;
}

/**
 * Puerto para controlar intentos fallidos y accesos exitosos.
 */
export interface LoginAttemptRepositoryPort {
  findState(
    userId: string,
  ): Promise<LoginAttemptState | null>;

  /**
   * Incrementa el contador de manera atómica.
   * Aplica el bloqueo al alcanzar el umbral configurado.
   */
  recordFailure(
    userId: string,
    maxFailedAttempts: number,
    lockoutMinutes: number,
    context: TransactionContext,
  ): Promise<void>;

  /**
   * Restablece el contador y actualiza LastLoginAtUtc.
   *
   * Devuelve false si el usuario se encuentra bloqueado
   * en el momento de ejecutar la operación.
   */
  recordSuccess(
    userId: string,
    context: TransactionContext,
  ): Promise<boolean>;
}
