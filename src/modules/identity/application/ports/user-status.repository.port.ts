
import type { UserStatus } from '../../domain/user-status.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Operaciones controladas sobre el ciclo de vida del usuario.
 */
export interface UserStatusRepositoryPort {
  /**
   * Cambia el estado únicamente si el usuario conserva
   * el estado esperado.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  transitionStatus(
    userId: string,
    expectedStatus: UserStatus,
    nextStatus: UserStatus,
    context: TransactionContext,
  ): Promise<boolean>;
}
