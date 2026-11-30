
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Administra las relaciones jerárquicas de los usuarios.
 */
export interface UserHierarchyRepositoryPort {
  addUserUnderManager(
    managerUserId: string,
    userId: string,
    context: TransactionContext,
  ): Promise<void>;
}
