import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export interface HierarchyQueryPort {
  isDescendant(ancestorUserId: string, userId: string, context: TransactionContext): Promise<boolean>;
}
