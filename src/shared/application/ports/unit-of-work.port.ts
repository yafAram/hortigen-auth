import type { TransactionContext } from './transaction-context.port.js';

/**
 * Coordina operaciones que deben ejecutarse dentro de una misma transacción.
 *
 * Si la función termina correctamente, confirma los cambios.
 * Si ocurre un error, revierte la transacción y propaga el error.
 */
export interface UnitOfWorkPort {
  execute<T>(
    operation: (context: TransactionContext) => Promise<T>
  ): Promise<T>;
}