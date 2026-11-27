import { randomUUID } from 'node:crypto';
import sql from 'mssql';
import type { TransactionContext } from '../../application/ports/transaction-context.port.js';

/**
 * Contexto concreto de transacción para SQL Server.
 *
 * Esta clase pertenece exclusivamente a infraestructura.
 * No debe importarse desde dominio ni desde los casos de uso.
 */
export class SqlServerTransactionContext implements TransactionContext {
  public readonly transactionId: string;

  public constructor(
    public readonly transaction: sql.Transaction
  ) {
    this.transactionId = randomUUID();
  }
}