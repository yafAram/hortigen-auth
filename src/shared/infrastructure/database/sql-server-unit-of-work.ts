import sql from 'mssql';

import type { UnitOfWorkPort } from '../../application/ports/unit-of-work.port.js';
import type { TransactionContext } from '../../application/ports/transaction-context.port.js';

import type { SqlServerConnection } from './sql-server-connection.js';
import { SqlServerTransactionContext } from './sql-server-transaction-context.js';

/**
 * Implementación de UnitOfWork para Microsoft SQL Server.
 *
 * Garantiza que las operaciones que reciben el mismo contexto
 * compartan una única transacción y conexión.
 */
export class SqlServerUnitOfWork implements UnitOfWorkPort {
  public constructor(
    private readonly database: SqlServerConnection
  ) {}

  public async execute<T>(
    operation: (context: TransactionContext) => Promise<T>
  ): Promise<T> {
    const transaction = new sql.Transaction(this.database.getPool());

    let transactionStarted = false;

    try {
      await transaction.begin(sql.ISOLATION_LEVEL.READ_COMMITTED);
      transactionStarted = true;

      const context = new SqlServerTransactionContext(transaction);

      const result = await operation(context);

      await transaction.commit();
      transactionStarted = false;

      return result;
    } catch (error) {
      if (transactionStarted) {
        await transaction.rollback().catch(() => undefined);
      }

      throw error;
    }
  }
}