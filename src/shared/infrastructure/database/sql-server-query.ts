import sql from 'mssql';

import type { TransactionContext } from '../../application/ports/transaction-context.port.js';
import { DomainError } from '../../domain/domain.errors.js';
import { SqlServerTransactionContext } from './sql-server-transaction-context.js';

export type SqlParams = Record<string, readonly [type: sql.ISqlType | (() => sql.ISqlType), value: unknown]>;

/** Consulta parametrizada dentro de la transacción del UnitOfWork. */
export async function runSql<T>(context: TransactionContext, text: string, params: SqlParams = {}): Promise<T[]> {
  if (!(context instanceof SqlServerTransactionContext)) {
    throw new Error('El contexto de transacción no pertenece a SQL Server.');
  }

  const request = new sql.Request(context.transaction);

  for (const [name, [type, value]] of Object.entries(params)) {
    request.input(name, type, value);
  }

  try {
    const result = await request.query<T>(text);
    return [...(result.recordset ?? [])];
  } catch (error) {
    const code = (error as { number?: number }).number;

    if (code === 2601 || code === 2627) {
      throw new DomainError('CONFLICT', 'Ya existe un registro activo con esos datos.');
    }

    throw error;
  }
}
