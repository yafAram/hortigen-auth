
import sql from 'mssql';

import type {
  SecurityAuditEntry,
  SecurityAuditPort,
} from '../../application/ports/security-audit.port.js';

import type { TransactionContext } from '../../application/ports/transaction-context.port.js';

import { SqlServerTransactionContext } from './sql-server-transaction-context.js';

export class SqlServerSecurityAuditRepository
  implements SecurityAuditPort {

  public async record(
    entry: SecurityAuditEntry,
    context: TransactionContext,
  ): Promise<void> {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error('Contexto de auditoría SQL Server inválido.');
    }

    const request = new sql.Request(context.transaction);

    request
      .input('actorUserId', sql.UniqueIdentifier, entry.actorUserId)
      .input('eventType', sql.VarChar(120), entry.eventType)
      .input('resourceType', sql.VarChar(80), entry.resourceType)
      .input('resourceId', sql.NVarChar(160), entry.resourceId)
      .input('result', sql.VarChar(20), entry.result)
      .input('correlationId', sql.UniqueIdentifier, entry.correlationId)
      .input(
        'metadataJson',
        sql.NVarChar(sql.MAX),
        entry.metadata ? JSON.stringify(entry.metadata) : null,
      );

    await request.query(`
      INSERT INTO [audit].[SecurityEvents]
      (
        [ActorUserId],
        [EventType],
        [ResourceType],
        [ResourceId],
        [Result],
        [CorrelationId],
        [MetadataJson]
      )
      VALUES
      (
        @actorUserId,
        @eventType,
        @resourceType,
        @resourceId,
        @result,
        @correlationId,
        @metadataJson
      );
    `);
  }
}
