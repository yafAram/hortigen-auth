import sql from 'mssql';

import type {
  SessionRevocationRepositoryPort,
  SessionRevokeReason,
} from '../../application/ports/session-revocation.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

/**
 * Adaptador SQL Server para revocar sesiones y refresh tokens.
 */
export class SqlServerSessionRevocationRepository
  implements SessionRevocationRepositoryPort {

  public async revokeAllForUser(
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<number> {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    const request = new sql.Request(context.transaction);

    request
      .input('userId', sql.UniqueIdentifier, userId)
      .input('reason', sql.VarChar(40), reason);

    /*
     * Orden importante:
     * 1. Los refresh tokens se revocan mientras sus sesiones
     *    todavía aparecen como activas en el JOIN.
     * 2. Después se revocan las sesiones.
     *
     * rowsAffected[0] = refresh tokens, rowsAffected[1] = sesiones.
     */
    const result = await request.query(`
      UPDATE rt
      SET rt.[RevokedAtUtc] = SYSUTCDATETIME()
      FROM [identity].[RefreshTokens] AS rt
      INNER JOIN [identity].[UserSessions] AS s
        ON s.[SessionId] = rt.[SessionId]
      WHERE s.[UserId] = @userId
        AND s.[RevokedAtUtc] IS NULL
        AND rt.[RevokedAtUtc] IS NULL;

      UPDATE [identity].[UserSessions]
      SET
        [RevokedAtUtc] = SYSUTCDATETIME(),
        [RevokeReason] = @reason
      WHERE [UserId] = @userId
        AND [RevokedAtUtc] IS NULL;
    `);

    return result.rowsAffected[1] ?? 0;
  }
}
