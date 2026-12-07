import sql from 'mssql';

import type {
  SessionRevocationRepositoryPort,
  SessionRevokeReason,
} from '../../application/ports/session-revocation.repository.port.js';

import type {
  TransactionContext,
} from '../../../../shared/application/ports/transaction-context.port.js';

import {
  SqlServerTransactionContext,
} from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export class SqlServerSessionRevocationRepository
  implements SessionRevocationRepositoryPort
{
  /**
   * Revoca todas las sesiones activas de un usuario
   * y sus refresh tokens asociados.
   */
  public async revokeAllForUser(
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<number> {
    if (!UUID_PATTERN.test(userId)) {
      throw new Error('El identificador del usuario no es válido.');
    }

    const transaction = this.getTransaction(context);
    const request = new sql.Request(transaction);

    request
      .input('userId', sql.UniqueIdentifier, userId)
      .input('reason', sql.VarChar(40), reason);

    const result = await request.query<{
      SessionsRevoked: number;
    }>(`
      SET NOCOUNT ON;

      DECLARE @SessionsRevoked int = 0;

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

      SET @SessionsRevoked = @@ROWCOUNT;

      SELECT @SessionsRevoked AS [SessionsRevoked];
    `);

    return result.recordset[0]?.SessionsRevoked ?? 0;
  }

  /**
   * Revoca exclusivamente la sesión indicada.
   *
   * Revoca sus refresh tokens y después la sesión,
   * dentro de la misma transacción SQL.
   */
  public async revokeSession(
    sessionId: string,
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<boolean> {
    if (
      !UUID_PATTERN.test(sessionId) ||
      !UUID_PATTERN.test(userId)
    ) {
      throw new Error(
        'Los identificadores de la sesión no son válidos.',
      );
    }

    const transaction = this.getTransaction(context);
    const request = new sql.Request(transaction);

    request
      .input('sessionId', sql.UniqueIdentifier, sessionId)
      .input('userId', sql.UniqueIdentifier, userId)
      .input('reason', sql.VarChar(40), reason);

    const result = await request.query<{
      SessionRevoked: boolean;
    }>(`
      SET NOCOUNT ON;

      DECLARE @Now datetime2(3) = SYSUTCDATETIME();
      DECLARE @SessionRevoked bit = 0;

      UPDATE rt
      SET rt.[RevokedAtUtc] = @Now
      FROM [identity].[RefreshTokens] AS rt
      INNER JOIN [identity].[UserSessions] AS s
        ON s.[SessionId] = rt.[SessionId]
      WHERE s.[SessionId] = @sessionId
        AND s.[UserId] = @userId
        AND s.[RevokedAtUtc] IS NULL
        AND rt.[RevokedAtUtc] IS NULL;

      UPDATE [identity].[UserSessions]
      SET
        [RevokedAtUtc] = @Now,
        [RevokeReason] = @reason
      WHERE [SessionId] = @sessionId
        AND [UserId] = @userId
        AND [RevokedAtUtc] IS NULL;

      IF @@ROWCOUNT = 1
      BEGIN
        SET @SessionRevoked = 1;
      END;

      SELECT @SessionRevoked AS [SessionRevoked];
    `);

    return result.recordset[0]?.SessionRevoked === true;
  }

  /**
   * Obtiene la transacción SQL y valida su tipo.
   */
  private getTransaction(
    context: TransactionContext,
  ): sql.Transaction {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción SQL Server no es válido.',
      );
    }

    return context.transaction;
  }
}