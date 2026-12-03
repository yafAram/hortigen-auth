
import sql from 'mssql';

import type {
  RefreshTokenRepositoryPort,
  CreateRefreshTokenInput,
  RotateRefreshTokenInput,
  RefreshTokenRotationResult,
} from '../../application/ports/refresh-token.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

export class SqlServerRefreshTokenRepository
  implements RefreshTokenRepositoryPort {

  public async create(
    input: CreateRefreshTokenInput,
    context: TransactionContext,
  ): Promise<void> {
    this.validateInput(input);
    const transaction = this.getTransaction(context);

    const request = new sql.Request(transaction);

    request
      .input('refreshTokenId', sql.UniqueIdentifier, input.refreshTokenId)
      .input('sessionId', sql.UniqueIdentifier, input.sessionId)
      .input('familyId', sql.UniqueIdentifier, input.familyId)
      .input('tokenHash', sql.Binary, input.tokenHash)
      .input('expiresAtUtc', sql.DateTime2(3), input.expiresAtUtc);

    await request.query(`
      INSERT INTO [identity].[RefreshTokens] (
        [RefreshTokenId],
        [SessionId],
        [FamilyId],
        [TokenHash],
        [IssuedAtUtc],
        [ExpiresAtUtc]
      )
      VALUES (
        @refreshTokenId,
        @sessionId,
        @familyId,
        @tokenHash,
        SYSUTCDATETIME(),
        @expiresAtUtc
      );
    `);
  }

  public async rotate(
    input: RotateRefreshTokenInput,
    context: TransactionContext,
  ): Promise<RefreshTokenRotationResult> {
    const transaction = this.getTransaction(context);

    this.validateHash(input.currentTokenHash);
    this.validateInput(input.replacement);

    const request = new sql.Request(transaction);

    request
      .input(
        'currentTokenHash',
        sql.Binary,
        input.currentTokenHash,
      )
      .input(
        'replacementId',
        sql.UniqueIdentifier,
        input.replacement.refreshTokenId,
      )
      .input(
        'replacementSessionId',
        sql.UniqueIdentifier,
        input.replacement.sessionId,
      )
      .input(
        'replacementFamilyId',
        sql.UniqueIdentifier,
        input.replacement.familyId,
      )
      .input(
        'replacementHash',
        sql.Binary,
        input.replacement.tokenHash,
      )
      .input(
        'replacementExpiresAtUtc',
        sql.DateTime2(3),
        input.replacement.expiresAtUtc,
      );

    const result = await request.query<{
      Status: string;
    }>(`
      SET NOCOUNT ON;

      DECLARE
        @RefreshTokenId uniqueidentifier,
        @SessionId uniqueidentifier,
        @FamilyId uniqueidentifier,
        @ConsumedAtUtc datetime2(3),
        @RevokedAtUtc datetime2(3),
        @ExpiresAtUtc datetime2(3),
        @SessionActive bit,
        @Now datetime2(3) = SYSUTCDATETIME();

      /*
       * Serializa los intentos concurrentes de rotación
       * del mismo refresh token.
       */
      SELECT
        @RefreshTokenId = [RefreshTokenId],
        @SessionId = [SessionId],
        @FamilyId = [FamilyId],
        @ConsumedAtUtc = [ConsumedAtUtc],
        @RevokedAtUtc = [RevokedAtUtc],
        @ExpiresAtUtc = [ExpiresAtUtc]
      FROM [identity].[RefreshTokens]
        WITH (UPDLOCK, HOLDLOCK)
      WHERE [TokenHash] = @currentTokenHash;

      IF @RefreshTokenId IS NULL
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
       * Un token previamente consumido representa
       * un posible intento de reutilización.
       */
      IF @ConsumedAtUtc IS NOT NULL
      BEGIN
        UPDATE [identity].[RefreshTokens]
        SET [RevokedAtUtc] = @Now
        WHERE [FamilyId] = @FamilyId
          AND [RevokedAtUtc] IS NULL;

        UPDATE [identity].[UserSessions]
        SET
          [RevokedAtUtc] = @Now,
          [RevokeReason] = 'REFRESH_REUSE'
        WHERE [SessionId] = @SessionId
          AND [RevokedAtUtc] IS NULL;

        SELECT 'REUSE_DETECTED' AS [Status];
        RETURN;
      END;

      IF @RevokedAtUtc IS NOT NULL OR @ExpiresAtUtc <= @Now
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
       * Comprueba la sesión vinculada.
       * Se mantiene el orden de bloqueo:
       * RefreshTokens -> UserSessions.
       */
      SELECT
        @SessionActive =
          CASE
            WHEN [RevokedAtUtc] IS NULL
             AND [ExpiresAtUtc] > @Now
            THEN 1
            ELSE 0
          END
      FROM [identity].[UserSessions]
        WITH (UPDLOCK, HOLDLOCK)
      WHERE [SessionId] = @SessionId;

      IF ISNULL(@SessionActive, 0) = 0
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
       * La nueva fila se crea antes de actualizar
       * la referencia ReplacedByRefreshTokenId.
       */
      INSERT INTO [identity].[RefreshTokens] (
        [RefreshTokenId],
        [SessionId],
        [FamilyId],
        [TokenHash],
        [IssuedAtUtc],
        [ExpiresAtUtc]
      )
      VALUES (
        @replacementId,
        @SessionId,
        @FamilyId,
        @replacementHash,
        @Now,
        @replacementExpiresAtUtc
      );

      UPDATE [identity].[RefreshTokens]
      SET
        [ConsumedAtUtc] = @Now,
        [ReplacedByRefreshTokenId] = @replacementId
      WHERE [RefreshTokenId] = @RefreshTokenId
        AND [ConsumedAtUtc] IS NULL
        AND [RevokedAtUtc] IS NULL;

      IF @@ROWCOUNT <> 1
      BEGIN
        THROW 51001, 'No fue posible completar la rotación.', 1;
      END;

      SELECT 'ROTATED' AS [Status];
    `);

    const status = result.recordset[0]?.Status;

    if (
      status === 'ROTATED' ||
      status === 'INVALID' ||
      status === 'REUSE_DETECTED'
    ) {
      return { status };
    }

    throw new Error(
      'SQL Server devolvió un resultado inesperado al rotar el refresh token.',
    );
  }

  private getTransaction(
    context: TransactionContext,
  ): sql.Transaction {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción no pertenece a SQL Server.',
      );
    }

    return context.transaction;
  }

  private validateInput(
    input: CreateRefreshTokenInput,
  ): void {
    if (
      !input.refreshTokenId ||
      !input.sessionId ||
      !input.familyId
    ) {
      throw new Error(
        'Los identificadores del refresh token son obligatorios.',
      );
    }

    this.validateHash(input.tokenHash);

    if (
      !Number.isFinite(input.expiresAtUtc.getTime()) ||
      input.expiresAtUtc.getTime() <= Date.now()
    ) {
      throw new Error(
        'La expiración del refresh token debe ser futura.',
      );
    }
  }

  private validateHash(hash: Buffer): void {
    if (!Buffer.isBuffer(hash) || hash.length !== 32) {
      throw new Error(
        'El hash del refresh token debe contener exactamente 32 bytes.',
      );
    }
  }
}
