
import sql from 'mssql';

import type {
  RefreshTokenRepositoryPort,
  CreateRefreshTokenInput,
  RotateRefreshTokenInput,
  RefreshTokenRotationResult,
} from '../../application/ports/refresh-token.repository.port.js';

import type {
  TransactionContext,
} from '../../../../shared/application/ports/transaction-context.port.js';

import {
  SqlServerTransactionContext,
} from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

interface RotationRow {
  readonly Status: string;
  readonly UserId?: string;
  readonly SessionId?: string;
  readonly FamilyId?: string;
  readonly SessionExpiresAtUtc?: Date;
  readonly RefreshTokenExpiresAtUtc?: Date;
}

/**
 * Adaptador de persistencia de refresh tokens para SQL Server.
 *
 * Responsabilidades:
 * - Guardar hashes de refresh tokens.
 * - Rotar tokens dentro de una transacción.
 * - Detectar reutilización de tokens consumidos.
 * - Revocar la familia y sesión ante una reutilización.
 *
 * No genera tokens ni emite JWT.
 */
export class SqlServerRefreshTokenRepository
  implements RefreshTokenRepositoryPort {

  public async create(
    input: CreateRefreshTokenInput,
    context: TransactionContext,
  ): Promise<void> {
    this.validateCreateInput(input);

    const transaction = this.getTransaction(context);
    const request = new sql.Request(transaction);

    request
      .input(
        'refreshTokenId',
        sql.UniqueIdentifier,
        input.refreshTokenId,
      )
      .input(
        'sessionId',
        sql.UniqueIdentifier,
        input.sessionId,
      )
      .input(
        'familyId',
        sql.UniqueIdentifier,
        input.familyId,
      )
      .input(
        'tokenHash',
        sql.Binary,
        input.tokenHash,
      )
      .input(
        'expiresAtUtc',
        sql.DateTime2(3),
        input.expiresAtUtc,
      );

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
    this.validateHash(input.currentTokenHash);

    this.validateReplacement(input.replacement);

    const transaction = this.getTransaction(context);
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
        'replacementHash',
        sql.Binary,
        input.replacement.tokenHash,
      )
      .input(
        'replacementExpiresAtUtc',
        sql.DateTime2(3),
        input.replacement.expiresAtUtc,
      );

    const result = await request.query<RotationRow>(`
      SET NOCOUNT ON;

      DECLARE
  @RefreshTokenId uniqueidentifier,
  @SessionId uniqueidentifier,
  @FamilyId uniqueidentifier,
  @UserId uniqueidentifier,
  @UserStatus varchar(40),
  @ConsumedAtUtc datetime2(3),
  @RevokedAtUtc datetime2(3),
  @ExpiresAtUtc datetime2(3),
  @SessionExpiresAtUtc datetime2(3),
  @SessionActive bit,
  @NewRefreshExpiresAtUtc datetime2(3),
  @Now datetime2(3) = SYSUTCDATETIME();

      /*
       * Bloquea el refresh token para serializar
       * las solicitudes concurrentes de rotación.
       */
      SELECT
        @RefreshTokenId = rt.[RefreshTokenId],
        @SessionId = rt.[SessionId],
        @FamilyId = rt.[FamilyId],
        @ConsumedAtUtc = rt.[ConsumedAtUtc],
        @RevokedAtUtc = rt.[RevokedAtUtc],
        @ExpiresAtUtc = rt.[ExpiresAtUtc]
      FROM [identity].[RefreshTokens] AS rt
        WITH (UPDLOCK, HOLDLOCK)
      WHERE rt.[TokenHash] = @currentTokenHash;

      IF @RefreshTokenId IS NULL
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;
      

      /*
       * Un token consumido que vuelve a presentarse
       * indica una posible reutilización.
       *
       * Se revoca toda la familia y su sesión.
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

        SELECT
          'REUSE_DETECTED' AS [Status],
          s.[UserId],
          s.[SessionId],
          @FamilyId AS [FamilyId]
        FROM [identity].[UserSessions] AS s
        WHERE s.[SessionId] = @SessionId;

        RETURN;
      END;

      IF
        @RevokedAtUtc IS NOT NULL
        OR @ExpiresAtUtc <= @Now
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
       * Bloquea y valida la sesión asociada.
       */
      SELECT
        @UserId = s.[UserId],
        @SessionExpiresAtUtc = s.[ExpiresAtUtc],
        @SessionActive =
          CASE
            WHEN s.[RevokedAtUtc] IS NULL
             AND s.[ExpiresAtUtc] > @Now
            THEN 1
            ELSE 0
          END
      FROM [identity].[UserSessions] AS s
        WITH (UPDLOCK, HOLDLOCK)
      WHERE s.[SessionId] = @SessionId;

      IF ISNULL(@SessionActive, 0) = 0
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
 * Comprueba el estado actual del usuario.
 *
 * UPDLOCK + HOLDLOCK mantienen el bloqueo de la fila
 * durante la transacción para evitar validar un estado
 * que cambie concurrentemente.
 *
 * Solo los usuarios ACTIVE pueden renovar sesiones.
 */
SELECT
  @UserStatus = u.[Status]
FROM [identity].[Users] AS u
  WITH (UPDLOCK, HOLDLOCK)
WHERE u.[UserId] = @UserId;

IF ISNULL(@UserStatus, '') <> 'ACTIVE'
BEGIN
  /*
   * La cuenta ya no está autorizada.
   * Revocamos todos los refresh tokens de su familia
   * y la sesión asociada.
   */
  UPDATE [identity].[RefreshTokens]
  SET [RevokedAtUtc] = @Now
  WHERE [FamilyId] = @FamilyId
    AND [RevokedAtUtc] IS NULL;

  UPDATE [identity].[UserSessions]
  SET
    [RevokedAtUtc] = @Now,
    [RevokeReason] = 'USER_INACTIVE'
  WHERE [SessionId] = @SessionId
    AND [RevokedAtUtc] IS NULL;

  SELECT 'INVALID' AS [Status];
  RETURN;
END;

      /*
       * La expiración del nuevo refresh token nunca
       * puede superar la expiración de la sesión.
       */
      SET @NewRefreshExpiresAtUtc =
        CASE
          WHEN @replacementExpiresAtUtc < @SessionExpiresAtUtc
            THEN @replacementExpiresAtUtc
          ELSE @SessionExpiresAtUtc
        END;

      IF @NewRefreshExpiresAtUtc <= @Now
      BEGIN
        SELECT 'INVALID' AS [Status];
        RETURN;
      END;

      /*
       * Inserta el nuevo token dentro de la misma
       * transacción antes de consumir el anterior.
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
        @NewRefreshExpiresAtUtc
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
        THROW 51001,
          'No fue posible completar la rotación del refresh token.',
          1;
      END;

      SELECT
        'ROTATED' AS [Status],
        @UserId AS [UserId],
        @SessionId AS [SessionId],
        @FamilyId AS [FamilyId],
        @SessionExpiresAtUtc AS [SessionExpiresAtUtc],
        @NewRefreshExpiresAtUtc AS [RefreshTokenExpiresAtUtc];
    `);

    const row = result.recordset[0];

    if (!row) {
      throw new Error(
        'SQL Server no devolvió el resultado de la rotación.',
      );
    }

    if (row.Status === 'INVALID') {
      return { status: 'INVALID' };
    }

    if (row.Status === 'REUSE_DETECTED') {
      if (
        !row.UserId ||
        !row.SessionId ||
        !row.FamilyId
      ) {
        throw new Error(
          'SQL Server devolvió datos incompletos al detectar reutilización.',
        );
      }

      return {
        status: 'REUSE_DETECTED',
        userId: row.UserId,
        sessionId: row.SessionId,
        familyId: row.FamilyId,
      };
    }

    if (
      row.Status === 'ROTATED' &&
      row.UserId &&
      row.SessionId &&
      row.FamilyId &&
      row.SessionExpiresAtUtc &&
      row.RefreshTokenExpiresAtUtc
    ) {
      return {
        status: 'ROTATED',
        userId: row.UserId,
        sessionId: row.SessionId,
        familyId: row.FamilyId,
        sessionExpiresAtUtc: new Date(
          row.SessionExpiresAtUtc,
        ),
        refreshTokenExpiresAtUtc: new Date(
          row.RefreshTokenExpiresAtUtc,
        ),
      };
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

  private validateCreateInput(
    input: CreateRefreshTokenInput,
  ): void {
    if (
      !UUID_PATTERN.test(input.refreshTokenId) ||
      !UUID_PATTERN.test(input.sessionId) ||
      !UUID_PATTERN.test(input.familyId)
    ) {
      throw new Error(
        'Los identificadores del refresh token no son válidos.',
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

  private validateReplacement(
    input: RotateRefreshTokenInput['replacement'],
  ): void {
    if (!UUID_PATTERN.test(input.refreshTokenId)) {
      throw new Error(
        'El identificador del nuevo refresh token no es válido.',
      );
    }

    this.validateHash(input.tokenHash);

    if (
      !Number.isFinite(input.expiresAtUtc.getTime()) ||
      input.expiresAtUtc.getTime() <= Date.now()
    ) {
      throw new Error(
        'La expiración del nuevo refresh token debe ser futura.',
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
