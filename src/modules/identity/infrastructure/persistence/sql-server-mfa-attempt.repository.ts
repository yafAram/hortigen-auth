
import sql from 'mssql';

import type {
  MfaAttemptRepositoryPort,
  MfaAttemptState,
} from '../../application/ports/mfa-attempt.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface MfaAttemptRow {
  FailedAttempts: number;
  LockedUntilUtc: Date | null;
  IsLocked: boolean;
}

/**
 * Adaptador SQL Server para el bloqueo MFA por usuario.
 *
 * Todas las escrituras se ejecutan dentro de la transacción del
 * caso de uso. El bloqueo de la fila identity.Users se adquiere
 * antes que la fila identity.UserMfaSecurity para mantener un
 * orden de bloqueos consistente con AuthChallenges.
 */
export class SqlServerMfaAttemptRepository
  implements MfaAttemptRepositoryPort {
  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async findStateForUpdate(
    userId: string,
    context: TransactionContext,
  ): Promise<MfaAttemptState> {
    const request = new sql.Request(this.getTransaction(context));
    request.input('userId', sql.UniqueIdentifier, userId);

    const result = await request.query<MfaAttemptRow>(`
      SET NOCOUNT ON;

      DECLARE @LockedUserId uniqueidentifier;

      SELECT @LockedUserId = [UserId]
      FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;

      IF @LockedUserId IS NULL
        THROW 51031, 'MFA_ATTEMPT_USER_NOT_FOUND', 1;

      /*
       * La fila puede no existir todavía. HOLDLOCK + UPDLOCK
       * sobre la clave primaria serializa su creación.
       */
      IF NOT EXISTS (
        SELECT 1
        FROM [identity].[UserMfaSecurity] WITH (UPDLOCK, HOLDLOCK)
        WHERE [UserId] = @userId
      )
      BEGIN
        INSERT INTO [identity].[UserMfaSecurity]
          ([UserId], [FailedAttempts], [LockedUntilUtc], [LastFailedAtUtc])
        VALUES
          (@userId, 0, NULL, NULL);
      END;

      SELECT
        [FailedAttempts],
        [LockedUntilUtc],
        CAST(
          CASE
            WHEN [LockedUntilUtc] > SYSUTCDATETIME() THEN 1
            ELSE 0
          END AS bit
        ) AS IsLocked
      FROM [identity].[UserMfaSecurity] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;
    `);

    const row = result.recordset[0];
    if (!row) {
      throw new Error('No fue posible recuperar el estado de intentos MFA.');
    }

    return this.toState(row);
  }

  public async registerFailure(
    userId: string,
    maxFailedAttempts: number,
    lockoutMinutes: number,
    context: TransactionContext,
  ): Promise<MfaAttemptState> {
    this.assertPolicy(maxFailedAttempts, lockoutMinutes);

    const request = new sql.Request(this.getTransaction(context));
    request
      .input('userId', sql.UniqueIdentifier, userId)
      .input('maxFailedAttempts', sql.TinyInt, maxFailedAttempts)
      .input('lockoutMinutes', sql.Int, lockoutMinutes);

    const result = await request.query<MfaAttemptRow>(`
      SET NOCOUNT ON;

      DECLARE @LockedUserId uniqueidentifier;
      DECLARE @CurrentFailedAttempts tinyint;
      DECLARE @CurrentLockedUntilUtc datetime2(3);
      DECLARE @NowUtc datetime2(3) = SYSUTCDATETIME();

      SELECT @LockedUserId = [UserId]
      FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;

      IF @LockedUserId IS NULL
        THROW 51031, 'MFA_ATTEMPT_USER_NOT_FOUND', 1;

      IF NOT EXISTS (
        SELECT 1
        FROM [identity].[UserMfaSecurity] WITH (UPDLOCK, HOLDLOCK)
        WHERE [UserId] = @userId
      )
      BEGIN
        INSERT INTO [identity].[UserMfaSecurity]
          ([UserId], [FailedAttempts], [LockedUntilUtc], [LastFailedAtUtc])
        VALUES
          (@userId, 0, NULL, NULL);
      END;

      SELECT
        @CurrentFailedAttempts = [FailedAttempts],
        @CurrentLockedUntilUtc = [LockedUntilUtc]
      FROM [identity].[UserMfaSecurity] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;

      /*
       * Un bloqueo vigente no se extiende ni incrementa.
       * El contador tampoco puede reiniciarse solicitando otro challenge.
       */
      IF @CurrentLockedUntilUtc IS NOT NULL
         AND @CurrentLockedUntilUtc > @NowUtc
      BEGIN
        SELECT
          [FailedAttempts],
          [LockedUntilUtc],
          CAST(1 AS bit) AS IsLocked
        FROM [identity].[UserMfaSecurity]
        WHERE [UserId] = @userId;
        RETURN;
      END;

      /*
       * Al expirar el bloqueo, el siguiente fallo inicia
       * una nueva ventana de conteo.
       */
      IF @CurrentLockedUntilUtc IS NOT NULL
         AND @CurrentLockedUntilUtc <= @NowUtc
      BEGIN
        SET @CurrentFailedAttempts = 0;
      END;

      SET @CurrentFailedAttempts = @CurrentFailedAttempts + 1;

      UPDATE [identity].[UserMfaSecurity]
      SET
        [FailedAttempts] = @CurrentFailedAttempts,
        [LockedUntilUtc] =
          CASE
            WHEN @CurrentFailedAttempts >= @maxFailedAttempts
            THEN DATEADD(MINUTE, @lockoutMinutes, @NowUtc)
            ELSE NULL
          END,
        [LastFailedAtUtc] = @NowUtc,
        [UpdatedAtUtc] = @NowUtc
      WHERE [UserId] = @userId;

      SELECT
        [FailedAttempts],
        [LockedUntilUtc],
        CAST(
          CASE
            WHEN [LockedUntilUtc] > SYSUTCDATETIME() THEN 1
            ELSE 0
          END AS bit
        ) AS IsLocked
      FROM [identity].[UserMfaSecurity]
      WHERE [UserId] = @userId;
    `);

    const row = result.recordset[0];
    if (!row) {
      throw new Error('No fue posible registrar el fallo MFA.');
    }

    return this.toState(row);
  }

  public async resetAfterSuccess(
    userId: string,
    context: TransactionContext,
  ): Promise<void> {
    const request = new sql.Request(this.getTransaction(context));
    request.input('userId', sql.UniqueIdentifier, userId);

    await request.query(`
      UPDATE [identity].[UserMfaSecurity]
      SET
        [FailedAttempts] = 0,
        [LockedUntilUtc] = NULL,
        [LastFailedAtUtc] = NULL,
        [UpdatedAtUtc] = SYSUTCDATETIME()
      WHERE [UserId] = @userId;
    `);
  }

  private toState(row: MfaAttemptRow): MfaAttemptState {
    return {
      failedAttempts: row.FailedAttempts,
      lockedUntilUtc: row.LockedUntilUtc,
      isLocked: row.IsLocked,
    };
  }

  private assertPolicy(
    maxFailedAttempts: number,
    lockoutMinutes: number,
  ): void {
    if (
      !Number.isInteger(maxFailedAttempts) ||
      maxFailedAttempts < 1 ||
      maxFailedAttempts > 20
    ) {
      throw new Error('El umbral de intentos MFA no es válido.');
    }

    if (
      !Number.isInteger(lockoutMinutes) ||
      lockoutMinutes < 1 ||
      lockoutMinutes > 1440
    ) {
      throw new Error('La duración del bloqueo MFA no es válida.');
    }
  }

  private getTransaction(context: TransactionContext): sql.Transaction {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    return context.transaction;
  }
}
