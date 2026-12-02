
import sql from 'mssql';

import type {
  LoginAttemptRepositoryPort,
  LoginAttemptState,
} from '../../application/ports/login-attempt.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface LoginAttemptRow {
  FailedLoginCount: number;
  LockoutEndAtUtc: Date | null;
}

interface UpdatedUserRow {
  UserId: string;
}

/**
 * Adaptador de control de intentos de autenticación.
 *
 * Las operaciones de escritura son atómicas y se ejecutan
 * dentro de la transacción recibida.
 */
export class SqlServerLoginAttemptRepository
  implements LoginAttemptRepositoryPort {

  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async findState(
    userId: string,
  ): Promise<LoginAttemptState | null> {
    const request = this.database.getPool().request();

    request.input('userId', sql.UniqueIdentifier, userId);

    const result = await request.query<LoginAttemptRow>(`
      SELECT TOP (1)
        [FailedLoginCount],
        [LockoutEndAtUtc]
      FROM [identity].[Users]
      WHERE [UserId] = @userId;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    return {
      failedLoginCount: row.FailedLoginCount,
      lockoutEndAtUtc: row.LockoutEndAtUtc,
    };
  }


public async recordFailure(
  userId: string,
  maxFailedAttempts: number,
  lockoutMinutes: number,
  context: TransactionContext,
): Promise<void> {
  if (
    !Number.isInteger(maxFailedAttempts) ||
    maxFailedAttempts < 1 ||
    maxFailedAttempts > 100
  ) {
    throw new Error('El umbral de intentos no es válido.');
  }

  if (
    !Number.isInteger(lockoutMinutes) ||
    lockoutMinutes < 1 ||
    lockoutMinutes > 1440
  ) {
    throw new Error('La duración del bloqueo no es válida.');
  }

  const request = new sql.Request(
    this.getTransaction(context),
  );

  // Parámetros enviados de forma segura mediante mssql.
  request
    .input('userId', sql.UniqueIdentifier, userId)
    .input(
      'maxFailedAttempts',
      sql.SmallInt,
      maxFailedAttempts,
    )
    .input(
      'lockoutMinutes',
      sql.Int,
      lockoutMinutes,
    );

  await request.query(`
    SET NOCOUNT ON;

    DECLARE @CurrentFailedCount smallint;
    DECLARE @CurrentLockoutEnd datetime2(3);
    DECLARE @NewFailedCount smallint;

    /*
     * Bloqueamos la fila para evitar incrementos
     * inconsistentes por solicitudes concurrentes.
     */
    SELECT
      @CurrentFailedCount = [FailedLoginCount],
      @CurrentLockoutEnd = [LockoutEndAtUtc]
    FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
    WHERE [UserId] = @userId
      AND [DeactivatedAtUtc] IS NULL;

    IF @CurrentFailedCount IS NULL
    BEGIN
      THROW 51021, 'LOGIN_USER_NOT_FOUND', 1;
    END;

    /*
     * No incrementamos durante un bloqueo vigente.
     */
    IF @CurrentLockoutEnd IS NOT NULL
       AND @CurrentLockoutEnd > SYSUTCDATETIME()
    BEGIN
      RETURN;
    END;

    /*
     * Reiniciamos el contador cuando vence el bloqueo.
     */
    SET @CurrentFailedCount =
      CASE
        WHEN @CurrentLockoutEnd IS NOT NULL
          AND @CurrentLockoutEnd <= SYSUTCDATETIME()
        THEN 0
        ELSE @CurrentFailedCount
      END;

    SET @NewFailedCount = @CurrentFailedCount + 1;

    UPDATE [identity].[Users]
    SET
      [FailedLoginCount] = @NewFailedCount,

      [LockoutEndAtUtc] =
        CASE
          WHEN @NewFailedCount >= @maxFailedAttempts
          THEN DATEADD(
            MINUTE,
            @lockoutMinutes,
            SYSUTCDATETIME()
          )
          ELSE NULL
        END,

      [UpdatedAtUtc] = SYSUTCDATETIME()

    WHERE [UserId] = @userId
      AND [DeactivatedAtUtc] IS NULL;
  `);
}


   public async recordSuccess(
    userId: string,
    context: TransactionContext,
  ): Promise<boolean> {
    const request = new sql.Request(
      this.getTransaction(context),
    );

    request.input('userId', sql.UniqueIdentifier, userId);

    /*
     * La actualización es también la última validación
     * de seguridad antes de emitir el desafío.
     *
     * SQL Server evalúa todas las condiciones en la misma
     * operación, evitando depender de una lectura anterior.
     */
    const result = await request.query<UpdatedUserRow>(`
      SET NOCOUNT ON;

      UPDATE [identity].[Users]
      SET
        [FailedLoginCount] = 0,
        [LockoutEndAtUtc] = NULL,
        [LastLoginAtUtc] = SYSUTCDATETIME(),
        [UpdatedAtUtc] = SYSUTCDATETIME()

      OUTPUT inserted.[UserId]

      WHERE [UserId] = @userId
        AND [DeactivatedAtUtc] IS NULL
        AND [Status] IN (
          'MFA_ENROLLMENT_REQUIRED',
          'MFA_VERIFIED',
          'ACTIVE'
        )
        AND (
          [LockoutEndAtUtc] IS NULL
          OR [LockoutEndAtUtc] <= SYSUTCDATETIME()
        );
    `);

    /*
     * Cero filas actualizadas significa que la cuenta
     * dejó de ser elegible o fue bloqueada concurrentemente.
     */
    return result.recordset.length === 1;
  }

  private getTransaction(
    context: TransactionContext,
  ): sql.Transaction {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    return context.transaction;
  }
}
