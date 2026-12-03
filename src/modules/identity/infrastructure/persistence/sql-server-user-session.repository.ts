
import sql from 'mssql';

import type {
  UserSessionRepositoryPort,
  CreateUserSessionInput,
} from '../../application/ports/user-session.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

/**
 * Adaptador SQL Server para la persistencia de sesiones.
 *
 * Responsabilidades:
 * - Crear sesiones autenticadas.
 * - Consultar la vigencia de una sesión.
 *
 * No emite JWT ni genera refresh tokens.
 */
export class SqlServerUserSessionRepository
  implements UserSessionRepositoryPort {

  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async create(
    input: CreateUserSessionInput,
    context: TransactionContext,
  ): Promise<void> {
    this.validateInput(input);

    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    const request = new sql.Request(context.transaction);

    request
      .input('sessionId', sql.UniqueIdentifier, input.sessionId)
      .input('userId', sql.UniqueIdentifier, input.userId)
      .input('expiresAtUtc', sql.DateTime2(3), input.expiresAtUtc)
      .input(
        'ipAddress',
        sql.VarBinary(16),
        input.ipAddress ?? null,
      )
      .input(
        'userAgent',
        sql.NVarChar(512),
        input.userAgent ?? null,
      )
      .input(
        'deviceLabel',
        sql.NVarChar(120),
        input.deviceLabel ?? null,
      );

    await request.query(`
      INSERT INTO [identity].[UserSessions] (
        [SessionId],
        [UserId],
        [CreatedAtUtc],
        [ExpiresAtUtc],
        [IpAddress],
        [UserAgent],
        [DeviceLabel]
      )
      VALUES (
        @sessionId,
        @userId,
        SYSUTCDATETIME(),
        @expiresAtUtc,
        @ipAddress,
        @userAgent,
        @deviceLabel
      );
    `);
  }

  public async isActive(
    sessionId: string,
    userId: string,
  ): Promise<boolean> {
    if (
      typeof sessionId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(sessionId) ||
      typeof userId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(userId)
    ) {
      return false;
    }

    const request = this.database
      .getPool()
      .request();

    request
      .input('sessionId', sql.UniqueIdentifier, sessionId)
      .input('userId', sql.UniqueIdentifier, userId);

    const result = await request.query<{
      IsActive: boolean;
    }>(`
      SELECT
        CAST(
          CASE
            WHEN [RevokedAtUtc] IS NULL
             AND [ExpiresAtUtc] > SYSUTCDATETIME()
            THEN 1
            ELSE 0
          END
        AS bit) AS [IsActive]
      FROM [identity].[UserSessions]
      WHERE [SessionId] = @sessionId
        AND [UserId] = @userId;
    `);

    return result.recordset[0]?.IsActive === true;
  }

  private validateInput(
    input: CreateUserSessionInput,
  ): void {
    if (
      !input.sessionId ||
      !input.userId ||
      !Number.isFinite(input.expiresAtUtc.getTime())
    ) {
      throw new Error(
        'Los datos proporcionados para crear la sesión no son válidos.',
      );
    }

    if (input.expiresAtUtc.getTime() <= Date.now()) {
      throw new Error(
        'La fecha de expiración de la sesión debe ser futura.',
      );
    }

    if (
      input.ipAddress !== undefined &&
      input.ipAddress !== null &&
      ![4, 16].includes(input.ipAddress.length)
    ) {
      throw new Error(
        'La dirección IP debe contener 4 o 16 bytes.',
      );
    }

    if (
      input.userAgent !== undefined &&
      input.userAgent !== null &&
      input.userAgent.length > 512
    ) {
      throw new Error(
        'El User-Agent supera la longitud permitida.',
      );
    }

    if (
      input.deviceLabel !== undefined &&
      input.deviceLabel !== null &&
      input.deviceLabel.length > 120
    ) {
      throw new Error(
        'La etiqueta del dispositivo supera la longitud permitida.',
      );
    }
  }
}
