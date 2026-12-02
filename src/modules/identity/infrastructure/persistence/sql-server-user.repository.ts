
import sql from 'mssql';

import type { UserStatusRepositoryPort } from '../../application/ports/user-status.repository.port.js';

import type { UserRepositoryPort } from '../../application/ports/user.repository.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { User } from '../../domain/user.entity.js';
import { USER_STATUSES, type UserStatus } from '../../domain/user-status.js';
import { EmailAlreadyExistsError } from '../../domain/identity.errors.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface UserRow {
  UserId: string;
  Email: string;
  NormalizedEmail: string;
  DisplayName: string;
  Status: string;
  ManagerUserId: string | null;
}

export class SqlServerUserRepository implements UserRepositoryPort, UserStatusRepositoryPort {
  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async findById(
    userId: string,
    context?: TransactionContext,
  ): Promise<User | null> {
    const request = this.createRequest(context);
    request.input('userId', sql.UniqueIdentifier, userId);

    const result = await request.query<UserRow>(`
      SELECT TOP (1)
        [UserId],
        [Email],
        [NormalizedEmail],
        [DisplayName],
        [Status],
        [ManagerUserId]
      FROM [identity].[Users]
      WHERE [UserId] = @userId;
    `);

    const row = result.recordset[0];
    return row ? this.mapToDomain(row) : null;
  }


/**
 * Cambia el estado del usuario mediante una actualización
 * condicional y dentro de la transacción proporcionada.
 *
 * Evita sobrescribir un estado que haya cambiado
 * por una operación concurrente.
 */
public async transitionStatus(
  userId: string,
  expectedStatus: UserStatus,
  nextStatus: UserStatus,
  context: TransactionContext,
): Promise<boolean> {
  const request = this.createRequest(context);

  request
    .input('userId', sql.UniqueIdentifier, userId)
    .input('expectedStatus', sql.VarChar(40), expectedStatus)
    .input('nextStatus', sql.VarChar(40), nextStatus);

  const result = await request.query<{ UserId: string }>(`
    UPDATE [identity].[Users]
    SET
      [Status] = @nextStatus,
      [UpdatedAtUtc] = SYSUTCDATETIME()
    OUTPUT inserted.[UserId]
    WHERE [UserId] = @userId
      AND [Status] = @expectedStatus
      AND [DeactivatedAtUtc] IS NULL;
  `);

  return result.recordset.length === 1;
}


  public async findByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext,
  ): Promise<User | null> {
    const request = this.createRequest(context);

    request.input(
      'normalizedEmail',
      sql.NVarChar(320),
      this.normalizeEmail(normalizedEmail),
    );

    const result = await request.query<UserRow>(`
      SELECT TOP (1)
        [UserId],
        [Email],
        [NormalizedEmail],
        [DisplayName],
        [Status],
        [ManagerUserId]
      FROM [identity].[Users]
      WHERE [NormalizedEmail] = @normalizedEmail;
    `);

    const row = result.recordset[0];
    return row ? this.mapToDomain(row) : null;
  }

  public async existsByNormalizedEmail(
    normalizedEmail: string,
    context?: TransactionContext,
  ): Promise<boolean> {
    const request = this.createRequest(context);

    request.input(
      'normalizedEmail',
      sql.NVarChar(320),
      this.normalizeEmail(normalizedEmail),
    );

    const result = await request.query<{ Exists: boolean }>(`
      SELECT CAST(
        CASE WHEN EXISTS (
          SELECT 1
          FROM [identity].[Users]
          WHERE [NormalizedEmail] = @normalizedEmail
        )
        THEN 1 ELSE 0 END
      AS bit) AS [Exists];
    `);

    return result.recordset[0]?.Exists === true;
  }

  public async save(
    user: User,
    context?: TransactionContext,
  ): Promise<void> {
    const request = this.createRequest(context);

    request
      .input('userId', sql.UniqueIdentifier, user.id)
      .input('email', sql.NVarChar(320), user.email)
      .input('normalizedEmail', sql.NVarChar(320), user.normalizedEmail)
      .input('displayName', sql.NVarChar(160), user.displayName)
      .input('status', sql.VarChar(40), user.status)
      .input('managerUserId', sql.UniqueIdentifier, user.managerUserId);

    try {
      await request.query(`
        INSERT INTO [identity].[Users]
        (
          [UserId],
          [Email],
          [NormalizedEmail],
          [DisplayName],
          [Status],
          [ManagerUserId]
        )
        VALUES
        (
          @userId,
          @email,
          @normalizedEmail,
          @displayName,
          @status,
          @managerUserId
        );
      `);
    } catch (error) {
      if (this.isUniqueConstraintViolation(error)) {
        throw new EmailAlreadyExistsError();
      }

      throw error;
    }
  }

  private mapToDomain(row: UserRow): User {
    if (!USER_STATUSES.includes(row.Status as UserStatus)) {
      throw new Error(
        `Estado de usuario no reconocido: ${row.Status}.`,
      );
    }

    const user = User.create({
      id: row.UserId,
      email: row.Email,
      displayName: row.DisplayName,
      status: row.Status as UserStatus,
      managerUserId: row.ManagerUserId,
    });

    if (user.normalizedEmail !== row.NormalizedEmail) {
      throw new Error(
        'El correo normalizado almacenado no coincide con la regla de dominio.',
      );
    }

    return user;
  }

  private normalizeEmail(email: string): string {
    return email.trim().toLocaleLowerCase('en-US');
  }

  private createRequest(
    context?: TransactionContext,
  ): sql.Request {
    if (context === undefined) {
      return this.database.getPool().request();
    }

    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    return new sql.Request(context.transaction);
  }

  private isUniqueConstraintViolation(error: unknown): boolean {
    if (
      typeof error !== 'object' ||
      error === null ||
      !('number' in error)
    ) {
      return false;
    }

    const number = (error as { number?: unknown }).number;

    return number === 2601 || number === 2627;
  }
}
