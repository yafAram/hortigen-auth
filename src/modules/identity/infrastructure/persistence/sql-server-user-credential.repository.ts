import sql from 'mssql';

import type {
  UserCredentialRepositoryPort,
  UserCredentialRecord,
  PasswordAlgorithm,
  ChangePasswordPersistenceInput
} from '../../application/ports/user-credential.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface UserCredentialRow {
  UserId: string;
  PasswordHash: string;
  PasswordAlgorithm: string;
  MustChangePassword: boolean;
}

const PASSWORD_ALGORITHMS: readonly PasswordAlgorithm[] = [
  'ARGON2ID',
  'PBKDF2',
  'BCRYPT'
];

/**
 * Adaptador SQL Server para identity.UserCredentials.
 *
 * No recibe contraseñas en texto plano.
 * El hash debe generarse previamente mediante PasswordHasherPort.
 */
export class SqlServerUserCredentialRepository
  implements UserCredentialRepositoryPort {

  public constructor(
    private readonly database: SqlServerConnection
  ) {}

  public async findByUserId(
    userId: string,
    context?: TransactionContext
  ): Promise<UserCredentialRecord | null> {
    const request = this.createRequest(context);

    request.input('userId', sql.UniqueIdentifier, userId);

    const result = await request.query<UserCredentialRow>(`
      SELECT TOP (1)
        [UserId],
        [PasswordHash],
        [PasswordAlgorithm],
        [MustChangePassword]
      FROM [identity].[UserCredentials]
      WHERE [UserId] = @userId;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    return this.mapToDomain(row);
  }

  public async save(
    credentials: UserCredentialRecord,
    context?: TransactionContext
  ): Promise<void> {
    this.validateAlgorithm(credentials.passwordAlgorithm);

    const request = this.createRequest(context);

    request
      .input('userId', sql.UniqueIdentifier, credentials.userId)
      .input('passwordHash', sql.NVarChar(512), credentials.passwordHash)
      .input(
        'passwordAlgorithm',
        sql.VarChar(30),
        credentials.passwordAlgorithm
      )
      .input(
        'mustChangePassword',
        sql.Bit,
        credentials.mustChangePassword
      );

    await request.query(`
      INSERT INTO [identity].[UserCredentials]
        (
          [UserId],
          [PasswordHash],
          [PasswordAlgorithm],
          [MustChangePassword]
        )
      VALUES
        (
          @userId,
          @passwordHash,
          @passwordAlgorithm,
          @mustChangePassword
        );
    `);
  }

  public async changePassword(
    input: ChangePasswordPersistenceInput,
    context: TransactionContext
  ): Promise<boolean> {
    const request = this.createRequest(context);

    request
      .input('userId', sql.UniqueIdentifier, input.userId)
      .input(
        'expectedPreviousHash',
        sql.NVarChar(512),
        input.expectedPreviousHash
      )
      .input(
        'newPasswordHash',
        sql.NVarChar(512),
        input.newPasswordHash
      );

    /*
     * Control optimista: si otra transacción cambió el hash entre
     * la lectura y esta escritura, no se actualiza ninguna fila.
     */
    const result = await request.query(`
      UPDATE [identity].[UserCredentials]
      SET
        [PasswordHash] = @newPasswordHash,
        [PasswordAlgorithm] = 'ARGON2ID',
        [MustChangePassword] = 0,
        [PasswordChangedAtUtc] = SYSUTCDATETIME()
      WHERE [UserId] = @userId
        AND [PasswordHash] = @expectedPreviousHash;
    `);

    return result.rowsAffected[0] === 1;
  }

  private mapToDomain(
    row: UserCredentialRow
  ): UserCredentialRecord {
    this.validateAlgorithm(row.PasswordAlgorithm);

    return {
      userId: row.UserId,
      passwordHash: row.PasswordHash,
      passwordAlgorithm: row.PasswordAlgorithm as PasswordAlgorithm,
      mustChangePassword: row.MustChangePassword
    };
  }

  private validateAlgorithm(
    algorithm: string
  ): asserts algorithm is PasswordAlgorithm {
    if (!PASSWORD_ALGORITHMS.includes(algorithm as PasswordAlgorithm)) {
      throw new Error(
        `El algoritmo de contraseña almacenado no está permitido: ${algorithm}.`
      );
    }
  }

  private createRequest(
    context?: TransactionContext
  ): sql.Request {
    if (context === undefined) {
      return this.database.getPool().request();
    }

    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.'
      );
    }

    return new sql.Request(context.transaction);
  }
}