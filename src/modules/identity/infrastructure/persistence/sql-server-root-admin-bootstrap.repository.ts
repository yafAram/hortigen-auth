import { randomUUID } from 'node:crypto';
import sql from 'mssql';
import type { RootAdminBootstrapPort, BootstrapRootAdminData } from '../../application/ports/root-admin-bootstrap.port.js';
import {
  EmailAlreadyExistsError,
  RootAdminAlreadyBootstrappedError,
  RootAdminRoleNotConfiguredError
} from '../../domain/identity.errors.js';
import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

/** Adaptador SQL: materializa el bootstrap completo en una transacción serializable. */
export class SqlServerRootAdminBootstrapRepository implements RootAdminBootstrapPort {
  public constructor(private readonly database: SqlServerConnection) {}

  public async bootstrap(data: BootstrapRootAdminData): Promise<void> {
    const transaction = new sql.Transaction(this.database.getPool());
    let transactionStarted = false;

    try {
      await transaction.begin(sql.ISOLATION_LEVEL.SERIALIZABLE);
      transactionStarted = true;

      // El application lock serializa dos intentos simultáneos de bootstrap,
      // incluso cuando todavía no existe ninguna asignación ROOT_ADMIN.
      await new sql.Request(transaction)
        .input('resource', sql.NVarChar(255), 'HORTIGEN:IDENTITY:ROOT_ADMIN_BOOTSTRAP')
        .query(`
          DECLARE @lockResult int;
          EXEC @lockResult = sys.sp_getapplock
            @Resource = @resource,
            @LockMode = 'Exclusive',
            @LockOwner = 'Transaction',
            @LockTimeout = 15000;
          IF @lockResult < 0
            THROW 51001, 'No fue posible obtener el bloqueo de inicialización.', 1;
        `);

      const rootRoleResult = await new sql.Request(transaction).query<{ RoleId: number }>(`
        SELECT [RoleId]
        FROM [access].[Roles] WITH (UPDLOCK, HOLDLOCK)
        WHERE [Code] = 'ROOT_ADMIN' AND [IsActive] = 1;
      `);

      const rootRole = rootRoleResult.recordset[0];
      if (!rootRole) throw new RootAdminRoleNotConfiguredError();

      const existingRootResult = await new sql.Request(transaction).query<{ AssignmentId: string }>(`
        SELECT TOP (1) ra.[AssignmentId]
        FROM [access].[RoleAssignments] ra WITH (UPDLOCK, HOLDLOCK)
        INNER JOIN [access].[Roles] r ON r.[RoleId] = ra.[RoleId]
        WHERE r.[Code] = 'ROOT_ADMIN' AND ra.[RevokedAtUtc] IS NULL;
      `);

      if (existingRootResult.recordset.length > 0) {
        throw new RootAdminAlreadyBootstrappedError();
      }

      const insertUser = new sql.Request(transaction);
      insertUser
        .input('userId', sql.UniqueIdentifier, data.userId)
        .input('email', sql.NVarChar(320), data.email)
        .input('normalizedEmail', sql.NVarChar(320), data.normalizedEmail)
        .input('displayName', sql.NVarChar(160), data.displayName);

      await insertUser.query(`
        INSERT INTO [identity].[Users]
          ([UserId], [Email], [NormalizedEmail], [DisplayName], [Status])
        VALUES
          (@userId, @email, @normalizedEmail, @displayName, 'MFA_ENROLLMENT_REQUIRED');
      `);

      const insertCredential = new sql.Request(transaction);
      insertCredential
        .input('userId', sql.UniqueIdentifier, data.userId)
        .input('passwordHash', sql.NVarChar(512), data.passwordHash);

      await insertCredential.query(`
        INSERT INTO [identity].[UserCredentials]
          ([UserId], [PasswordHash], [PasswordAlgorithm], [MustChangePassword])
        VALUES
          (@userId, @passwordHash, 'ARGON2ID', 0);
      `);

      const insertHierarchy = new sql.Request(transaction);
      insertHierarchy.input('userId', sql.UniqueIdentifier, data.userId);
      await insertHierarchy.query(`
        INSERT INTO [access].[UserHierarchy]
          ([AncestorUserId], [DescendantUserId], [Depth])
        VALUES (@userId, @userId, 0);
      `);

      const insertAssignment = new sql.Request(transaction);
      insertAssignment
        .input('userId', sql.UniqueIdentifier, data.userId)
        .input('roleId', sql.Int, rootRole.RoleId);
      await insertAssignment.query(`
        INSERT INTO [access].[RoleAssignments]
          ([UserId], [RoleId], [AssignedByUserId], [ScopeRootUserId])
        VALUES (@userId, @roleId, @userId, NULL);
      `);

      const audit = new sql.Request(transaction);
      audit
        .input('userId', sql.UniqueIdentifier, data.userId)
        .input('correlationId', sql.UniqueIdentifier, randomUUID());
      await audit.query(`
        INSERT INTO [audit].[SecurityEvents]
          ([ActorUserId], [EventType], [ResourceType], [ResourceId], [Result], [CorrelationId])
        VALUES
          (@userId, 'IDENTITY.ROOT_ADMIN_BOOTSTRAPPED', 'USER', CONVERT(nvarchar(36), @userId),
           'SUCCESS', @correlationId);
      `);

      await transaction.commit();
      transactionStarted = false;
    } catch (error) {
      if (transactionStarted) {
        await transaction.rollback().catch(() => undefined);
      }

      if (this.isUniqueConstraintViolation(error)) {
        throw new EmailAlreadyExistsError();
      }

      throw error;
    }
  }

  private isUniqueConstraintViolation(error: unknown): boolean {
    if (typeof error !== 'object' || error === null || !('number' in error)) return false;
    const number = (error as { number?: unknown }).number;
    return number === 2601 || number === 2627;
  }
}
