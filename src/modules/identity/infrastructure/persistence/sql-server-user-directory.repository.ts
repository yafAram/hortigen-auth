import sql from 'mssql';

import type { AccessScope } from '../../../../shared/application/ports/access-policy.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { runSql, type SqlParams } from '../../../../shared/infrastructure/database/sql-server-query.js';
import type {
  UserDetail, UserDirectoryPort, UserListItem, UserMaintenancePort, UserSearchCriteria,
} from '../../application/ports/user-directory.port.js';
import type { User } from '../../domain/user.entity.js';

const COLUMNS = `u.[UserId] AS [userId], u.[Email] AS [email], u.[DisplayName] AS [displayName],
  u.[Status] AS [status], u.[ManagerUserId] AS [managerUserId], u.[CreatedAtUtc] AS [createdAtUtc]`;

const ACTIVE_ROLE = `ra.[RevokedAtUtc] IS NULL AND (ra.[ExpiresAtUtc] IS NULL OR ra.[ExpiresAtUtc] > SYSUTCDATETIME())`;

const like = (value: string): string => `%${value.replace(/[\\%_[]/g, '\\$&')}%`;

export class SqlServerUserDirectoryRepository implements UserDirectoryPort, UserMaintenancePort {
  public async search(criteria: UserSearchCriteria, scope: AccessScope, context: TransactionContext) {
    // Solo se concatenan fragmentos fijos; los valores siempre son parámetros.
    const where = ['1 = 1'];
    const params: SqlParams = {};
    const add = (clause: string, name: string, param: SqlParams[string]) => {
      where.push(clause);
      params[name] = param;
    };

    if (scope.kind === 'HIERARCHY') {
      add(
        `EXISTS (SELECT 1 FROM [access].[UserHierarchy] h
          WHERE h.[AncestorUserId] = @scope AND h.[DescendantUserId] = u.[UserId])`,
        'scope',
        [sql.UniqueIdentifier, scope.actorUserId],
      );
    } else if (scope.kind === 'HIERARCHY_OR_SAME_AREA') {
      add(
        `(EXISTS (SELECT 1 FROM [access].[UserHierarchy] h
            WHERE h.[AncestorUserId] = @scope AND h.[DescendantUserId] = u.[UserId])
          OR EXISTS (SELECT 1 FROM [organization].[UserAssignments] actorOrg
            JOIN [organization].[UserAssignments] targetOrg
              ON targetOrg.[AreaId] = actorOrg.[AreaId]
            WHERE actorOrg.[UserId] = @scope
              AND actorOrg.[EndedAtUtc] IS NULL
              AND targetOrg.[UserId] = u.[UserId]
              AND targetOrg.[EndedAtUtc] IS NULL))`,
        'scope',
        [sql.UniqueIdentifier, scope.actorUserId],
      );
    }

    if (criteria.name) add(`u.[DisplayName] LIKE @name ESCAPE '\\'`, 'name', [sql.NVarChar(400), like(criteria.name)]);
    if (criteria.email) add(`u.[NormalizedEmail] LIKE @email ESCAPE '\\'`, 'email', [sql.NVarChar(700), like(criteria.email.toLowerCase())]);
    if (criteria.status) add('u.[Status] = @status', 'status', [sql.VarChar(40), criteria.status]);
    if (criteria.role) add(`EXISTS (SELECT 1 FROM [access].[RoleAssignments] ra
      JOIN [access].[Roles] r ON r.[RoleId] = ra.[RoleId]
      WHERE ra.[UserId] = u.[UserId] AND r.[Code] = @role AND ${ACTIVE_ROLE})`, 'role', [sql.VarChar(50), criteria.role]);

    for (const [key, column] of [['areaId', 'AreaId'], ['sectionId', 'SectionId']] as const) {
      const value = criteria[key];
      if (value) add(`EXISTS (SELECT 1 FROM [organization].[UserAssignments] o
        WHERE o.[UserId] = u.[UserId] AND o.[EndedAtUtc] IS NULL AND o.[${column}] = @${key})`, key, [sql.UniqueIdentifier, value]);
    }

    const from = `FROM [identity].[Users] u WHERE ${where.join(' AND ')}`;
    const [count] = await runSql<{ total: number }>(context, `SELECT COUNT(*) AS [total] ${from};`, params);
    const items = await runSql<UserListItem>(context, `
      SELECT ${COLUMNS} ${from}
      ORDER BY u.[DisplayName], u.[UserId]
      OFFSET @offset ROWS FETCH NEXT @size ROWS ONLY;`, {
      ...params,
      offset: [sql.Int, (criteria.page - 1) * criteria.pageSize],
      size: [sql.Int, criteria.pageSize],
    });

    return { items, total: count?.total ?? 0 };
  }

  public async findDetail(userId: string, context: TransactionContext): Promise<UserDetail | null> {
    const id: SqlParams = { userId: [sql.UniqueIdentifier, userId] };
    const [user] = await runSql<UserListItem & { lastLoginAtUtc: Date | null }>(context, `
      SELECT ${COLUMNS}, u.[LastLoginAtUtc] AS [lastLoginAtUtc]
      FROM [identity].[Users] u WHERE u.[UserId] = @userId;`, id);
    if (!user) return null;

    const roles = await runSql<UserDetail['roles'][number]>(context, `
      SELECT ra.[AssignmentId] AS [assignmentId], r.[Code] AS [roleCode], ra.[ExpiresAtUtc] AS [expiresAtUtc]
      FROM [access].[RoleAssignments] ra JOIN [access].[Roles] r ON r.[RoleId] = ra.[RoleId]
      WHERE ra.[UserId] = @userId AND ${ACTIVE_ROLE};`, id);
    const [organization] = await runSql<NonNullable<UserDetail['organization']>>(context, `
      SELECT [AreaId] AS [areaId], [SectionId] AS [sectionId], [Position] AS [position]
      FROM [organization].[UserAssignments] WHERE [UserId] = @userId AND [EndedAtUtc] IS NULL;`, id);

    return { ...user, roles, organization: organization ?? null };
  }

  public async updateProfile(user: User, context: TransactionContext): Promise<void> {
    await runSql(context, `
      UPDATE [identity].[Users]
      SET [Email] = @email, [NormalizedEmail] = @normalized, [DisplayName] = @name,
          [UpdatedAtUtc] = SYSUTCDATETIME()
      WHERE [UserId] = @userId;`, {
      userId: [sql.UniqueIdentifier, user.id],
      email: [sql.NVarChar(320), user.email],
      normalized: [sql.NVarChar(320), user.normalizedEmail],
      name: [sql.NVarChar(160), user.displayName],
    });
  }

  public async hasVerifiedMfa(userId: string, context: TransactionContext): Promise<boolean> {
    const rows = await runSql(context, `
      SELECT TOP (1) 1 AS [found] FROM [identity].[MfaMethods]
      WHERE [UserId] = @userId AND [VerifiedAtUtc] IS NOT NULL AND [RevokedAtUtc] IS NULL;`,
      { userId: [sql.UniqueIdentifier, userId] });
    return rows.length > 0;
  }
}