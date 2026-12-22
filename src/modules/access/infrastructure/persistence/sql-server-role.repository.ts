import sql from 'mssql';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { runSql, type SqlParams } from '../../../../shared/infrastructure/database/sql-server-query.js';
import type { NewRole, RoleRepositoryPort } from '../../application/ports/role.repository.port.js';
import type { RoleDetail, RoleSummary } from '../../domain/role.js';

const SELECT_ROLE = `
  SELECT [RoleId] AS [roleId], [Code] AS [code], [Name] AS [name], [Description] AS [description],
         [IsSystem] AS [isSystem], [IsActive] AS [isActive]
  FROM [access].[Roles]`;

export class SqlServerRoleRepository implements RoleRepositoryPort {
  public list(context: TransactionContext): Promise<RoleSummary[]> {
    return runSql<RoleSummary>(context, `${SELECT_ROLE} ORDER BY [RoleId];`);
  }

  public findById(roleId: number, context: TransactionContext): Promise<RoleDetail | null> {
    return this.findOne('[RoleId] = @value', { value: [sql.Int, roleId] }, context);
  }

  public findByCode(code: string, context: TransactionContext): Promise<RoleDetail | null> {
    return this.findOne('[Code] = @value', { value: [sql.VarChar(50), code] }, context);
  }

  public async create(role: NewRole, context: TransactionContext): Promise<number | null> {
    const [created] = await runSql<{ roleId: number }>(context, `
      DECLARE @ids TABLE ([RoleId] int);
      INSERT INTO [access].[Roles]
        ([Code],[Name],[Description],[IsSystem],[IsActive],[PrimaryAreaId],[CreatedByUserId])
      OUTPUT inserted.[RoleId] INTO @ids
      SELECT @code, @name, @description, 0, 1, [AreaId], @actor
      FROM [access].[Areas] WHERE [Code] = @area AND [IsActive] = 1;
      SELECT [RoleId] AS [roleId] FROM @ids;`, {
      code: [sql.VarChar(50), role.code],
      name: [sql.NVarChar(100), role.name],
      description: [sql.NVarChar(300), role.description],
      area: [sql.VarChar(50), role.primaryAreaCode],
      actor: [sql.UniqueIdentifier, role.createdByUserId],
    });

    if (!created) return null;

    const common: SqlParams = {
      roleId: [sql.Int, created.roleId],
      actor: [sql.UniqueIdentifier, role.createdByUserId],
    };

    for (const permission of role.permissions) {
      await runSql(context, `
        INSERT INTO [access].[RolePermissions]([RoleId],[PermissionId],[GrantedByUserId])
        SELECT @roleId, [PermissionId], @actor FROM [access].[Permissions] WHERE [Code] = @code;`,
        { ...common, code: [sql.VarChar(120), permission] });
    }

    for (const grantor of role.grantableBy) {
      await runSql(context, `
        INSERT INTO [access].[RoleGrantRules]([GrantorRoleId],[GranteeRoleId],[CreatedByUserId])
        SELECT [RoleId], @roleId, @actor FROM [access].[Roles] WHERE [Code] = @code AND [RoleId] <> @roleId;`,
        { ...common, code: [sql.VarChar(50), grantor] });
    }

    return created.roleId;
  }

  private async findOne(where: string, params: SqlParams, context: TransactionContext): Promise<RoleDetail | null> {
    const [role] = await runSql<RoleSummary>(context, `${SELECT_ROLE} WHERE ${where};`, params);
    if (!role) return null;

    const id: SqlParams = { roleId: [sql.Int, role.roleId] };
    const permissions = await runSql<{ code: string }>(context, `
      SELECT p.[Code] AS [code] FROM [access].[RolePermissions] rp
      JOIN [access].[Permissions] p ON p.[PermissionId] = rp.[PermissionId] AND p.[IsActive] = 1
      WHERE rp.[RoleId] = @roleId ORDER BY p.[Code];`, id);
    const grantors = await runSql<{ code: string }>(context, `
      SELECT r.[Code] AS [code] FROM [access].[RoleGrantRules] g
      JOIN [access].[Roles] r ON r.[RoleId] = g.[GrantorRoleId] AND r.[IsActive] = 1
      WHERE g.[GranteeRoleId] = @roleId;`, id);

    return { ...role, permissions: permissions.map((p) => p.code), grantableBy: grantors.map((g) => g.code) };
  }
}
