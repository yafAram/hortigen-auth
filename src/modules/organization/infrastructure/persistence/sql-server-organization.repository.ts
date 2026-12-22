import sql from 'mssql';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { runSql, type SqlParams } from '../../../../shared/infrastructure/database/sql-server-query.js';
import type {
  OrganizationAssignment, OrganizationAssignmentPort, OrganizationStructurePort,
} from '../../application/ports/organization.repository.port.js';
import type { Area, Section, UnitChanges } from '../../domain/organization.js';

import type { AccessScope } from '../../../../shared/application/ports/access-policy.port.js';

const id = (value: string | null) => [sql.UniqueIdentifier, value] as const;
const COLUMNS = `[AreaId] AS [areaId], [Code] AS [code], [Name] AS [name],
  [Description] AS [description], [IsActive] AS [isActive]`;
const ASSIGNMENT = `o.[AssignmentId] AS [assignmentId], o.[UserId] AS [userId], o.[AreaId] AS [areaId],
  o.[SectionId] AS [sectionId], o.[Position] AS [position]`;

const unitParams = (unit: Area, actorUserId: string): SqlParams => ({
  areaId: id(unit.areaId),
  code: [sql.VarChar(50), unit.code],
  name: [sql.NVarChar(100), unit.name],
  description: [sql.NVarChar(300), unit.description],
  actor: id(actorUserId),
});

export class SqlServerOrganizationRepository implements OrganizationStructurePort, OrganizationAssignmentPort {
  public listAreas(context: TransactionContext) {
    return runSql<Area>(context, `SELECT ${COLUMNS} FROM [organization].[Areas] ORDER BY [Name];`);
  }

  public async findArea(areaId: string, context: TransactionContext) {
    const [area] = await runSql<Area>(context,
      `SELECT ${COLUMNS} FROM [organization].[Areas] WHERE [AreaId] = @areaId;`, { areaId: id(areaId) });
    return area ?? null;
  }

  public async createArea(area: Area, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      INSERT INTO [organization].[Areas]([AreaId],[Code],[Name],[Description],[CreatedByUserId])
      VALUES (@areaId, @code, @name, @description, @actor);`, unitParams(area, actorUserId));
  }

  public updateArea(areaId: string, changes: UnitChanges, context: TransactionContext) {
    return this.update('[organization].[Areas]', '[AreaId]', areaId, changes, context);
  }

  public listSections(areaId: string, context: TransactionContext) {
    return runSql<Section>(context, `
      SELECT [SectionId] AS [sectionId], ${COLUMNS} FROM [organization].[Sections]
      WHERE [AreaId] = @areaId ORDER BY [Name];`, { areaId: id(areaId) });
  }

  public async findSection(sectionId: string, context: TransactionContext) {
    const [section] = await runSql<Section>(context, `
      SELECT [SectionId] AS [sectionId], ${COLUMNS} FROM [organization].[Sections]
      WHERE [SectionId] = @sectionId;`, { sectionId: id(sectionId) });
    return section ?? null;
  }

  public async createSection(section: Section, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      INSERT INTO [organization].[Sections]([SectionId],[AreaId],[Code],[Name],[Description],[CreatedByUserId])
      VALUES (@sectionId, @areaId, @code, @name, @description, @actor);`,
      { ...unitParams(section, actorUserId), sectionId: id(section.sectionId) });
  }

  public updateSection(sectionId: string, changes: UnitChanges, context: TransactionContext) {
    return this.update('[organization].[Sections]', '[SectionId]', sectionId, changes, context);
  }

  public async hasActiveMembers(unitId: string, context: TransactionContext) {
    const rows = await runSql(context, `
      SELECT TOP (1) 1 AS [found] FROM [organization].[UserAssignments]
      WHERE [EndedAtUtc] IS NULL AND ([AreaId] = @unitId OR [SectionId] = @unitId);`, { unitId: id(unitId) });
    return rows.length > 0;
  }

  public async findActive(userId: string, context: TransactionContext) {
    const [row] = await runSql<OrganizationAssignment>(context, `
      SELECT ${ASSIGNMENT} FROM [organization].[UserAssignments] o
      WHERE o.[UserId] = @userId AND o.[EndedAtUtc] IS NULL;`, { userId: id(userId) });
    return row ?? null;
  }

  public async create(assignment: OrganizationAssignment, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      INSERT INTO [organization].[UserAssignments]
        ([AssignmentId],[UserId],[AreaId],[SectionId],[Position],[AssignedByUserId])
      VALUES (@assignmentId, @userId, @areaId, @sectionId, @position, @actor);`, {
      assignmentId: id(assignment.assignmentId),
      userId: id(assignment.userId),
      areaId: id(assignment.areaId),
      sectionId: id(assignment.sectionId),
      position: [sql.VarChar(20), assignment.position],
      actor: id(actorUserId),
    });
  }

  public async end(userId: string, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      UPDATE [organization].[UserAssignments]
      SET [EndedAtUtc] = SYSUTCDATETIME(), [EndedByUserId] = @actor
      WHERE [UserId] = @userId AND [EndedAtUtc] IS NULL;`, { userId: id(userId), actor: id(actorUserId) });
  }

public listMembers(areaId: string, scope: AccessScope, context: TransactionContext) {
    const scopeRootUserId = scope.kind === 'GLOBAL' ? null : scope.actorUserId;
    const includeSameArea = scope.kind === 'HIERARCHY_OR_SAME_AREA';

    return runSql<OrganizationAssignment & { displayName: string; email: string }>(context, `
      SELECT ${ASSIGNMENT}, u.[DisplayName] AS [displayName], u.[Email] AS [email]
      FROM [organization].[UserAssignments] o
      JOIN [identity].[Users] u ON u.[UserId] = o.[UserId]
      WHERE o.[AreaId] = @areaId AND o.[EndedAtUtc] IS NULL
        AND (
          @scope IS NULL
          OR EXISTS (SELECT 1 FROM [access].[UserHierarchy] h
               WHERE h.[AncestorUserId] = @scope AND h.[DescendantUserId] = o.[UserId])
          OR (@includeSameArea = 1 AND EXISTS (SELECT 1 FROM [organization].[UserAssignments] actorOrg
               WHERE actorOrg.[UserId] = @scope
                 AND actorOrg.[AreaId] = o.[AreaId]
                 AND actorOrg.[EndedAtUtc] IS NULL))
        )
      ORDER BY u.[DisplayName];`, {
      areaId: id(areaId),
      scope: id(scopeRootUserId),
      includeSameArea: [sql.Bit, includeSameArea],
    });
  }

  private async update(
    table: string, key: string, unitId: string, changes: UnitChanges, context: TransactionContext,
  ): Promise<void> {
    await runSql(context, `
      UPDATE ${table}
      SET [Name] = COALESCE(@name, [Name]), [Description] = COALESCE(@description, [Description]),
          [IsActive] = COALESCE(@active, [IsActive]), [UpdatedAtUtc] = SYSUTCDATETIME()
      WHERE ${key} = @unitId;`, {
      unitId: id(unitId),
      name: [sql.NVarChar(100), changes.name ?? null],
      description: [sql.NVarChar(300), changes.description ?? null],
      active: [sql.Bit, changes.isActive ?? null],
    });
  }
}
