import sql from 'mssql';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { runSql } from '../../../../shared/infrastructure/database/sql-server-query.js';
import type { NewRoleAssignment, RoleAssignmentRepositoryPort } from '../../application/ports/role-assignment.repository.port.js';

export class SqlServerRoleAssignmentRepository implements RoleAssignmentRepositoryPort {
  public async revokeExpired(userId: string, roleId: number, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      UPDATE [access].[RoleAssignments]
      SET [RevokedAtUtc] = SYSUTCDATETIME(), [RevokedByUserId] = @actor
      WHERE [UserId] = @userId AND [RoleId] = @roleId AND [RevokedAtUtc] IS NULL
        AND [ExpiresAtUtc] <= SYSUTCDATETIME();`, {
      userId: [sql.UniqueIdentifier, userId],
      roleId: [sql.Int, roleId],
      actor: [sql.UniqueIdentifier, actorUserId],
    });
  }

  public async create(assignment: NewRoleAssignment, context: TransactionContext) {
    await runSql(context, `
      INSERT INTO [access].[RoleAssignments]
        ([AssignmentId],[UserId],[RoleId],[AssignedByUserId],[ExpiresAtUtc])
      VALUES (@id, @userId, @roleId, @actor, @expires);`, {
      id: [sql.UniqueIdentifier, assignment.assignmentId],
      userId: [sql.UniqueIdentifier, assignment.userId],
      roleId: [sql.Int, assignment.roleId],
      actor: [sql.UniqueIdentifier, assignment.assignedByUserId],
      expires: [sql.DateTime2(3), assignment.expiresAtUtc],
    });
  }

  public async findActiveRoleCode(assignmentId: string, userId: string, context: TransactionContext) {
    const [row] = await runSql<{ code: string }>(context, `
      SELECT r.[Code] AS [code] FROM [access].[RoleAssignments] ra
      JOIN [access].[Roles] r ON r.[RoleId] = ra.[RoleId]
      WHERE ra.[AssignmentId] = @id AND ra.[UserId] = @userId AND ra.[RevokedAtUtc] IS NULL;`,
      { id: [sql.UniqueIdentifier, assignmentId], userId: [sql.UniqueIdentifier, userId] });

    return row?.code ?? null;
  }

  public async revoke(assignmentId: string, actorUserId: string, context: TransactionContext) {
    await runSql(context, `
      UPDATE [access].[RoleAssignments]
      SET [RevokedAtUtc] = SYSUTCDATETIME(), [RevokedByUserId] = @actor
      WHERE [AssignmentId] = @id AND [RevokedAtUtc] IS NULL;`,
      { id: [sql.UniqueIdentifier, assignmentId], actor: [sql.UniqueIdentifier, actorUserId] });
  }
}
