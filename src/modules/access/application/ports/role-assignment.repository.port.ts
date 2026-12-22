import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export interface NewRoleAssignment {
  readonly assignmentId: string;
  readonly userId: string;
  readonly roleId: number;
  readonly assignedByUserId: string;
  readonly expiresAtUtc: Date | null;
}

export interface RoleAssignmentRepositoryPort {
  revokeExpired(userId: string, roleId: number, actorUserId: string, context: TransactionContext): Promise<void>;
  create(assignment: NewRoleAssignment, context: TransactionContext): Promise<void>;
  findActiveRoleCode(assignmentId: string, userId: string, context: TransactionContext): Promise<string | null>;
  revoke(assignmentId: string, actorUserId: string, context: TransactionContext): Promise<void>;
}
