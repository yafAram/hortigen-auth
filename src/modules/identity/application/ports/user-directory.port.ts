import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import type { User } from '../../domain/user.entity.js';
import type { UserStatus } from '../../domain/user-status.js';
import type { AccessScope } from '../../../../shared/application/ports/access-policy.port.js';


export interface UserSearchCriteria {
  readonly page: number;
  readonly pageSize: number;
  readonly name?: string;
  readonly email?: string;
  readonly status?: UserStatus;
  readonly role?: string;
  readonly areaId?: string;
  readonly sectionId?: string;
}

export interface UserListItem {
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly status: UserStatus;
  readonly managerUserId: string | null;
  readonly createdAtUtc: Date;
}

export interface UserDetail extends UserListItem {
  readonly lastLoginAtUtc: Date | null;
  readonly roles: readonly { assignmentId: string; roleCode: string; expiresAtUtc: Date | null }[];
  readonly organization: { areaId: string; sectionId: string | null; position: string } | null;
}

export interface UserDirectoryPort {
  search(
    criteria: UserSearchCriteria,
    scope: AccessScope,
    context: TransactionContext,
  ): Promise<{ items: UserListItem[]; total: number }>;
  findDetail(userId: string, context: TransactionContext): Promise<UserDetail | null>;
}

export interface UserMaintenancePort {
  updateProfile(user: User, context: TransactionContext): Promise<void>;
  hasVerifiedMfa(userId: string, context: TransactionContext): Promise<boolean>;
}
