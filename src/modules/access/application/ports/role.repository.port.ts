import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import type { RoleDetail, RoleSummary } from '../../domain/role.js';

export interface NewRole {
  readonly code: string;
  readonly name: string;
  readonly description: string;
  readonly primaryAreaCode: string;
  readonly permissions: readonly string[];
  readonly grantableBy: readonly string[];
  readonly createdByUserId: string;
}

export interface RoleRepositoryPort {
  list(context: TransactionContext): Promise<RoleSummary[]>;
  findById(roleId: number, context: TransactionContext): Promise<RoleDetail | null>;
  findByCode(code: string, context: TransactionContext): Promise<RoleDetail | null>;
  /** Devuelve null si el área funcional no existe. */
  create(role: NewRole, context: TransactionContext): Promise<number | null>;
}
