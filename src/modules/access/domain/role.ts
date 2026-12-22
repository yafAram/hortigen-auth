export interface RoleSummary {
  readonly roleId: number;
  readonly code: string;
  readonly name: string;
  readonly description: string | null;
  readonly isSystem: boolean;
  readonly isActive: boolean;
}

export interface RoleDetail extends RoleSummary {
  readonly permissions: readonly string[];
  /** Roles que pueden asignar este rol. */
  readonly grantableBy: readonly string[];
}
