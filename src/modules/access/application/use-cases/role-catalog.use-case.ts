import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError } from '../../../../shared/domain/domain.errors.js';
import type { RoleDetail, RoleSummary } from '../../domain/role.js';
import type { NewRole, RoleRepositoryPort } from '../ports/role.repository.port.js';

export class RoleCatalogUseCase {
  public constructor(
    private readonly roles: RoleRepositoryPort,
    private readonly policy: AccessPolicyPort,
    private readonly audit: SecurityAuditPort,
    private readonly unitOfWork: UnitOfWorkPort,
  ) {}

  public list(actorUserId: string): Promise<RoleSummary[]> {
    return this.unitOfWork.execute(async (context) => {
      await this.policy.requireActor(actorUserId, 'roles.read', context);
      return this.roles.list(context);
    });
  }

  public get(actorUserId: string, roleId: number): Promise<RoleDetail> {
    return this.unitOfWork.execute(async (context) => {
      await this.policy.requireActor(actorUserId, 'roles.read', context);
      const role = await this.roles.findById(roleId, context);
      if (!role) throw new DomainError('NOT_FOUND', 'Rol no encontrado.');
      return role;
    });
  }

  public create(input: Omit<NewRole, 'createdByUserId'> & { actorUserId: string }): Promise<{ roleId: number; code: string }> {
    const { actorUserId, ...role } = input;

    return this.unitOfWork.execute(async (context) => {
      const actor = await this.policy.requireActor(actorUserId, 'roles.create', context);

      // Nadie puede crear un rol con más privilegios que los propios.
      if (role.permissions.some((permission) => !actor.permissions.includes(permission))) {
        throw new DomainError('FORBIDDEN', 'El rol incluye permisos que no posees o que no existen.');
      }

      if (await this.roles.findByCode(role.code, context)) {
        throw new DomainError('CONFLICT', 'Ya existe un rol con ese código.');
      }

      const grantableBy = [...new Set(['ROOT_ADMIN', ...role.grantableBy])];
      const roleId = await this.roles.create({ ...role, grantableBy, createdByUserId: actorUserId }, context);

      if (roleId === null) throw new DomainError('INVALID', 'El área funcional (primaryAreaCode) no existe.');

      await auditSuccess(this.audit, {
        actorUserId, eventType: 'ACCESS.ROLE_CREATED', resourceType: 'ROLE', resourceId: String(roleId),
      }, context);

      return { roleId, code: role.code };
    });
  }
}
