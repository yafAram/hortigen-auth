import { randomUUID } from 'node:crypto';

import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort, ActorAccess } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError, sameId } from '../../../../shared/domain/domain.errors.js';
import type { SessionRevocationRepositoryPort } from '../../../identity/application/ports/session-revocation.repository.port.js';
import type { RoleDetail } from '../../domain/role.js';
import type { RoleAssignmentRepositoryPort } from '../ports/role-assignment.repository.port.js';
import type { RoleRepositoryPort } from '../ports/role.repository.port.js';

export interface RoleAssignmentDependencies {
  readonly roles: RoleRepositoryPort;
  readonly assignments: RoleAssignmentRepositoryPort;
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly policy: AccessPolicyPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
}

export class RoleAssignmentUseCase {
  public constructor(private readonly deps: RoleAssignmentDependencies) {}

  public assign(input: { actorUserId: string; userId: string; roleCode: string; expiresAtUtc: Date | null }) {
    const { actorUserId, userId, roleCode, expiresAtUtc } = input;

    if (expiresAtUtc && !(expiresAtUtc.getTime() > Date.now())) {
      return Promise.reject(new DomainError('INVALID', 'expiresAtUtc debe ser una fecha futura.'));
    }

    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'roles.assign', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      const role = await this.deps.roles.findByCode(roleCode, context);
      if (!role || !role.isActive) throw new DomainError('NOT_FOUND', 'Rol no encontrado.');
      this.assertDelegable(actor, userId, role);

      await this.deps.assignments.revokeExpired(userId, role.roleId, actorUserId, context);
      const assignmentId = randomUUID();
      await this.deps.assignments.create(
        { assignmentId, userId, roleId: role.roleId, assignedByUserId: actorUserId, expiresAtUtc },
        context,
      );

      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'ACCESS.ROLE_ASSIGNED', resourceType: 'ROLE_ASSIGNMENT',
        resourceId: assignmentId, metadata: { userId, roleCode },
      }, context);

      return { assignmentId, userId, roleCode, expiresAtUtc };
    });
  }

  public revoke(input: { actorUserId: string; userId: string; assignmentId: string }) {
    const { actorUserId, userId, assignmentId } = input;

    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'roles.revoke', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      const roleCode = await this.deps.assignments.findActiveRoleCode(assignmentId, userId, context);
      const role = roleCode ? await this.deps.roles.findByCode(roleCode, context) : null;
      if (!role) throw new DomainError('NOT_FOUND', 'Asignación activa no encontrada.');
      this.assertDelegable(actor, userId, role);

      await this.deps.assignments.revoke(assignmentId, actorUserId, context);
      // El JWT contiene los permisos: cerrar sesiones para que la revocación sea inmediata.
      await this.deps.sessionRevocation.revokeAllForUser(userId, 'ADMIN_ACTION', context);

      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'ACCESS.ROLE_REVOKED', resourceType: 'ROLE_ASSIGNMENT',
        resourceId: assignmentId, metadata: { userId, roleCode: role.code },
      }, context);

      return { assignmentId, revoked: true };
    });
  }

  private assertDelegable(actor: ActorAccess, targetUserId: string, role: RoleDetail): void {
    if (sameId(actor.userId, targetUserId)) {
      throw new DomainError('FORBIDDEN', 'No puedes modificar tus propios roles.');
    }

    const hasRule = role.grantableBy.some((code) => actor.roles.includes(code));
    const withinOwnPrivileges = role.permissions.every((code) => actor.permissions.includes(code));

    if (role.code === 'ROOT_ADMIN' || !hasRule || !withinOwnPrivileges) {
      throw new DomainError('FORBIDDEN', 'Tu rol no permite delegar ese rol.');
    }
  }
}
