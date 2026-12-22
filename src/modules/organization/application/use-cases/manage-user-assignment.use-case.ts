import { randomUUID } from 'node:crypto';

import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError } from '../../../../shared/domain/domain.errors.js';
import type { UserRepositoryPort } from '../../../identity/application/ports/user.repository.port.js';
import { assertPositionPlacement, type Position } from '../../domain/organization.js';
import type { OrganizationAssignmentPort, OrganizationStructurePort } from '../ports/organization.repository.port.js';

export interface UserAssignmentDependencies {
  readonly users: UserRepositoryPort;
  readonly structure: OrganizationStructurePort;
  readonly assignments: OrganizationAssignmentPort;
  readonly policy: AccessPolicyPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
}

export class ManageUserAssignmentUseCase {
  public constructor(private readonly deps: UserAssignmentDependencies) {}

  public assign(input: {
    actorUserId: string; userId: string; areaId: string; sectionId: string | null; position: Position;
  }) {
    const { actorUserId, userId, areaId, sectionId, position } = input;

    return this.deps.unitOfWork.execute(async (context) => {
      assertPositionPlacement(position, sectionId);
      const actor = await this.deps.policy.requireActor(actorUserId, 'organization.assign', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      const canManage = actor.permissions.includes('organization.manage');
      const current = await this.deps.assignments.findActive(userId, context);

      if (!canManage && (position === 'AREA_MANAGER' || current?.position === 'AREA_MANAGER')) {
        throw new DomainError('FORBIDDEN', 'Solo un administrador gestiona jefes de área.');
      }

      const user = await this.deps.users.findById(userId, context);
      if (!user || user.status === 'SUSPENDED' || user.status === 'DISABLED') {
        throw new DomainError('CONFLICT', 'El usuario no está disponible para asignarse.');
      }

      const area = await this.deps.structure.findArea(areaId, context);
      if (!area?.isActive) throw new DomainError('NOT_FOUND', 'Área activa no encontrada.');

      if (sectionId) {
        const section = await this.deps.structure.findSection(sectionId, context);
        if (!section?.isActive || section.areaId.toLowerCase() !== areaId.toLowerCase()) {
          throw new DomainError('NOT_FOUND', 'Sección activa no encontrada en esa área.');
        }
      }

      // Reasignación atómica: se cierra la anterior y se conserva como historial.
      if (current) await this.deps.assignments.end(userId, actorUserId, context);
      const assignment = { assignmentId: randomUUID(), userId, areaId, sectionId, position };
      await this.deps.assignments.create(assignment, actorUserId, context);

      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'ORGANIZATION.USER_ASSIGNED', resourceType: 'ORG_ASSIGNMENT',
        resourceId: assignment.assignmentId, metadata: { userId, areaId, sectionId, position },
      }, context);

      return assignment;
    });
  }

  public remove(actorUserId: string, userId: string) {
    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'organization.assign', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      const current = await this.deps.assignments.findActive(userId, context);
      if (!current) throw new DomainError('NOT_FOUND', 'El usuario no tiene asignación activa.');

      if (current.position === 'AREA_MANAGER' && !actor.permissions.includes('organization.manage')) {
        throw new DomainError('FORBIDDEN', 'Solo un administrador gestiona jefes de área.');
      }

      await this.deps.assignments.end(userId, actorUserId, context);
      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'ORGANIZATION.USER_UNASSIGNED', resourceType: 'ORG_ASSIGNMENT',
        resourceId: current.assignmentId, metadata: { userId },
      }, context);

      return { userId, removed: true };
    });
  }

  public members(actorUserId: string, areaId: string) {
    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'organization.read', context);
      if (!await this.deps.structure.findArea(areaId, context)) {
        throw new DomainError('NOT_FOUND', 'Área no encontrada.');
      }
      return this.deps.assignments.listMembers(areaId, this.deps.policy.resolveReadScope(actor), context);
    });
  }
}
