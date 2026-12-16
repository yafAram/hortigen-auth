import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError, sameId } from '../../../../shared/domain/domain.errors.js';
import type { UserStatus } from '../../domain/user-status.js';
import type { SessionRevocationRepositoryPort } from '../ports/session-revocation.repository.port.js';
import type { UserAuthorizationRepositoryPort } from '../ports/user-authorization.repository.port.js';
import type { UserMaintenancePort } from '../ports/user-directory.port.js';
import type { UserStatusRepositoryPort } from '../ports/user-status.repository.port.js';
import type { UserRepositoryPort } from '../ports/user.repository.port.js';

export interface ChangeUserStatusDependencies {
  readonly users: UserRepositoryPort;
  readonly userStatus: UserStatusRepositoryPort;
  readonly maintenance: UserMaintenancePort;
  readonly authorization: UserAuthorizationRepositoryPort;
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly policy: AccessPolicyPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
}

export class ChangeUserStatusUseCase {
  public constructor(private readonly deps: ChangeUserStatusDependencies) {}

  public execute(input: { actorUserId: string; userId: string; status: 'ACTIVE' | 'SUSPENDED' }) {
    const { actorUserId, userId, status } = input;

    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'users.suspend', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      if (sameId(actorUserId, userId)) {
        throw new DomainError('FORBIDDEN', 'No puedes cambiar tu propio estado.');
      }

      const target = await this.deps.authorization.findEffectiveAuthorization(userId, context);
      if (target.roles.includes('ROOT_ADMIN')) {
        throw new DomainError('FORBIDDEN', 'El administrador raíz no puede suspenderse.');
      }

      const user = await this.deps.users.findById(userId, context);
      if (!user) throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');

      let next: UserStatus = 'SUSPENDED';

      if (status === 'ACTIVE') {
        if (user.status !== 'SUSPENDED') {
          throw new DomainError('CONFLICT', 'Solo se puede reactivar un usuario suspendido.');
        }
        // Reactivar nunca omite la inscripción MFA.
        next = await this.deps.maintenance.hasVerifiedMfa(userId, context) ? 'ACTIVE' : 'MFA_ENROLLMENT_REQUIRED';
      } else if (user.status === 'SUSPENDED' || user.status === 'DISABLED') {
        throw new DomainError('CONFLICT', 'El usuario ya está suspendido o deshabilitado.');
      }

      if (!await this.deps.userStatus.transitionStatus(userId, user.status, next, context)) {
        throw new DomainError('CONFLICT', 'El estado cambió durante la operación. Intenta de nuevo.');
      }

      if (next === 'SUSPENDED') {
        await this.deps.sessionRevocation.revokeAllForUser(userId, 'ADMIN_ACTION', context);
      }

      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'IDENTITY.USER_STATUS_CHANGED', resourceType: 'USER',
        resourceId: userId, metadata: { previousStatus: user.status, resultingStatus: next },
      }, context);

      return { userId, status: next };
    });
  }
}
