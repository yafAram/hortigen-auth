import { auditSuccess } from '../../../../shared/application/audit-success.js';
import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError, sameId } from '../../../../shared/domain/domain.errors.js';
import { EmailAlreadyExistsError } from '../../domain/identity.errors.js';
import { User } from '../../domain/user.entity.js';
import type { SessionRevocationRepositoryPort } from '../ports/session-revocation.repository.port.js';
import type { UserMaintenancePort } from '../ports/user-directory.port.js';
import type { UserRepositoryPort } from '../ports/user.repository.port.js';

export interface UpdateUserDependencies {
  readonly users: UserRepositoryPort;
  readonly maintenance: UserMaintenancePort;
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly policy: AccessPolicyPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
}

export class UpdateUserUseCase {
  public constructor(private readonly deps: UpdateUserDependencies) {}

  public execute(input: { actorUserId: string; userId: string; email?: string; displayName?: string }) {
    const { actorUserId, userId } = input;

    return this.deps.unitOfWork.execute(async (context) => {
      const actor = await this.deps.policy.requireActor(actorUserId, 'users.update', context);
      await this.deps.policy.assertInScope(actor, userId, context);

      const current = await this.deps.users.findById(userId, context);
      if (!current) throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');

      const updated = User.create({
        id: current.id,
        email: input.email ?? current.email,
        displayName: input.displayName ?? current.displayName,
        status: current.status,
        managerUserId: current.managerUserId,
      });
      const emailChanged = updated.normalizedEmail !== current.normalizedEmail;

      // Cambiar el correo cambia la identidad de acceso: solo sobre otros usuarios.
      if (emailChanged && sameId(actorUserId, userId)) {
        throw new DomainError('FORBIDDEN', 'No puedes cambiar tu propio correo por esta vía.');
      }

      if (emailChanged && await this.deps.users.existsByNormalizedEmail(updated.normalizedEmail, context)) {
        throw new EmailAlreadyExistsError();
      }

      await this.deps.maintenance.updateProfile(updated, context);
      if (emailChanged) await this.deps.sessionRevocation.revokeAllForUser(userId, 'ADMIN_ACTION', context);

      await auditSuccess(this.deps.audit, {
        actorUserId, eventType: 'IDENTITY.USER_UPDATED', resourceType: 'USER',
        resourceId: userId, metadata: { emailChanged },
      }, context);

      return { userId: updated.id, email: updated.email, displayName: updated.displayName };
    });
  }
}
