import type { AccessPolicyPort, ActorAccess } from '../../../../shared/application/ports/access-policy.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { DomainError } from '../../../../shared/domain/domain.errors.js';
import type { UserAuthorizationRepositoryPort } from '../../../identity/application/ports/user-authorization.repository.port.js';
import type { UserRepositoryPort } from '../../../identity/application/ports/user.repository.port.js';
import type { HierarchyQueryPort } from '../ports/hierarchy-query.port.js';

export class AccessPolicyService implements AccessPolicyPort {
  public constructor(
    private readonly users: UserRepositoryPort,
    private readonly authorization: UserAuthorizationRepositoryPort,
    private readonly hierarchy: HierarchyQueryPort,
  ) {}

  public async requireActor(actorUserId: string, permission: string, context: TransactionContext): Promise<ActorAccess> {
    const user = await this.users.findById(actorUserId, context);

    if (!user || user.status !== 'ACTIVE') {
      throw new DomainError('FORBIDDEN', 'Tu cuenta no está habilitada para esta operación.');
    }

    const access = await this.authorization.findEffectiveAuthorization(actorUserId, context);

    if (!access.permissions.includes(permission)) {
      throw new DomainError('FORBIDDEN', 'No tienes permisos para realizar esta operación.');
    }

    return { userId: actorUserId, isRoot: access.roles.includes('ROOT_ADMIN'), ...access };
  }

  public async assertInScope(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void> {
    const allowed = actor.isRoot
      ? (await this.users.findById(targetUserId, context)) !== null
      : await this.hierarchy.isDescendant(actor.userId, targetUserId, context);

    // 404 y no 403: no revela usuarios fuera del alcance.
    if (!allowed) {
      throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');
    }
  }
}
