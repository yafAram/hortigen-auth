import type { AccessPolicyPort, AccessScope, ActorAccess } from '../../../../shared/application/ports/access-policy.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { DomainError, sameId } from '../../../../shared/domain/domain.errors.js';
import type { UserAuthorizationRepositoryPort } from '../../../identity/application/ports/user-authorization.repository.port.js';
import type { UserRepositoryPort } from '../../../identity/application/ports/user.repository.port.js';
import type { ActiveAreaLookupPort } from '../../../organization/application/ports/organization.repository.port.js';
import type { HierarchyQueryPort } from '../ports/hierarchy-query.port.js';

export class AccessPolicyService implements AccessPolicyPort {
  public constructor(
    private readonly users: UserRepositoryPort,
    private readonly authorization: UserAuthorizationRepositoryPort,
    private readonly hierarchy: HierarchyQueryPort,
    private readonly areaLookup: ActiveAreaLookupPort,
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

  public resolveReadScope(actor: ActorAccess): AccessScope {
    if (actor.isRoot) {
      return { kind: 'GLOBAL' };
    }

    return { kind: 'HIERARCHY_OR_SAME_AREA', actorUserId: actor.userId };
  }

  public async assertInScope(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void> {
    const allowed = actor.isRoot
      ? await this.userExists(targetUserId, context)
      : await this.hierarchy.isDescendant(actor.userId, targetUserId, context);

    // 404 y no 403: no revela usuarios fuera del alcance de gestión.
    if (!allowed) {
      throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');
    }
  }

  public async assertCanRead(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void> {
    const scope = this.resolveReadScope(actor);
    const allowed = scope.kind === 'GLOBAL'
      ? await this.userExists(targetUserId, context)
      : await this.hierarchy.isDescendant(scope.actorUserId, targetUserId, context)
        || (scope.kind === 'HIERARCHY_OR_SAME_AREA'
          && await this.sharesActiveArea(scope.actorUserId, targetUserId, context));

    // 404 y no 403: no revela usuarios fuera del alcance de lectura.
    if (!allowed) {
      throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');
    }
  }

  private async userExists(userId: string, context: TransactionContext): Promise<boolean> {
    return (await this.users.findById(userId, context)) !== null;
  }

  private async sharesActiveArea(
    actorUserId: string,
    targetUserId: string,
    context: TransactionContext,
  ): Promise<boolean> {
    // Consultas secuenciales: node-mssql no permite peticiones paralelas sobre la misma transacción.
    const actorArea = await this.areaLookup.findActive(actorUserId, context);
    if (!actorArea) {
      return false;
    }

    const targetArea = await this.areaLookup.findActive(targetUserId, context);
    return targetArea !== null && sameId(actorArea.areaId, targetArea.areaId);
  }
}