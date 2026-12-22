import type { AccessPolicyPort } from '../../../../shared/application/ports/access-policy.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import { DomainError } from '../../../../shared/domain/domain.errors.js';
import type { UserDirectoryPort, UserSearchCriteria } from '../ports/user-directory.port.js';

export class QueryUsersUseCase {
  public constructor(
    private readonly directory: UserDirectoryPort,
    private readonly policy: AccessPolicyPort,
    private readonly unitOfWork: UnitOfWorkPort,
  ) {}

  public list(actorUserId: string, criteria: UserSearchCriteria) {
    return this.unitOfWork.execute(async (context) => {
      const actor = await this.policy.requireActor(actorUserId, 'users.read', context);
      const result = await this.directory.search(criteria, this.policy.resolveReadScope(actor), context);
      return { ...result, page: criteria.page, pageSize: criteria.pageSize };
    });
  }

  public get(actorUserId: string, userId: string) {
    return this.unitOfWork.execute(async (context) => {
      const actor = await this.policy.requireActor(actorUserId, 'users.read', context);
      await this.policy.assertCanRead(actor, userId, context);
      const user = await this.directory.findDetail(userId, context);
      if (!user) throw new DomainError('NOT_FOUND', 'Usuario no encontrado.');
      return user;
    });
  }
}