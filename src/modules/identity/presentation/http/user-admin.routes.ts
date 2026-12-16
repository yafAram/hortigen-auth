import type { FastifyInstance } from 'fastify';

import { actorOf, guard, object, params, respond, text, uuid } from '../../../../shared/presentation/http/route-support.js';
import type { ChangeUserStatusUseCase } from '../../application/use-cases/change-user-status.use-case.js';
import type { QueryUsersUseCase } from '../../application/use-cases/query-users.use-case.js';
import type { UpdateUserUseCase } from '../../application/use-cases/update-user.use-case.js';
import { USER_STATUSES, type UserStatus } from '../../domain/user-status.js';

export interface UserAdminHttpDependencies {
  readonly queryUsers: QueryUsersUseCase;
  readonly updateUser: UpdateUserUseCase;
  readonly changeUserStatus: ChangeUserStatusUseCase;
}

interface ListQuery {
  page?: string; pageSize?: string; name?: string; email?: string;
  status?: UserStatus; role?: string; areaId?: string; sectionId?: string;
}

/** POST /users sigue en identity.routes.ts. */
export async function registerUserAdminRoutes(app: FastifyInstance, deps: UserAdminHttpDependencies): Promise<void> {
  app.get<{ Querystring: ListQuery }>('/users', {
    preHandler: guard(app, 'users.read'),
    schema: {
      querystring: object({
        page: { type: 'string', pattern: '^[1-9]\\d{0,5}$' },
        pageSize: { type: 'string', pattern: '^([1-9]|[1-9]\\d|100)$' },
        name: text(1, 160),
        email: text(1, 320),
        status: { type: 'string', enum: [...USER_STATUSES] },
        role: text(3, 50),
        areaId: uuid,
        sectionId: uuid,
      }),
    },
  }, async (request) => {
    const { page, pageSize, ...filters } = request.query;
    return respond(deps.queryUsers.list(actorOf(request), {
      ...filters,
      page: Number(page ?? 1),
      pageSize: Number(pageSize ?? 20),
    }));
  });

  app.get<{ Params: { userId: string } }>('/users/:userId', {
    preHandler: guard(app, 'users.read'),
    schema: { params: params('userId') },
  }, async (request) => respond(deps.queryUsers.get(actorOf(request), request.params.userId)));

  app.patch<{ Params: { userId: string }; Body: { email?: string; displayName?: string } }>('/users/:userId', {
    preHandler: guard(app, 'users.update'),
    schema: {
      params: params('userId'),
      body: object({ email: text(5, 320), displayName: text(2, 160) }, [], { minProperties: 1 }),
    },
  }, async (request) => respond(deps.updateUser.execute({
    ...request.body,
    actorUserId: actorOf(request),
    userId: request.params.userId,
  })));

  app.patch<{ Params: { userId: string }; Body: { status: 'ACTIVE' | 'SUSPENDED' } }>('/users/:userId/status', {
    preHandler: guard(app, 'users.suspend'),
    schema: {
      params: params('userId'),
      body: object({ status: { type: 'string', enum: ['ACTIVE', 'SUSPENDED'] } }, ['status']),
    },
  }, async (request) => respond(deps.changeUserStatus.execute({
    actorUserId: actorOf(request),
    userId: request.params.userId,
    status: request.body.status,
  })));
}
