import type { FastifyInstance } from 'fastify';

import { actorOf, guard, object, params, respond, text, uuid } from '../../../../shared/presentation/http/route-support.js';
import type { RoleAssignmentUseCase } from '../../application/use-cases/role-assignment.use-case.js';
import type { RoleCatalogUseCase } from '../../application/use-cases/role-catalog.use-case.js';

export interface AccessHttpDependencies {
  readonly roleCatalog: RoleCatalogUseCase;
  readonly roleAssignments: RoleAssignmentUseCase;
}

interface CreateRoleBody {
  code: string; name: string; description: string; primaryAreaCode: string;
  permissions: string[]; grantableBy?: string[];
}

const roleCode = { type: 'string', pattern: '^[A-Z][A-Z0-9_]{2,49}$' };
const codes = (items: unknown, maxItems: number) => ({ type: 'array', items, maxItems, uniqueItems: true });

export async function registerAccessRoutes(app: FastifyInstance, deps: AccessHttpDependencies): Promise<void> {
  app.get('/roles', { preHandler: guard(app, 'roles.read') }, async (request) =>
    respond(deps.roleCatalog.list(actorOf(request))));

  app.get<{ Params: { roleId: string } }>('/roles/:roleId', {
    preHandler: guard(app, 'roles.read'),
    schema: { params: object({ roleId: { type: 'string', pattern: '^[1-9]\\d{0,8}$' } }, ['roleId']) },
  }, async (request) => respond(deps.roleCatalog.get(actorOf(request), Number(request.params.roleId))));

  app.post<{ Body: CreateRoleBody }>('/roles', {
    preHandler: guard(app, 'roles.create'),
    schema: {
      body: object({
        code: roleCode,
        name: text(2, 100),
        description: text(1, 300),
        primaryAreaCode: text(2, 50),
        permissions: { ...codes(text(3, 120), 50), minItems: 1 },
        grantableBy: codes(roleCode, 10),
      }, ['code', 'name', 'description', 'primaryAreaCode', 'permissions']),
    },
  }, async (request, reply) => {
    reply.code(201);
    return respond(deps.roleCatalog.create({
      ...request.body,
      grantableBy: request.body.grantableBy ?? [],
      actorUserId: actorOf(request),
    }));
  });

  app.post<{ Params: { userId: string }; Body: { roleCode: string; expiresAtUtc?: string } }>('/users/:userId/roles', {
    preHandler: guard(app, 'roles.assign'),
    schema: {
      params: params('userId'),
      body: object({ roleCode, expiresAtUtc: text(10, 40) }, ['roleCode']),
    },
  }, async (request, reply) => {
    reply.code(201);
    const { expiresAtUtc } = request.body;
    return respond(deps.roleAssignments.assign({
      actorUserId: actorOf(request),
      userId: request.params.userId,
      roleCode: request.body.roleCode,
      expiresAtUtc: expiresAtUtc ? new Date(expiresAtUtc) : null,
    }));
  });

  app.delete<{ Params: { userId: string; assignmentId: string } }>('/users/:userId/roles/:assignmentId', {
    preHandler: guard(app, 'roles.revoke'),
    schema: { params: object({ userId: uuid, assignmentId: uuid }, ['userId', 'assignmentId']) },
  }, async (request) => respond(deps.roleAssignments.revoke({ actorUserId: actorOf(request), ...request.params })));
}
