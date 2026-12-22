import type { FastifyInstance } from 'fastify';

import { actorOf, guard, object, params, respond, text, uuid } from '../../../../shared/presentation/http/route-support.js';
import type { ManageStructureUseCase, NewUnit } from '../../application/use-cases/manage-structure.use-case.js';
import type { ManageUserAssignmentUseCase } from '../../application/use-cases/manage-user-assignment.use-case.js';
import { POSITIONS, type Position, type UnitChanges } from '../../domain/organization.js';

export interface OrganizationHttpDependencies {
  readonly structure: ManageStructureUseCase;
  readonly userAssignments: ManageUserAssignmentUseCase;
}

const newUnit = object({
  code: { type: 'string', pattern: '^[A-Z0-9_-]{2,50}$' },
  name: text(2, 100),
  description: text(1, 300),
}, ['code', 'name']);

const changes = object(
  { name: text(2, 100), description: text(1, 300), isActive: { type: 'boolean' } },
  [],
  { minProperties: 1 },
);

type AreaParams = { areaId: string };

export async function registerOrganizationRoutes(app: FastifyInstance, deps: OrganizationHttpDependencies): Promise<void> {
  const { structure, userAssignments } = deps;
  const read = guard(app, 'organization.read');
  const manage = guard(app, 'organization.manage');
  const assign = guard(app, 'organization.assign');

  app.get('/areas', { preHandler: read }, async (request) => respond(structure.listAreas(actorOf(request))));

  app.post<{ Body: NewUnit }>('/areas', { preHandler: manage, schema: { body: newUnit } },
    async (request, reply) => {
      reply.code(201);
      return respond(structure.createArea(actorOf(request), request.body));
    });

  app.get<{ Params: AreaParams }>('/areas/:areaId', { preHandler: read, schema: { params: params('areaId') } },
    async (request) => respond(structure.getArea(actorOf(request), request.params.areaId)));

  app.patch<{ Params: AreaParams; Body: UnitChanges }>('/areas/:areaId',
    { preHandler: manage, schema: { params: params('areaId'), body: changes } },
    async (request) => respond(structure.updateArea(actorOf(request), request.params.areaId, request.body)));

  app.get<{ Params: AreaParams }>('/areas/:areaId/sections', { preHandler: read, schema: { params: params('areaId') } },
    async (request) => respond(structure.listSections(actorOf(request), request.params.areaId)));

  app.post<{ Params: AreaParams; Body: NewUnit }>('/areas/:areaId/sections',
    { preHandler: manage, schema: { params: params('areaId'), body: newUnit } },
    async (request, reply) => {
      reply.code(201);
      return respond(structure.createSection(actorOf(request), request.params.areaId, request.body));
    });

  app.patch<{ Params: { sectionId: string }; Body: UnitChanges }>('/sections/:sectionId',
    { preHandler: manage, schema: { params: params('sectionId'), body: changes } },
    async (request) => respond(structure.updateSection(actorOf(request), request.params.sectionId, request.body)));

  app.get<{ Params: AreaParams }>('/areas/:areaId/members', { preHandler: read, schema: { params: params('areaId') } },
    async (request) => respond(userAssignments.members(actorOf(request), request.params.areaId)));

  app.put<{ Params: { userId: string }; Body: { areaId: string; sectionId?: string; position: Position } }>(
    '/users/:userId/assignment', {
      preHandler: assign,
      schema: {
        params: params('userId'),
        body: object({ areaId: uuid, sectionId: uuid, position: { type: 'string', enum: [...POSITIONS] } },
          ['areaId', 'position']),
      },
    }, async (request) => respond(userAssignments.assign({
      actorUserId: actorOf(request),
      userId: request.params.userId,
      areaId: request.body.areaId,
      sectionId: request.body.sectionId ?? null,
      position: request.body.position,
    })));

  app.delete<{ Params: { userId: string } }>('/users/:userId/assignment',
    { preHandler: assign, schema: { params: params('userId') } },
    async (request) => respond(userAssignments.remove(actorOf(request), request.params.userId)));
}
