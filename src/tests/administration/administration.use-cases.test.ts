import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { AccessPolicyService } from '../../modules/access/application/use-cases/access-policy.service.js';
import { RoleAssignmentUseCase } from '../../modules/access/application/use-cases/role-assignment.use-case.js';
import { assertPositionPlacement } from '../../modules/organization/domain/organization.js';
import { DomainError } from '../../shared/domain/domain.errors.js';

const ACTOR = 'AAAAAAAA-1111-4111-8111-111111111111';
const TARGET = 'bbbbbbbb-2222-4222-8222-222222222222';
const AREA_A = 'CCCCCCCC-3333-4333-8333-333333333333';
const AREA_B = 'dddddddd-4444-4444-8444-444444444444';
const context = { transactionId: 'test' };

interface BuildOptions {
  grantableBy?: string[];
  inScope?: boolean;
  rolePermissions?: string[];
  roles?: string[];
  permissions?: string[];
  activeAreas?: Record<string, string | null>;
}

function build(options: BuildOptions = {}) {
  const calls: string[] = [];
  const policy = new AccessPolicyService(
    { findById: async () => ({ status: 'ACTIVE' }) } as never,
    {
      findEffectiveAuthorization: async () => ({
        roles: options.roles ?? ['MANAGER'],
        permissions: options.permissions ?? ['roles.assign', 'users.read'],
      }),
    },
    { isDescendant: async () => options.inScope ?? true },
    {
      findActive: async (userId: string) => {
        const areaId = options.activeAreas?.[userId.toLowerCase()] ?? options.activeAreas?.[userId] ?? null;
        return areaId ? { areaId } : null;
      },
    },
  );
  const useCase = new RoleAssignmentUseCase({
    policy,
    roles: {
      findByCode: async () => ({
        roleId: 5, code: 'VIEWER', isActive: true,
        permissions: options.rolePermissions ?? ['users.read'],
        grantableBy: options.grantableBy ?? ['MANAGER'],
      }),
    } as never,
    assignments: {
      revokeExpired: async () => {},
      create: async () => { calls.push('create'); },
    } as never,
    sessionRevocation: {} as never,
    audit: { record: async () => { calls.push('audit'); } },
    unitOfWork: { execute: async (operation) => operation(context) },
  });
  const assign = (userId = TARGET) =>
    useCase.assign({ actorUserId: ACTOR, userId, roleCode: 'VIEWER', expiresAtUtc: null });

  return { assign, calls, policy };
}

const rejects = (promise: Promise<unknown>, kind: string) =>
  assert.rejects(promise, (error) => error instanceof DomainError && error.kind === kind);

describe('Delegación de roles', () => {
  test('asigna un rol permitido y audita', async () => {
    const { assign, calls } = build();
    await assign();
    assert.deepEqual(calls, ['create', 'audit']);
  });

  test('no permite autoasignarse aunque cambien mayúsculas', async () => {
    await rejects(build().assign(ACTOR.toLowerCase()), 'FORBIDDEN');
  });

  test('oculta usuarios fuera del alcance', async () => {
    await rejects(build({ inScope: false }).assign(), 'NOT_FOUND');
  });

  test('exige regla de delegación y no eleva privilegios', async () => {
    await rejects(build({ grantableBy: ['ROOT_ADMIN'] }).assign(), 'FORBIDDEN');
    await rejects(build({ rolePermissions: ['users.suspend'] }).assign(), 'FORBIDDEN');
  });
});

describe('Alcance de lectura vs escritura por área', () => {
  test('resuelve alcance global para ROOT_ADMIN y por jerarquía o área para otros roles', async () => {
    const root = build({ roles: ['ROOT_ADMIN'] }).policy;
    const rootActor = await root.requireActor(ACTOR, 'users.read', context);
    assert.deepEqual(root.resolveReadScope(rootActor), { kind: 'GLOBAL' });

    const operator = build({ roles: ['OPERATOR'] }).policy;
    const operatorActor = await operator.requireActor(ACTOR, 'users.read', context);
    assert.deepEqual(operator.resolveReadScope(operatorActor), {
      kind: 'HIERARCHY_OR_SAME_AREA',
      actorUserId: ACTOR,
    });
  });

  test('permite lectura entre hermanos de la misma área pero conserva bloqueo en escritura', async () => {
    const { policy } = build({
      roles: ['ADMINISTRATOR'],
      inScope: false,
      activeAreas: { [ACTOR.toLowerCase()]: AREA_A, [TARGET.toLowerCase()]: AREA_A.toLowerCase() },
    });
    const actor = await policy.requireActor(ACTOR, 'users.read', context);

    await assert.doesNotReject(policy.assertCanRead(actor, TARGET, context));
    await rejects(policy.assertInScope(actor, TARGET, context), 'NOT_FOUND');
  });

  test('oculta usuarios de otra área o sin asignación activa', async () => {
    const otherArea = build({
      roles: ['OPERATOR'],
      inScope: false,
      activeAreas: { [ACTOR.toLowerCase()]: AREA_A, [TARGET.toLowerCase()]: AREA_B },
    }).policy;
    const actorA = await otherArea.requireActor(ACTOR, 'users.read', context);
    await rejects(otherArea.assertCanRead(actorA, TARGET, context), 'NOT_FOUND');

    const unassigned = build({
      roles: ['OPERATOR'],
      inScope: false,
      activeAreas: { [ACTOR.toLowerCase()]: null, [TARGET.toLowerCase()]: AREA_A },
    }).policy;
    const actorNone = await unassigned.requireActor(ACTOR, 'users.read', context);
    await rejects(unassigned.assertCanRead(actorNone, TARGET, context), 'NOT_FOUND');
  });
});

describe('Posiciones organizacionales', () => {
  test('solo AREA_MANAGER carece de sección', () => {
    assert.doesNotThrow(() => assertPositionPlacement('AREA_MANAGER', null));
    assert.throws(() => assertPositionPlacement('EMPLOYEE', null), DomainError);
  });
});