import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { AccessPolicyService } from '../../modules/access/application/use-cases/access-policy.service.js';
import { RoleAssignmentUseCase } from '../../modules/access/application/use-cases/role-assignment.use-case.js';
import { assertPositionPlacement } from '../../modules/organization/domain/organization.js';
import { DomainError } from '../../shared/domain/domain.errors.js';

const ACTOR = 'AAAAAAAA-1111-4111-8111-111111111111';
const TARGET = 'bbbbbbbb-2222-4222-8222-222222222222';
const context = { transactionId: 'test' };

function build(options: { grantableBy?: string[]; inScope?: boolean; rolePermissions?: string[] } = {}) {
  const calls: string[] = [];
  const policy = new AccessPolicyService(
    { findById: async () => ({ status: 'ACTIVE' }) } as never,
    { findEffectiveAuthorization: async () => ({ roles: ['MANAGER'], permissions: ['roles.assign', 'users.read'] }) },
    { isDescendant: async () => options.inScope ?? true },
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

  return { assign, calls };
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

describe('Posiciones organizacionales', () => {
  test('solo AREA_MANAGER carece de sección', () => {
    assert.doesNotThrow(() => assertPositionPlacement('AREA_MANAGER', null));
    assert.throws(() => assertPositionPlacement('EMPLOYEE', null), DomainError);
  });
});
