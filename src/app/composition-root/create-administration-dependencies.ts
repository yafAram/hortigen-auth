import { AccessPolicyService } from '../../modules/access/application/use-cases/access-policy.service.js';
import { RoleAssignmentUseCase } from '../../modules/access/application/use-cases/role-assignment.use-case.js';
import { RoleCatalogUseCase } from '../../modules/access/application/use-cases/role-catalog.use-case.js';
import { SqlServerHierarchyQueryRepository } from '../../modules/access/infrastructure/persistence/sql-server-hierarchy-query.repository.js';
import { SqlServerRoleAssignmentRepository } from '../../modules/access/infrastructure/persistence/sql-server-role-assignment.repository.js';
import { SqlServerRoleRepository } from '../../modules/access/infrastructure/persistence/sql-server-role.repository.js';
import type { AccessHttpDependencies } from '../../modules/access/presentation/http/access.routes.js';
import { ChangeUserStatusUseCase } from '../../modules/identity/application/use-cases/change-user-status.use-case.js';
import { QueryUsersUseCase } from '../../modules/identity/application/use-cases/query-users.use-case.js';
import { UpdateUserUseCase } from '../../modules/identity/application/use-cases/update-user.use-case.js';
import { SqlServerUserDirectoryRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-directory.repository.js';
import type { UserAdminHttpDependencies } from '../../modules/identity/presentation/http/user-admin.routes.js';
import { ManageStructureUseCase } from '../../modules/organization/application/use-cases/manage-structure.use-case.js';
import { ManageUserAssignmentUseCase } from '../../modules/organization/application/use-cases/manage-user-assignment.use-case.js';
import { SqlServerOrganizationRepository } from '../../modules/organization/infrastructure/persistence/sql-server-organization.repository.js';
import type { OrganizationHttpDependencies } from '../../modules/organization/presentation/http/organization.routes.js';
import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';
import { createIdentityPersistence } from './create-identity-persistence.js';

export interface AdministrationDependencies {
  readonly users: UserAdminHttpDependencies;
  readonly access: AccessHttpDependencies;
  readonly organization: OrganizationHttpDependencies;
}

export function createAdministrationDependencies(database: SqlServerConnection): AdministrationDependencies {
  const persistence = createIdentityPersistence(database);
  const { users, audit, unitOfWork, sessionRevocation, authorization, userStatus } = persistence;

const directory = new SqlServerUserDirectoryRepository();
  const roles = new SqlServerRoleRepository();
  const organization = new SqlServerOrganizationRepository();
  const policy = new AccessPolicyService(
    users,
    authorization,
    new SqlServerHierarchyQueryRepository(),
    organization,
  );

  return {
    users: {
      queryUsers: new QueryUsersUseCase(directory, policy, unitOfWork),
      updateUser: new UpdateUserUseCase({ users, maintenance: directory, sessionRevocation, policy, audit, unitOfWork }),
      changeUserStatus: new ChangeUserStatusUseCase({
        users, userStatus, maintenance: directory, authorization, sessionRevocation, policy, audit, unitOfWork,
      }),
    },
    access: {
      roleCatalog: new RoleCatalogUseCase(roles, policy, audit, unitOfWork),
      roleAssignments: new RoleAssignmentUseCase({
        roles, assignments: new SqlServerRoleAssignmentRepository(), sessionRevocation, policy, audit, unitOfWork,
      }),
    },
    organization: {
      structure: new ManageStructureUseCase(organization, policy, audit, unitOfWork),
      userAssignments: new ManageUserAssignmentUseCase({
        users, structure: organization, assignments: organization, policy, audit, unitOfWork,
      }),
    },
  };
}
