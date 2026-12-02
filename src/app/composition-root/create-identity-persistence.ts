
import type { UserRepositoryPort } from '../../modules/identity/application/ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { RootAdminBootstrapPort } from '../../modules/identity/application/ports/root-admin-bootstrap.port.js';
import type { UserHierarchyRepositoryPort } from '../../modules/identity/application/ports/user-hierarchy.repository.port.js';

import type { UserStatusRepositoryPort } from '../../modules/identity/application/ports/user-status.repository.port.js';

import type { UnitOfWorkPort } from '../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../shared/application/ports/security-audit.port.js';

import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';
import { SqlServerSecurityAuditRepository } from '../../shared/infrastructure/database/sql-server-security-audit.repository.js';

import { SqlServerUserRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user.repository.js';
import { SqlServerUserCredentialRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-credential.repository.js';
import { SqlServerRootAdminBootstrapRepository } from '../../modules/identity/infrastructure/persistence/sql-server-root-admin-bootstrap.repository.js';
import { SqlServerUserHierarchyRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-hierarchy.repository.js';

import type { MfaMethodRepositoryPort } from '../../modules/identity/application/ports/mfa-method.repository.port.js';

import { SqlServerMfaMethodRepository } from '../../modules/identity/infrastructure/persistence/sql-server-mfa-method.repository.js';

/**
 * Contratos de persistencia disponibles para Identity.
 */
export interface IdentityPersistenceDependencies {
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly rootAdminBootstrap: RootAdminBootstrapPort;
  readonly hierarchy: UserHierarchyRepositoryPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly userStatus: UserStatusRepositoryPort;
  readonly mfaMethods: MfaMethodRepositoryPort;
}

/**
 * Construye los adaptadores de persistencia.
 *
 * Todos los adaptadores que necesitan acceso a SQL utilizan
 * la misma conexión y el mismo contexto transaccional.
 */

export function createIdentityPersistence(
  database: SqlServerConnection,
): IdentityPersistenceDependencies {
  const users = new SqlServerUserRepository(database);

  return {
    users,
    userStatus: users,
    credentials: new SqlServerUserCredentialRepository(database),
    rootAdminBootstrap: new SqlServerRootAdminBootstrapRepository(database),
    hierarchy: new SqlServerUserHierarchyRepository(),
    audit: new SqlServerSecurityAuditRepository(),
    unitOfWork: new SqlServerUnitOfWork(database),
    mfaMethods: new SqlServerMfaMethodRepository(database),
  };
}

