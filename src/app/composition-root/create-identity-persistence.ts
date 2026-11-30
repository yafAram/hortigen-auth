
import type { UserRepositoryPort } from '../../modules/identity/application/ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { UnitOfWorkPort } from '../../shared/application/ports/unit-of-work.port.js';

import { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';
import { SqlServerUserRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user.repository.js';
import { SqlServerUserCredentialRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-credential.repository.js';

/**
 * Contratos de persistencia disponibles para los casos de uso.
 */
export interface IdentityPersistenceDependencies {
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly unitOfWork: UnitOfWorkPort;
}

/**
 * Construye los adaptadores de persistencia de Identity.
 *
 * Todos comparten la misma conexión SQL Server.
 */
export function createIdentityPersistence(
  database: SqlServerConnection,
): IdentityPersistenceDependencies {
  return {
    users: new SqlServerUserRepository(database),
    credentials: new SqlServerUserCredentialRepository(database),
    unitOfWork: new SqlServerUnitOfWork(database),
  };
}
