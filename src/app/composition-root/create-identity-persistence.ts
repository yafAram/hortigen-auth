
import type { UserRepositoryPort } from '../../modules/identity/application/ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { UnitOfWorkPort } from '../../shared/application/ports/unit-of-work.port.js';

import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';

import { SqlServerUserRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user.repository.js';
import { SqlServerUserCredentialRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-credential.repository.js';

/**
 * Dependencias de persistencia del módulo Identity.
 *
 * Expone únicamente contratos de aplicación.
 * Los casos de uso no necesitan conocer las clases SQL Server.
 */
export interface IdentityPersistenceDependencies {
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly unitOfWork: UnitOfWorkPort;
}

/**
 * Construye los adaptadores de persistencia del módulo Identity.
 *
 * Todos los adaptadores reciben la misma conexión SQL Server,
 * permitiendo compartir el pool y gestionar transacciones.
 *
 * @param database Conexión SQL Server de la aplicación.
 * @returns Implementaciones de los contratos de persistencia.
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

