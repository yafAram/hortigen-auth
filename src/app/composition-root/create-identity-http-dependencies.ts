
import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import { createIdentityPersistence } from './create-identity-persistence.js';

import { Argon2PasswordHasher } from '../../modules/identity/infrastructure/cryptography/argon2-password-hasher.js';
import { CreateUserUseCase } from '../../modules/identity/application/use-cases/create-user.use-case.js';

export interface IdentityHttpDependencies {
  readonly createUser: CreateUserUseCase;
}

/**
 * Construye los casos de uso que consume la presentación HTTP.
 */
export function createIdentityHttpDependencies(
  database: SqlServerConnection,
): IdentityHttpDependencies {
  const persistence = createIdentityPersistence(database);

  return {
    createUser: new CreateUserUseCase({
      users: persistence.users,
      credentials: persistence.credentials,
      hierarchy: persistence.hierarchy,
      audit: persistence.audit,
      unitOfWork: persistence.unitOfWork,
      passwordHasher: new Argon2PasswordHasher(),
    }),
  };
}
