
import type { UserRepositoryPort } from '../../modules/identity/application/ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../../modules/identity/application/ports/user-credential.repository.port.js';
import type { RootAdminBootstrapPort } from '../../modules/identity/application/ports/root-admin-bootstrap.port.js';
import type { UserHierarchyRepositoryPort } from '../../modules/identity/application/ports/user-hierarchy.repository.port.js';
import type { UserStatusRepositoryPort } from '../../modules/identity/application/ports/user-status.repository.port.js';
import type { MfaMethodRepositoryPort } from '../../modules/identity/application/ports/mfa-method.repository.port.js';
import type { MfaAttemptRepositoryPort } from '../../modules/identity/application/ports/mfa-attempt.repository.port.js';
import type { LoginAttemptRepositoryPort } from '../../modules/identity/application/ports/login-attempt.repository.port.js';
import type { AuthChallengeRepositoryPort } from '../../modules/identity/application/ports/auth-challenge.repository.port.js';
import type { SessionRevocationRepositoryPort } from '../../modules/identity/application/ports/session-revocation.repository.port.js';
import type {
  UserAuthorizationRepositoryPort,
} from '../../modules/identity/application/ports/user-authorization.repository.port.js';
import type {
  RefreshTokenRepositoryPort,
} from '../../modules/identity/application/ports/refresh-token.repository.port.js';
import type {
  UserSessionRepositoryPort,
} from '../../modules/identity/application/ports/user-session.repository.port.js';

import type { UnitOfWorkPort } from '../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../shared/application/ports/security-audit.port.js';

import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';
import { SqlServerSecurityAuditRepository } from '../../shared/infrastructure/database/sql-server-security-audit.repository.js';

import { SqlServerUserRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user.repository.js';
import { SqlServerUserCredentialRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-credential.repository.js';
import { SqlServerRootAdminBootstrapRepository } from '../../modules/identity/infrastructure/persistence/sql-server-root-admin-bootstrap.repository.js';
import { SqlServerUserHierarchyRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-hierarchy.repository.js';
import { SqlServerMfaMethodRepository } from '../../modules/identity/infrastructure/persistence/sql-server-mfa-method.repository.js';
import { SqlServerMfaAttemptRepository } from '../../modules/identity/infrastructure/persistence/sql-server-mfa-attempt.repository.js';
import { SqlServerLoginAttemptRepository } from '../../modules/identity/infrastructure/persistence/sql-server-login-attempt.repository.js';
import { SqlServerAuthChallengeRepository } from '../../modules/identity/infrastructure/persistence/sql-server-auth-challenge.repository.js';
import { SqlServerSessionRevocationRepository } from '../../modules/identity/infrastructure/persistence/sql-server-session-revocation.repository.js';
import { SqlServerUserSessionRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-session.repository.js';
import { SqlServerRefreshTokenRepository } from '../../modules/identity/infrastructure/persistence/sql-server-refresh-token.repository.js';
import { SqlServerUserAuthorizationRepository } from '../../modules/identity/infrastructure/persistence/sql-server-user-authorization.repository.js';

/**
 * Contratos de persistencia disponibles para Identity.
 *
 * La capa de aplicación recibe exclusivamente puertos.
 * Las implementaciones SQL Server se seleccionan en este
 * punto de composición.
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
  readonly mfaAttempts: MfaAttemptRepositoryPort;
  readonly loginAttempts: LoginAttemptRepositoryPort;
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly sessions: UserSessionRepositoryPort;
  readonly refreshTokens: RefreshTokenRepositoryPort;
  readonly authorization: UserAuthorizationRepositoryPort;
}

/**
 * Construye los adaptadores de persistencia del módulo Identity.
 *
 * Los adaptadores transaccionales reciben el mismo SqlServerConnection
 * y comparten el contexto proporcionado por UnitOfWork.
 */
export function createIdentityPersistence(
  database: SqlServerConnection,
): IdentityPersistenceDependencies {
  const users = new SqlServerUserRepository(database);

  return {
    users,

    userStatus: users,

    credentials: new SqlServerUserCredentialRepository(database),

    rootAdminBootstrap:
      new SqlServerRootAdminBootstrapRepository(database),

    hierarchy: new SqlServerUserHierarchyRepository(),

    audit: new SqlServerSecurityAuditRepository(),

    unitOfWork: new SqlServerUnitOfWork(database),

    mfaMethods: new SqlServerMfaMethodRepository(database),

    mfaAttempts: new SqlServerMfaAttemptRepository(database),

    loginAttempts:
      new SqlServerLoginAttemptRepository(database),

    authChallenges:
      new SqlServerAuthChallengeRepository(database),

    sessionRevocation:
      new SqlServerSessionRevocationRepository(),

    sessions: new SqlServerUserSessionRepository(database),

    refreshTokens:
      new SqlServerRefreshTokenRepository(),

    authorization:
      new SqlServerUserAuthorizationRepository(database),
  };
}
