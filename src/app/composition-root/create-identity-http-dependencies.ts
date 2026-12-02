
import type { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import type { AppConfig } from '../config/environment.js';

import { createIdentityPersistence } from './create-identity-persistence.js';

import { NodeTotpService } from '../../modules/identity/infrastructure/cryptography/node-totp.service.js';

import { StartTotpEnrollmentUseCase } from '../../modules/identity/application/use-cases/start-totp-enrollment.use-case.js';

import { VerifyTotpEnrollmentUseCase } from '../../modules/identity/application/use-cases/verify-totp-enrollment.use-case.js';

import type {
  MfaSecretProtectorPort,
} from '../../modules/identity/application/ports/mfa-secret-protector.port.js';

import {
  OpenBaoTransitSecretProtector,
} from '../../modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.js';

import { Argon2PasswordHasher } from '../../modules/identity/infrastructure/cryptography/argon2-password-hasher.js';

import { CreateUserUseCase } from '../../modules/identity/application/use-cases/create-user.use-case.js';

export interface IdentityHttpDependencies {
  readonly createUser: CreateUserUseCase;
  readonly verifyTotpEnrollment: VerifyTotpEnrollmentUseCase | null;
  readonly mfaSecretProtector: MfaSecretProtectorPort | null;
  readonly startTotpEnrollment: StartTotpEnrollmentUseCase | null;
}

/**
 * Construye los casos de uso y adaptadores del módulo Identity.
 *
 * Este archivo es el punto de composición:
 * la aplicación conoce los puertos, mientras que aquí
 * se seleccionan sus implementaciones concretas.
 */
export async function createIdentityHttpDependencies(
  database: SqlServerConnection,
  config: AppConfig,
): Promise<IdentityHttpDependencies> {
  const persistence = createIdentityPersistence(database);

  const mfaSecretProtector =
    config.openBao.enabled
      ? await OpenBaoTransitSecretProtector.create({
          address: config.openBao.address,
          tokenFile: config.openBao.tokenFile,
          keyName: config.openBao.keyName,
          timeoutMs: config.openBao.timeoutMs,
        })
      : null;

  return {
    createUser: new CreateUserUseCase({
      users: persistence.users,
      credentials: persistence.credentials,
      hierarchy: persistence.hierarchy,
      audit: persistence.audit,
      unitOfWork: persistence.unitOfWork,
      passwordHasher: new Argon2PasswordHasher(),
    }),

    verifyTotpEnrollment: mfaSecretProtector
  ? new VerifyTotpEnrollmentUseCase({
      mfaMethods: persistence.mfaMethods,
      secretProtector: mfaSecretProtector,
      totpService: new NodeTotpService(),
      userStatus: persistence.userStatus,
      unitOfWork: persistence.unitOfWork,
      audit: persistence.audit,
    })
  : null,

    startTotpEnrollment: mfaSecretProtector
  ? new StartTotpEnrollmentUseCase({
      users: persistence.users,
      mfaMethods: persistence.mfaMethods,
      secretProtector: mfaSecretProtector,
      totpService: new NodeTotpService(),
      unitOfWork: persistence.unitOfWork,
      audit: persistence.audit,
    })
  : null,

    mfaSecretProtector,
  };
}
