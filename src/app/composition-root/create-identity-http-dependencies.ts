
import { randomBytes } from 'node:crypto';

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

import { LoginUseCase } from '../../modules/identity/application/use-cases/login.use-case.js';

import { CompleteAuthChallengeUseCase } from '../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';

import { ChangePasswordUseCase } from '../../modules/identity/application/use-cases/change-password.use-case.js';

import { OpaqueTokenService } from '../../shared/infrastructure/cryptography/opaque-token.service.js';

import { Sha256TokenHasher } from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

/**
 * Dependencias HTTP disponibles para Identity.
 *
 * Las rutas HTTP reciben casos de uso, nunca repositorios
 * SQL ni implementaciones concretas de infraestructura.
 */
export interface IdentityHttpDependencies {
  readonly createUser: CreateUserUseCase;

  readonly login: LoginUseCase;

  readonly changePassword: ChangePasswordUseCase;

  readonly verifyTotpEnrollment: VerifyTotpEnrollmentUseCase | null;

  readonly mfaSecretProtector: MfaSecretProtectorPort | null;

  readonly startTotpEnrollment: StartTotpEnrollmentUseCase | null;
}

/**
 * Construye los casos de uso y adaptadores del módulo Identity.
 *
 * Este archivo es el composition root de Identity:
 * aquí se conectan los puertos de aplicación con sus
 * implementaciones concretas.
 */
export async function createIdentityHttpDependencies(
  database: SqlServerConnection,
  config: AppConfig,
): Promise<IdentityHttpDependencies> {
  const persistence = createIdentityPersistence(database);

  /*
   * Se comparte la misma implementación de Argon2id
   * entre creación de usuarios y autenticación.
   */
  const passwordHasher = new Argon2PasswordHasher();

  /*
   * Hash ficticio para reducir diferencias temporales
   * cuando el usuario no existe o no tiene credenciales.
   *
   * Se genera aleatoriamente una sola vez al iniciar
   * el proceso. No se almacena la contraseña original.
   *
   * No necesita una variable de entorno ni un secreto
   * persistente.
   */
  const dummyPassword = randomBytes(32).toString('base64url');

  const dummyPasswordHash = await passwordHasher.hash(
    dummyPassword,
  );

  /*
   * OpenBao protege los secretos MFA.
   */
  const mfaSecretProtector =
    config.openBao.enabled
      ? await OpenBaoTransitSecretProtector.create({
          address: config.openBao.address,
          tokenFile: config.openBao.tokenFile,
          keyName: config.openBao.keyName,
          timeoutMs: config.openBao.timeoutMs,
        })
      : null;

  /*
   * Caso de uso: creación de usuarios.
   */
  const createUser = new CreateUserUseCase({
    users: persistence.users,
    credentials: persistence.credentials,
    hierarchy: persistence.hierarchy,
    audit: persistence.audit,
    unitOfWork: persistence.unitOfWork,
    passwordHasher,
  });

  /*
   * Caso de uso: autenticación inicial.
   *
   * La autenticación inicial no emite JWT.
   * Emite un desafío temporal que debe completarse
   * mediante el siguiente paso de autenticación.
   */
  const login = new LoginUseCase({
    users: persistence.users,

    credentials: persistence.credentials,

    passwordHasher,

    loginAttempts: persistence.loginAttempts,

    authChallenges: persistence.authChallenges,

    tokenGenerator: new OpaqueTokenService(),

    tokenHasher: new Sha256TokenHasher(),

    unitOfWork: persistence.unitOfWork,

    audit: persistence.audit,

    dummyPasswordHash,

    maxFailedAttempts: 5,

    lockoutMinutes: 15,
  });

  /*
   * Motor de desafíos: validación, consumo único, expiración
   * y control de intentos. Lo reutilizan los casos de uso que
   * completan un requisito de autenticación.
   */
  const tokenHasher = new Sha256TokenHasher();

  const challengeEngine = new CompleteAuthChallengeUseCase({
    authChallenges: persistence.authChallenges,
    tokenHasher,
    unitOfWork: persistence.unitOfWork,
    audit: persistence.audit,
  });

  /*
   * Caso de uso: cambio obligatorio de contraseña.
   *
   * No emite JWT. Devuelve el siguiente desafío
   * (MFA_ENROLLMENT o LOGIN_MFA).
   */
  const changePassword = new ChangePasswordUseCase({
    challengeEngine,
    users: persistence.users,
    credentials: persistence.credentials,
    passwordHasher,
    sessionRevocation: persistence.sessionRevocation,
    authChallenges: persistence.authChallenges,
    tokenGenerator: new OpaqueTokenService(),
    tokenHasher,
    audit: persistence.audit,
  });

  /*
   * Caso de uso: confirmación de inscripción TOTP.
   */
  const verifyTotpEnrollment =
    mfaSecretProtector
      ? new VerifyTotpEnrollmentUseCase({
          mfaMethods: persistence.mfaMethods,
          secretProtector: mfaSecretProtector,
          totpService: new NodeTotpService(),
          userStatus: persistence.userStatus,
          unitOfWork: persistence.unitOfWork,
          audit: persistence.audit,
        })
      : null;

  /*
   * Caso de uso: inicio de inscripción TOTP.
   */
  const startTotpEnrollment =
    mfaSecretProtector
      ? new StartTotpEnrollmentUseCase({
          users: persistence.users,
          mfaMethods: persistence.mfaMethods,
          secretProtector: mfaSecretProtector,
          totpService: new NodeTotpService(),
          unitOfWork: persistence.unitOfWork,
          audit: persistence.audit,
        })
      : null;

  return {
    createUser,

    login,

    changePassword,

    verifyTotpEnrollment,

    mfaSecretProtector,

    startTotpEnrollment,
  };
}
