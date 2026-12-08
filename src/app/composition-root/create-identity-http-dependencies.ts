
import { randomBytes } from 'node:crypto';

import type {
  SqlServerConnection,
} from '../../shared/infrastructure/database/sql-server-connection.js';

import {
  LogoutSessionUseCase,
} from '../../modules/identity/application/use-cases/logout-session.use-case.js';

import type {
  UserSessionRepositoryPort,
} from '../../modules/identity/application/ports/user-session.repository.port.js';

import {
  RefreshSessionUseCase,
} from '../../modules/identity/application/use-cases/refresh-session.use-case.js';

import type {
  AppConfig,
} from '../config/environment.js';

import {
  CompleteLoginMfaUseCase,
} from '../../modules/identity/application/use-cases/complete-login-mfa.use-case.js';

import {
  Rs256JwtTokenIssuer,
} from '../../shared/infrastructure/cryptography/rs256-jwt-token-issuer.js';

import {
  createIdentityPersistence,
} from './create-identity-persistence.js';

import {
  NodeTotpService,
} from '../../modules/identity/infrastructure/cryptography/node-totp.service.js';

import {
  StartTotpEnrollmentUseCase,
} from '../../modules/identity/application/use-cases/start-totp-enrollment.use-case.js';

import {
  VerifyTotpEnrollmentUseCase,
} from '../../modules/identity/application/use-cases/verify-totp-enrollment.use-case.js';

import type {
  MfaSecretProtectorPort,
} from '../../modules/identity/application/ports/mfa-secret-protector.port.js';

import {
  OpenBaoTransitSecretProtector,
} from '../../modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.js';

import {
  Argon2PasswordHasher,
} from '../../modules/identity/infrastructure/cryptography/argon2-password-hasher.js';

import {
  CreateUserUseCase,
} from '../../modules/identity/application/use-cases/create-user.use-case.js';

import {
  LoginUseCase,
} from '../../modules/identity/application/use-cases/login.use-case.js';

import {
  CompleteAuthChallengeUseCase,
} from '../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';

import {
  ChangePasswordUseCase,
} from '../../modules/identity/application/use-cases/change-password.use-case.js';

import {
  OpaqueTokenService,
} from '../../shared/infrastructure/cryptography/opaque-token.service.js';

import {
  Sha256TokenHasher,
} from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

/**
 * Dependencias HTTP disponibles para Identity.
 */
export interface IdentityHttpDependencies {
  readonly createUser: CreateUserUseCase;
  readonly login: LoginUseCase;
  readonly changePassword: ChangePasswordUseCase;

  readonly webAllowedOrigins: readonly string[];
  readonly refreshSession: RefreshSessionUseCase | null;
  readonly verifyTotpEnrollment: VerifyTotpEnrollmentUseCase | null;
  readonly mfaSecretProtector: MfaSecretProtectorPort | null;
  readonly startTotpEnrollment: StartTotpEnrollmentUseCase | null;
  readonly completeLoginMfa: CompleteLoginMfaUseCase | null;
  readonly sessions: UserSessionRepositoryPort;
  readonly logoutSession: LogoutSessionUseCase | null;
    /**
   * Libera los recursos de infraestructura del módulo Identity.
   *
   * Debe ejecutarse durante el apagado controlado de la API.
   */
  readonly close: () => void;
}

/**
 * Composition Root del módulo Identity.
 *
 * Aquí se conectan los puertos de aplicación
 * con los adaptadores concretos de infraestructura.
 */
export async function createIdentityHttpDependencies(
  database: SqlServerConnection,
  config: AppConfig,
): Promise<IdentityHttpDependencies> {
  const persistence = createIdentityPersistence(database);

  /*
   * Servicios compartidos.
   */
  const passwordHasher = new Argon2PasswordHasher();
  const tokenGenerator = new OpaqueTokenService();
  const tokenHasher = new Sha256TokenHasher();
  const totpService = new NodeTotpService();

  /*
   * Hash ficticio para reducir diferencias temporales
   * cuando el usuario no existe o no tiene credenciales.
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
        try {

  /*
   * Creación de usuarios.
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
   * Autenticación inicial.
   *
   * No emite JWT.
   * Emite un desafío temporal.
   */
  const login = new LoginUseCase({
    users: persistence.users,
    credentials: persistence.credentials,
    passwordHasher,
    loginAttempts: persistence.loginAttempts,
    authChallenges: persistence.authChallenges,
    tokenGenerator,
    tokenHasher,
    unitOfWork: persistence.unitOfWork,
    audit: persistence.audit,
    dummyPasswordHash,
    maxFailedAttempts: 5,
    lockoutMinutes: 15,
  });

  /*
   * Motor central de desafíos.
   */
  const challengeEngine = new CompleteAuthChallengeUseCase({
    authChallenges: persistence.authChallenges,
    tokenHasher,
    unitOfWork: persistence.unitOfWork,
    audit: persistence.audit,
  });

  /*
   * Cambio obligatorio de contraseña.
   */
  const changePassword = new ChangePasswordUseCase({
    challengeEngine,
    users: persistence.users,
    credentials: persistence.credentials,
    passwordHasher,
    sessionRevocation: persistence.sessionRevocation,
    authChallenges: persistence.authChallenges,
    tokenGenerator,
    tokenHasher,
    audit: persistence.audit,
  });

  /*
   * Inscripción TOTP.
   *
   * Ambos casos de uso comparten:
   * - El repositorio de desafíos.
   * - El hash de tokens.
   * - El motor de desafíos.
   * - El servicio TOTP.
   * - El protector criptográfico.
   */
  const verifyTotpEnrollment =
    mfaSecretProtector
      ? new VerifyTotpEnrollmentUseCase({
          mfaMethods: persistence.mfaMethods,
          authChallenges: persistence.authChallenges,
          secretProtector: mfaSecretProtector,
          totpService,
          userStatus: persistence.userStatus,
          tokenHasher,
          challengeEngine,
          unitOfWork: persistence.unitOfWork,
          audit: persistence.audit,
        })
      : null;

  /*
 * Emisor JWT RS256.
 *
 * Solo se habilita el inicio de sesión completo cuando
 * OpenBao y la clave privada JWT están disponibles.
 */
const accessTokenIssuer =
  mfaSecretProtector &&
  config.jwt.privateKey.trim().length > 0
    ? await Rs256JwtTokenIssuer.create({
        issuer: config.jwt.issuer,
        audience: config.jwt.audience,
        privateKey: config.jwt.privateKey,
        accessTokenTtlSeconds:
          config.jwt.accessTokenTtlSeconds,
      })
    : null;

/*
 * Finalización del login mediante TOTP.
 *
 * Todos los adaptadores se inyectan mediante sus puertos.
 */

const completeLoginMfa =
  mfaSecretProtector && accessTokenIssuer
    ? new CompleteLoginMfaUseCase({
        authChallenges: persistence.authChallenges,
        mfaMethods: persistence.mfaMethods,

        // Protección persistente contra fuerza bruta MFA.
        mfaAttempts: persistence.mfaAttempts,
        userStatus: persistence.userStatus,

        // Política de seguridad MFA.
        maxFailedMfaAttempts: 5,
        mfaLockoutMinutes: 15,

        secretProtector: mfaSecretProtector,
        totpService,
        users: persistence.users,
        sessions: persistence.sessions,
        refreshTokens: persistence.refreshTokens,
        authorization: persistence.authorization,
        tokenGenerator,
        tokenHasher,
        accessTokenIssuer,
        challengeEngine,
        audit: persistence.audit,
        sessionTtlDays: config.jwt.sessionTtlDays,
        refreshTokenTtlDays:
          config.jwt.refreshTokenTtlDays,
      })
    : null;

    /*
 * Renovación de sesiones.
 *
 * Solo se habilita cuando OpenBao y el emisor JWT
 * están correctamente configurados.
 */
const refreshSession =
  mfaSecretProtector && accessTokenIssuer
    ? new RefreshSessionUseCase({
        refreshTokens: persistence.refreshTokens,
        authorization: persistence.authorization,
        unitOfWork: persistence.unitOfWork,
        accessTokenIssuer,
        tokenGenerator,
        tokenHasher,
        audit: persistence.audit,
        refreshTokenTtlDays:
          config.jwt.refreshTokenTtlDays,
      })
    : null;


  /*
 * Cierre de sesión.
 *
 * No depende de OpenBao ni de la emisión de JWT:
 * utiliza la identidad de la sesión autenticada.
 */
const logoutSession = new LogoutSessionUseCase({
  sessionRevocation: persistence.sessionRevocation,
  unitOfWork: persistence.unitOfWork,
  audit: persistence.audit,
});

  const startTotpEnrollment =
    mfaSecretProtector
      ? new StartTotpEnrollmentUseCase({
          users: persistence.users,
          mfaMethods: persistence.mfaMethods,
          authChallenges: persistence.authChallenges,
          secretProtector: mfaSecretProtector,
          totpService,
          tokenHasher,
          challengeEngine,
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
      completeLoginMfa,
      sessions: persistence.sessions,
      refreshSession,
      logoutSession,
      webAllowedOrigins: config.webAllowedOrigins ?? [],

      /**
       * Detiene los servicios administrados por Identity.
       */
      close: () => {
        mfaSecretProtector?.stop();
      },
    };
  } catch (error) {
    // Evita dejar activo el ciclo de renovación si falla la composición.
    mfaSecretProtector?.stop();
    throw error;
  }
}