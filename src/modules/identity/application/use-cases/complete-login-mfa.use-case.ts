
import { randomUUID } from 'node:crypto';

import type {
  UserStatusRepositoryPort,
} from '../ports/user-status.repository.port.js';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
} from '../ports/auth-challenge.repository.port.js';

import type {
  MfaMethodRepositoryPort,
} from '../ports/mfa-method.repository.port.js';

import type {
  MfaAttemptRepositoryPort,
} from '../ports/mfa-attempt.repository.port.js';

import type {
  MfaSecretProtectorPort,
} from '../ports/mfa-secret-protector.port.js';

import type {
  TotpServicePort,
} from '../ports/totp-service.port.js';

import type {
  UserRepositoryPort,
} from '../ports/user.repository.port.js';

import type {
  UserSessionRepositoryPort,
} from '../ports/user-session.repository.port.js';

import type {
  RefreshTokenRepositoryPort,
} from '../ports/refresh-token.repository.port.js';

import type {
  UserAuthorizationRepositoryPort,
} from '../ports/user-authorization.repository.port.js';

import type {
  OpaqueTokenGenerator,
  TokenHasher,
} from './login.use-case.js';

import type {
  CompleteAuthChallengeUseCase,
} from './complete-auth-challenge.use-case.js';

import type {
  AccessTokenIssuerPort,
} from '../../../../shared/application/ports/access-token-issuer.port.js';

import type {
  SecurityAuditPort,
} from '../../../../shared/application/ports/security-audit.port.js';

import {
  InvalidAuthChallengeError,
} from '../../domain/auth-challenge.errors.js';

export interface CompleteLoginMfaInput {
  readonly challengeToken: string;
  readonly code: string;
}

export interface CompleteLoginMfaOutput {
  readonly userId: string;
  readonly sessionId: string;
  readonly accessToken: string;
  readonly accessTokenExpiresAtUtc: Date;
  readonly refreshToken: string;
  readonly refreshTokenExpiresAtUtc: Date;
  
}

export interface CompleteLoginMfaDependencies {
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly mfaMethods: MfaMethodRepositoryPort;
  readonly mfaAttempts: MfaAttemptRepositoryPort;

  readonly maxFailedMfaAttempts?: number;
  readonly mfaLockoutMinutes?: number;

  readonly secretProtector: MfaSecretProtectorPort;
  readonly totpService: TotpServicePort;
  readonly users: UserRepositoryPort;
  readonly sessions: UserSessionRepositoryPort;
  readonly refreshTokens: RefreshTokenRepositoryPort;
  readonly authorization: UserAuthorizationRepositoryPort;
  readonly tokenGenerator: OpaqueTokenGenerator;
  readonly tokenHasher: TokenHasher;
  readonly accessTokenIssuer: AccessTokenIssuerPort;
  readonly challengeEngine: CompleteAuthChallengeUseCase;
  readonly audit: SecurityAuditPort;
  readonly sessionTtlDays: number;
  readonly refreshTokenTtlDays: number;
  readonly userStatus: UserStatusRepositoryPort;
}

/**
 * Completa el segundo factor TOTP y establece una sesión.
 *
 * Los fallos TOTP se cuentan por usuario, además del límite
 * independiente que mantiene cada desafío.
 *
 * Las llamadas a OpenBao y la verificación TOTP se realizan
 * antes de abrir la transacción SQL.
 *
 * La validación definitiva del desafío, el control de intentos,
 * la protección contra replay, la creación de sesión,
 * el refresh token y la auditoría se realizan dentro
 * de la misma transacción.
 */
export class CompleteLoginMfaUseCase {
  private readonly maxFailedMfaAttempts: number;
  private readonly mfaLockoutMinutes: number;

  public constructor(
    private readonly dependencies: CompleteLoginMfaDependencies,
  ) {
    this.maxFailedMfaAttempts =
      dependencies.maxFailedMfaAttempts ?? 5;

    this.mfaLockoutMinutes =
      dependencies.mfaLockoutMinutes ?? 15;

    if (
      !Number.isInteger(this.maxFailedMfaAttempts) ||
      this.maxFailedMfaAttempts < 1 ||
      this.maxFailedMfaAttempts > 20
    ) {
      throw new Error(
        'El umbral de intentos MFA no es válido.',
      );
    }

    if (
      !Number.isInteger(this.mfaLockoutMinutes) ||
      this.mfaLockoutMinutes < 1 ||
      this.mfaLockoutMinutes > 1440
    ) {
      throw new Error(
        'La duración del bloqueo MFA no es válida.',
      );
    }

    if (
      !Number.isInteger(dependencies.sessionTtlDays) ||
      dependencies.sessionTtlDays < 1 ||
      dependencies.sessionTtlDays > 365
    ) {
      throw new Error(
        'La duración de la sesión no es válida.',
      );
    }

    if (
      !Number.isInteger(dependencies.refreshTokenTtlDays) ||
      dependencies.refreshTokenTtlDays < 1 ||
      dependencies.refreshTokenTtlDays >
        dependencies.sessionTtlDays ||
      dependencies.refreshTokenTtlDays > 90
    ) {
      throw new Error(
        'La duración del refresh token debe ser positiva y no superar la duración de la sesión.',
      );
    }
  }

  public async execute(
    input: CompleteLoginMfaInput,
  ): Promise<CompleteLoginMfaOutput> {
    const challenge = await this.findPreflightChallenge(
      input.challengeToken,
    );

    /*
     * Recuperamos exclusivamente el método TOTP verificado
     * asociado al usuario del desafío.
     */
    const mfaMethod =
      await this.dependencies.mfaMethods.findVerifiedTotpByUserId(
        challenge.userId,
      );

    if (
      !mfaMethod ||
      mfaMethod.userId !== challenge.userId
    ) {
      throw new InvalidAuthChallengeError(
        'REQUIREMENT_NOT_MET',
      );
    }

    /*
     * OpenBao se consulta fuera de la transacción SQL.
     */
    const secret =
      await this.dependencies.secretProtector.unprotect(
        mfaMethod.secretCiphertext,
      );

    /*
     * La comprobación criptográfica TOTP también ocurre
     * fuera de la transacción.
     *
     * La aceptación definitiva del intervalo se realiza
     * después mediante una actualización SQL condicional.
     */
    const verification =
      this.dependencies.totpService.verifyCode(
        secret,
        input.code,
        Date.now(),
      );

    const correlationId = randomUUID();

    const completed = await this.dependencies.challengeEngine.execute({
      challengeToken: input.challengeToken,
      expectedType: 'LOGIN_MFA',

      requirement: async (lockedChallenge, context) => {
        /*
         * La identidad definitiva procede del desafío bloqueado.
         */
        if (lockedChallenge.userId !== challenge.userId) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * Consultamos el contador global del usuario dentro
         * de la misma transacción que protege el desafío.
         */
        const mfaAttemptState =
          await this.dependencies.mfaAttempts.findStateForUpdate(
            lockedChallenge.userId,
            context,
          );

        /*
         * El bloqueo pertenece al usuario, no al challenge.
         * Crear un desafío nuevo no reinicia ni evita este estado.
         */
        if (mfaAttemptState.isLocked) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * Un código incorrecto incrementa tanto el contador
         * global del usuario como el contador específico
         * del desafío.
         */
        if (
          !verification.accepted ||
          verification.timeStep === null
        ) {
          await this.dependencies.mfaAttempts.registerFailure(
            lockedChallenge.userId,
            this.maxFailedMfaAttempts,
            this.mfaLockoutMinutes,
            context,
          );

          return {
            satisfied: false,
            countsAsFailedAttempt: true,
          };
        }

        /*
         * Revalidamos el estado del usuario dentro de la
         * transacción. No se permite iniciar sesión con
         * cuentas suspendidas o deshabilitadas.
         */
        const user = await this.dependencies.users.findById(
          lockedChallenge.userId,
          context,
        );

        if (
          !user ||
          (user.status !== 'MFA_VERIFIED' && user.status !== 'ACTIVE')
        ) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * Primero reservamos atómicamente el intervalo TOTP.
         * Esta operación debe ocurrir ANTES de activar al usuario,
         * para impedir que un código reutilizado active la cuenta.
         */
        const acceptedStep =
          await this.dependencies.mfaMethods.updateLastAcceptedTotpStep(
            mfaMethod.mfaMethodId,
            lockedChallenge.userId,
            verification.timeStep,
            context,
          );

        if (!acceptedStep) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * Activamos la cuenta únicamente después de confirmar que
         * el intervalo TOTP es válido y no ha sido utilizado.
         * Esta transición comparte la transacción SQL de la sesión.
         */
        if (user.status === 'MFA_VERIFIED') {
          const activated =
            await this.dependencies.userStatus.transitionStatus(
              user.id,
              'MFA_VERIFIED',
              'ACTIVE',
              context,
            );

          if (!activated) {
            return {
              satisfied: false,
              countsAsFailedAttempt: false,
            };
          }

          await this.dependencies.audit.record(
            {
              actorUserId: user.id,
              eventType: 'IDENTITY.USER_ACTIVATED',
              resourceType: 'USER',
              resourceId: user.id,
              result: 'SUCCESS',
              correlationId,
              metadata: {
                previousStatus: 'MFA_VERIFIED',
                resultingStatus: 'ACTIVE',
                activationReason: 'FIRST_SUCCESSFUL_MFA_LOGIN',
              },
            },
            context,
          );
        }

        /*
         * Solo un TOTP válido, no reutilizado y perteneciente
         * a un usuario elegible restablece el contador global.
         *
         * Si algo falla después, la transacción revierte
         * también este restablecimiento.
         */
        await this.dependencies.mfaAttempts.resetAfterSuccess(
          lockedChallenge.userId,
          context,
        );

        /*
         * Los permisos efectivos se consultan en la misma
         * transacción que crea la sesión.
         */
        const authorization =
          await this.dependencies.authorization.findEffectiveAuthorization(
            lockedChallenge.userId,
            context,
          );

        const now = Date.now();

        const sessionId = randomUUID();
        const refreshTokenId = randomUUID();
        const familyId = randomUUID();

        const sessionExpiresAtUtc = new Date(
          now +
            this.dependencies.sessionTtlDays *
              24 * 60 * 60 * 1000,
        );

        const refreshTokenExpiresAtUtc = new Date(
          now +
            this.dependencies.refreshTokenTtlDays *
              24 * 60 * 60 * 1000,
        );

        /*
         * El refresh token original solo se entrega al cliente.
         * En SQL Server se almacena exclusivamente su hash.
         */
        const refreshToken =
          this.dependencies.tokenGenerator.generate();

        const refreshTokenHash =
          this.dependencies.tokenHasher.hash(refreshToken);

        await this.dependencies.sessions.create(
          {
            sessionId,
            userId: lockedChallenge.userId,
            expiresAtUtc: sessionExpiresAtUtc,
          },
          context,
        );

        await this.dependencies.refreshTokens.create(
          {
            refreshTokenId,
            sessionId,
            familyId,
            tokenHash: refreshTokenHash,
            expiresAtUtc: refreshTokenExpiresAtUtc,
          },
          context,
        );

        /*
         * La firma RS256 es una operación local.
         * Si falla, la transacción completa debe revertirse.
         */
        const accessToken =
          await this.dependencies.accessTokenIssuer.issue({
            userId: lockedChallenge.userId,
            sessionId,
            roles: authorization.roles,
            permissions: authorization.permissions,
          });

        await this.dependencies.audit.record(
          {
            actorUserId: lockedChallenge.userId,
            eventType: 'IDENTITY.LOGIN_MFA_COMPLETED',
            resourceType: 'USER_SESSION',
            resourceId: sessionId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              authenticationMethod: 'PASSWORD_AND_TOTP',
              refreshTokenFamilyId: familyId,
            },
          },
          context,
        );

        return {
          satisfied: true,
          value: {
            userId: lockedChallenge.userId,
            sessionId,
            accessToken: accessToken.accessToken,
            accessTokenExpiresAtUtc: accessToken.expiresAtUtc,
            refreshToken,
            refreshTokenExpiresAtUtc,
          },
        };
      },
    });

    return completed.value;
  }

  private async findPreflightChallenge(
    challengeToken: string,
  ): Promise<AuthChallengeRecord> {
    let tokenHash: Buffer;

    try {
      tokenHash = this.dependencies.tokenHasher.hash(
        challengeToken,
      );
    } catch {
      throw new InvalidAuthChallengeError(
        'MALFORMED_TOKEN',
      );
    }

    const challenge =
      await this.dependencies.authChallenges.findByTokenHash(
        tokenHash,
      );

    if (!challenge) {
      throw new InvalidAuthChallengeError('NOT_FOUND');
    }

    if (challenge.isConsumed) {
      throw new InvalidAuthChallengeError('ALREADY_CONSUMED');
    }

    if (challenge.isExpired) {
      throw new InvalidAuthChallengeError('EXPIRED');
    }

    if (
      challenge.failedAttempts >= challenge.maxAttempts
    ) {
      throw new InvalidAuthChallengeError(
        'ATTEMPTS_EXCEEDED',
      );
    }

    if (challenge.challengeType !== 'LOGIN_MFA') {
      throw new InvalidAuthChallengeError('WRONG_TYPE');
    }

    return challenge;
  }
}
