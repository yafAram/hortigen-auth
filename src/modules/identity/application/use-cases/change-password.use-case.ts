import type { UserRepositoryPort } from '../ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../ports/user-credential.repository.port.js';
import type { PasswordHasherPort } from '../ports/password-hasher.port.js';
import type {
  AuthChallengeRepositoryPort,
  AuthChallengeType,
} from '../ports/auth-challenge.repository.port.js';
import type { SessionRevocationRepositoryPort } from '../ports/session-revocation.repository.port.js';

import type {
  OpaqueTokenGenerator,
  TokenHasher,
} from './login.use-case.js';

import type { CompleteAuthChallengeUseCase } from './complete-auth-challenge.use-case.js';

import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';

import { InvalidNewPasswordError } from '../../domain/auth-challenge.errors.js';

export interface ChangePasswordInput {
  /** Token del desafío PASSWORD_CHANGE devuelto por el login. */
  readonly challengeToken: string;
  readonly newPassword: string;
}

/**
 * Siguiente requisito de autenticación.
 *
 * Tras cambiar la contraseña NO se emite JWT: el usuario aún debe
 * inscribir o validar su factor TOTP.
 */
export interface ChangePasswordOutput {
  readonly nextChallenge: {
    readonly challengeId: string;
    readonly challengeType: AuthChallengeType;
    readonly challengeToken: string;
    readonly expiresAtUtc: Date;
  };
}

export interface ChangePasswordDependencies {
  readonly challengeEngine: CompleteAuthChallengeUseCase;
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly passwordHasher: PasswordHasherPort;
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly tokenGenerator: OpaqueTokenGenerator;
  readonly tokenHasher: TokenHasher;
  readonly audit: SecurityAuditPort;
}

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_BYTES = 1024;
const MIN_EMAIL_LOCAL_PART_FOR_CHECK = 4;

/**
 * Cambio obligatorio de contraseña (flujo PASSWORD_CHANGE).
 *
 * En una única transacción:
 *  1. Valida y bloquea el desafío (motor de desafíos).
 *  2. Verifica que la cuenta siga siendo elegible y que el cambio
 *     siga pendiente (MustChangePassword).
 *  3. Aplica la política y rechaza la reutilización de la contraseña actual.
 *  4. Sustituye el hash Argon2id y elimina MustChangePassword.
 *  5. Revoca sesiones y refresh tokens previos (PASSWORD_CHANGE).
 *  6. Emite el siguiente desafío (MFA_ENROLLMENT o LOGIN_MFA).
 *  7. Consume el desafío actual y registra la auditoría.
 *
 * Nota de rendimiento: el hash Argon2id de la nueva contraseña se
 * calcula dentro de la transacción, pero solo después de validar el
 * desafío. Así un cliente sin token válido no puede forzar cálculos
 * Argon2id. El bloqueo afecta únicamente a la fila del usuario y de su
 * desafío, y el endpoint está limitado por rate limiting.
 */
export class ChangePasswordUseCase {
  private static readonly ELIGIBLE_STATUSES: ReadonlySet<string> =
    new Set(['MFA_ENROLLMENT_REQUIRED', 'MFA_VERIFIED', 'ACTIVE']);

  public constructor(
    private readonly dependencies: ChangePasswordDependencies,
  ) {}

  public async execute(
    input: ChangePasswordInput,
  ): Promise<ChangePasswordOutput> {
    // Validación estática: no consume intentos ni toca la base de datos.
    this.validateStaticPolicy(input.newPassword);

    const completed = await this.dependencies.challengeEngine.execute({
      challengeToken: input.challengeToken,
      expectedType: 'PASSWORD_CHANGE',

      requirement: async (challenge, context) => {
        const userId = challenge.userId;

        const user = await this.dependencies.users.findById(
          userId,
          context,
        );

        if (
          !user ||
          !ChangePasswordUseCase.ELIGIBLE_STATUSES.has(user.status)
        ) {
          return { satisfied: false, countsAsFailedAttempt: false };
        }

        const credentials =
          await this.dependencies.credentials.findByUserId(
            userId,
            context,
          );

        if (
          !credentials ||
          credentials.passwordAlgorithm !== 'ARGON2ID' ||
          !credentials.mustChangePassword
        ) {
          return { satisfied: false, countsAsFailedAttempt: false };
        }

        this.validateAgainstAccount(
          input.newPassword,
          user.normalizedEmail,
        );

        const isSamePassword =
          await this.dependencies.passwordHasher.verify(
            credentials.passwordHash,
            input.newPassword,
          );

        if (isSamePassword) {
          throw new InvalidNewPasswordError('PASSWORD_REUSED');
        }

        const newPasswordHash =
          await this.dependencies.passwordHasher.hash(
            input.newPassword,
          );

        const changed =
          await this.dependencies.credentials.changePassword(
            {
              userId,
              expectedPreviousHash: credentials.passwordHash,
              newPasswordHash,
            },
            context,
          );

        if (!changed) {
          // Otra operación modificó la credencial: no se cuenta intento.
          return { satisfied: false, countsAsFailedAttempt: false };
        }

        const revokedSessions =
          await this.dependencies.sessionRevocation.revokeAllForUser(
            userId,
            'PASSWORD_CHANGE',
            context,
          );

        const nextType: AuthChallengeType =
          user.status === 'MFA_ENROLLMENT_REQUIRED'
            ? 'MFA_ENROLLMENT'
            : 'LOGIN_MFA';

        const nextToken = this.dependencies.tokenGenerator.generate();
        const nextTokenHash = this.dependencies.tokenHasher.hash(nextToken);

        const created = await this.dependencies.authChallenges.create(
          {
            userId,
            challengeType: nextType,
            tokenHash: nextTokenHash,
          },
          context,
        );

        await this.dependencies.audit.record(
          {
            actorUserId: userId,
            eventType: 'IDENTITY.PASSWORD_CHANGED',
            resourceType: 'USER',
            resourceId: userId,
            result: 'SUCCESS',
            correlationId: challenge.challengeId,
            metadata: {
              revokedSessions,
              nextChallengeType: nextType,
            },
          },
          context,
        );

        return {
          satisfied: true,
          value: {
            challengeId: created.challengeId,
            challengeType: nextType,
            challengeToken: nextToken,
            expiresAtUtc: created.expiresAtUtc,
          },
        };
      },
    });

    return { nextChallenge: completed.value };
  }

  private validateStaticPolicy(password: unknown): void {
    if (typeof password !== 'string') {
      throw new InvalidNewPasswordError('PASSWORD_TOO_SHORT');
    }

    if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
      throw new InvalidNewPasswordError('PASSWORD_TOO_LONG');
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
      throw new InvalidNewPasswordError('PASSWORD_TOO_SHORT');
    }

    if (password.trim().length === 0) {
      throw new InvalidNewPasswordError('PASSWORD_BLANK');
    }
  }

  private validateAgainstAccount(
    password: string,
    normalizedEmail: string,
  ): void {
    const localPart = normalizedEmail.split('@')[0] ?? '';

    if (
      localPart.length >= MIN_EMAIL_LOCAL_PART_FOR_CHECK &&
      password.toLocaleLowerCase('en-US').includes(localPart)
    ) {
      throw new InvalidNewPasswordError('PASSWORD_CONTAINS_EMAIL');
    }
  }
}
