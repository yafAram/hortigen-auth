
import { randomUUID } from 'node:crypto';

import type { UserRepositoryPort } from '../ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../ports/user-credential.repository.port.js';
import type { PasswordHasherPort } from '../ports/password-hasher.port.js';
import type { AuthChallengeRepositoryPort, AuthChallengeType } from '../ports/auth-challenge.repository.port.js';
import type { LoginAttemptRepositoryPort } from '../ports/login-attempt.repository.port.js';

import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';

/**
 * Contrato mínimo para generar tokens.
 *
 * La implementación concreta pertenece a infraestructura.
 */
export interface OpaqueTokenGenerator {
  generate(): string;
}

/**
 * Contrato mínimo para calcular el hash de un token.
 */
export interface TokenHasher {
  hash(token: string): Buffer;
}

export interface LoginInput {
  readonly email: string;
  readonly password: string;
}

export interface LoginOutput {
  readonly challengeId: string;
  readonly challengeType: AuthChallengeType;
  readonly challengeToken: string;
  readonly expiresAtUtc: Date;
}

export interface LoginUseCaseDependencies {
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly passwordHasher: PasswordHasherPort;
  readonly loginAttempts: LoginAttemptRepositoryPort;
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly tokenGenerator: OpaqueTokenGenerator;
  readonly tokenHasher: TokenHasher;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;

  /**
   * Hash Argon2id válido generado previamente.
   * Nunca debe ser una contraseña en texto plano.
   */
  readonly dummyPasswordHash: string;

  readonly maxFailedAttempts: number;
  readonly lockoutMinutes: number;
}

/**
 * Error genérico de autenticación.
 *
 * No revela si el correo existe, si la contraseña
 * es incorrecta o si la cuenta está bloqueada.
 */
export class InvalidLoginError extends Error {
  public constructor() {
    super('No fue posible iniciar sesión con las credenciales proporcionadas.');
    this.name = 'InvalidLoginError';
  }
}

/**
 * Caso de uso de autenticación inicial.
 *
 * No emite JWT. Devuelve un desafío temporal que obliga
 * a completar el siguiente requisito de autenticación.
 */
export class LoginUseCase {
  public constructor(
    private readonly dependencies: LoginUseCaseDependencies,
  ) {
    if (
      dependencies.dummyPasswordHash.trim().length === 0
    ) {
      throw new Error(
        'Se requiere un hash ficticio Argon2id para proteger contra enumeración de cuentas.',
      );
    }

    if (
      !Number.isInteger(dependencies.maxFailedAttempts) ||
      dependencies.maxFailedAttempts < 1 ||
      dependencies.maxFailedAttempts > 100
    ) {
      throw new Error('El límite de intentos de acceso no es válido.');
    }

    if (
      !Number.isInteger(dependencies.lockoutMinutes) ||
      dependencies.lockoutMinutes < 1 ||
      dependencies.lockoutMinutes > 1440
    ) {
      throw new Error('La duración del bloqueo no es válida.');
    }
  }

  public async execute(
    input: LoginInput,
  ): Promise<LoginOutput> {
    this.validateInput(input);

    const normalizedEmail = input.email
      .trim()
      .toLocaleLowerCase('en-US');

    const user = await this.dependencies.users.findByNormalizedEmail(
      normalizedEmail,
    );

    /*
     * Usuario inexistente:
     * se realiza una verificación ficticia para reducir
     * diferencias temporales que faciliten enumeración.
     */
    if (!user) {
      await this.dependencies.passwordHasher.verify(
        this.dependencies.dummyPasswordHash,
        input.password,
      );

      throw new InvalidLoginError();
    }

    const loginState =
      await this.dependencies.loginAttempts.findState(user.id);

    if (!loginState) {
      await this.dependencies.passwordHasher.verify(
        this.dependencies.dummyPasswordHash,
        input.password,
      );

      throw new InvalidLoginError();
    }

    /*
     * Si existe un bloqueo vigente, se realiza igualmente
     * una operación Argon2id antes de responder.
     */
    if (
      loginState.lockoutEndAtUtc !== null &&
      loginState.lockoutEndAtUtc.getTime() > Date.now()
    ) {
      await this.dependencies.passwordHasher.verify(
        this.dependencies.dummyPasswordHash,
        input.password,
      );

      throw new InvalidLoginError();
    }

    const credentials =
      await this.dependencies.credentials.findByUserId(user.id);

    if (
      !credentials ||
      credentials.passwordAlgorithm !== 'ARGON2ID'
    ) {
      await this.dependencies.passwordHasher.verify(
        this.dependencies.dummyPasswordHash,
        input.password,
      );

      throw new InvalidLoginError();
    }

    const passwordIsValid =
      await this.dependencies.passwordHasher.verify(
        credentials.passwordHash,
        input.password,
      );

    if (!passwordIsValid) {
      await this.registerFailedAttempt(user.id);
      throw new InvalidLoginError();
    }

    /*
     * Las cuentas suspendidas o deshabilitadas no pueden
     * continuar, aunque la contraseña sea correcta.
     */
    if (
      user.status !== 'MFA_ENROLLMENT_REQUIRED' &&
      user.status !== 'MFA_VERIFIED' &&
      user.status !== 'ACTIVE'
    ) {
      throw new InvalidLoginError();
    }

    const challengeType = this.resolveChallengeType(
      credentials.mustChangePassword,
      user.status,
    );

    return this.issueChallenge(
      user.id,
      challengeType,
    );
  }

  private async registerFailedAttempt(
    userId: string,
  ): Promise<void> {
    const correlationId = randomUUID();

    await this.dependencies.unitOfWork.execute(
      async (context) => {
        await this.dependencies.loginAttempts.recordFailure(
          userId,
          this.dependencies.maxFailedAttempts,
          this.dependencies.lockoutMinutes,
          context,
        );

        await this.dependencies.audit.record(
          {
            actorUserId: userId,
            eventType: 'IDENTITY.LOGIN_FAILED',
            resourceType: 'USER',
            resourceId: userId,
            result: 'FAILURE',
            correlationId,
          },
          context,
        );
      },
    );
  }

  private async issueChallenge(
    userId: string,
    challengeType: AuthChallengeType,
  ): Promise<LoginOutput> {
    /*
     * El token se genera y se calcula su hash antes
     * de abrir la transacción SQL.
     */
    const challengeToken =
      this.dependencies.tokenGenerator.generate();

    const tokenHash =
      this.dependencies.tokenHasher.hash(challengeToken);

    const correlationId = randomUUID();

    const result = await this.dependencies.unitOfWork.execute(
      async (context) => {
        /*
         * El restablecimiento de intentos y la emisión
         * del desafío se confirman juntos.
         *
         * Si el usuario fue bloqueado concurrentemente,
         * no se emite ningún desafío.
         */
        const loginWasRegistered =
          await this.dependencies.loginAttempts.recordSuccess(
            userId,
            context,
          );

        if (!loginWasRegistered) {
          throw new InvalidLoginError();
        }

        const challenge =
          await this.dependencies.authChallenges.create(
            {
              userId,
              challengeType,
              tokenHash,
            },
            context,
          );

        await this.dependencies.audit.record(
          {
            actorUserId: userId,
            eventType: 'IDENTITY.LOGIN_CHALLENGE_ISSUED',
            resourceType: 'AUTH_CHALLENGE',
            resourceId: challenge.challengeId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              challengeType,
            },
          },
          context,
        );

        return challenge;
      },
    );

    return {
      challengeId: result.challengeId,
      challengeType,
      challengeToken,
      expiresAtUtc: result.expiresAtUtc,
    };
  }

  private resolveChallengeType(
    mustChangePassword: boolean,
    status: string,
  ): AuthChallengeType {
    if (mustChangePassword) {
      return 'PASSWORD_CHANGE';
    }

    if (status === 'MFA_ENROLLMENT_REQUIRED') {
      return 'MFA_ENROLLMENT';
    }

    if (
      status === 'MFA_VERIFIED' ||
      status === 'ACTIVE'
    ) {
      return 'LOGIN_MFA';
    }

    throw new InvalidLoginError();
  }

  private validateInput(input: LoginInput): void {
    if (
      typeof input.email !== 'string' ||
      input.email.trim().length === 0 ||
      input.email.length > 320
    ) {
      throw new InvalidLoginError();
    }

    if (
      typeof input.password !== 'string' ||
      input.password.length === 0 ||
      Buffer.byteLength(input.password, 'utf8') > 1024
    ) {
      throw new InvalidLoginError();
    }
  }
}
