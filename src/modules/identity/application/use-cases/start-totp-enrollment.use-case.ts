
import { randomUUID } from 'node:crypto';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
} from '../ports/auth-challenge.repository.port.js';

import type {
  UserRepositoryPort,
} from '../ports/user.repository.port.js';

import type {
  MfaMethodRepositoryPort,
} from '../ports/mfa-method.repository.port.js';

import type {
  MfaSecretProtectorPort,
} from '../ports/mfa-secret-protector.port.js';

import type {
  TotpServicePort,
} from '../ports/totp-service.port.js';

import type {
  TokenHasher,
} from './login.use-case.js';

import type {
  CompleteAuthChallengeUseCase,
} from './complete-auth-challenge.use-case.js';

import type {
  UnitOfWorkPort,
} from '../../../../shared/application/ports/unit-of-work.port.js';

import type {
  SecurityAuditPort,
} from '../../../../shared/application/ports/security-audit.port.js';

import {
  InvalidAuthChallengeError,
} from '../../domain/auth-challenge.errors.js';

const MFA_ISSUER = 'HORTIGEN';

/**
 * Duración máxima nominal del desafío.
 *
 * La expiración real del desafío se valida en SQL Server.
 * El cliente debe conservar también el expiresAtUtc recibido
 * en la respuesta del login.
 */
const ENROLLMENT_TTL_SECONDS = 300;

export interface StartTotpEnrollmentInput {
  readonly challengeToken: string;
}

export interface StartTotpEnrollmentOutput {
  readonly mfaMethodId: string;
  readonly secret: string;
  readonly provisioningUri: string;
  readonly expiresInSeconds: number;
}

export interface StartTotpEnrollmentDependencies {
  readonly users: UserRepositoryPort;
  readonly mfaMethods: MfaMethodRepositoryPort;
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly secretProtector: MfaSecretProtectorPort;
  readonly totpService: TotpServicePort;
  readonly tokenHasher: TokenHasher;
  readonly challengeEngine: CompleteAuthChallengeUseCase;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

/**
 * Inicia la inscripción TOTP utilizando un desafío temporal.
 *
 * El cliente no proporciona userId.
 * La identidad se obtiene exclusivamente del desafío.
 *
 * OpenBao se utiliza fuera de la transacción SQL.
 * El desafío permanece activo hasta confirmar el primer TOTP.
 */
export class StartTotpEnrollmentUseCase {
  public constructor(
    private readonly dependencies: StartTotpEnrollmentDependencies,
  ) {}

  public async execute(
    input: StartTotpEnrollmentInput,
  ): Promise<StartTotpEnrollmentOutput> {
    const challenge = await this.findPreflightChallenge(
      input.challengeToken,
    );

    /*
     * Validación preliminar del usuario.
     *
     * Evita solicitar operaciones criptográficas a OpenBao
     * cuando el usuario ya no es elegible.
     */
    const initialUser = await this.dependencies.users.findById(
      challenge.userId,
    );

    if (
      !initialUser ||
      initialUser.status !== 'MFA_ENROLLMENT_REQUIRED'
    ) {
      throw new InvalidAuthChallengeError('REQUIREMENT_NOT_MET');
    }

    /*
     * Generación y cifrado fuera de la transacción SQL.
     */
    const secret = this.dependencies.totpService.generateSecret();

    const ciphertext =
      await this.dependencies.secretProtector.protect(secret);

    const versionMatch = /^vault:(v\d+):/.exec(ciphertext);
    const encryptionKeyVersion = versionMatch?.[1];

    if (!encryptionKeyVersion) {
      throw new Error(
        'OpenBao devolvió un ciphertext con versión inválida.',
      );
    }

    const mfaMethodId = randomUUID();
    const correlationId = randomUUID();

    /*
     * Validación definitiva dentro del motor de desafíos.
     *
     * El motor bloquea el desafío, vuelve a validar su estado
     * y ejecuta el requisito dentro de la transacción.
     *
     * consumeOnSuccess=false:
     * el desafío debe permanecer disponible para verificar TOTP.
     */
    const completed = await this.dependencies.challengeEngine.execute({
      challengeToken: input.challengeToken,
      expectedType: 'MFA_ENROLLMENT',
      consumeOnSuccess: false,

      requirement: async (lockedChallenge, context) => {
        if (lockedChallenge.userId !== challenge.userId) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        const currentUser =
          await this.dependencies.users.findById(
            lockedChallenge.userId,
            context,
          );

        if (
          !currentUser ||
          currentUser.status !== 'MFA_ENROLLMENT_REQUIRED'
        ) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        await this.dependencies.mfaMethods.createPending(
          {
            mfaMethodId,
            userId: currentUser.id,
            secretCiphertext: ciphertext,
            encryptionKeyVersion,
          },
          context,
        );

        await this.dependencies.audit.record(
          {
            actorUserId: currentUser.id,
            eventType: 'IDENTITY.MFA_ENROLLMENT_STARTED',
            resourceType: 'MFA_METHOD',
            resourceId: mfaMethodId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              methodType: 'TOTP',
              expiresInSeconds: ENROLLMENT_TTL_SECONDS,
            },
          },
          context,
        );

        return {
          satisfied: true,
          value: {
            mfaMethodId,
            email: currentUser.email,
          },
        };
      },
    });

    return {
      mfaMethodId: completed.value.mfaMethodId,
      secret,
      provisioningUri: this.createProvisioningUri(
        completed.value.email,
        secret,
      ),
      expiresInSeconds: ENROLLMENT_TTL_SECONDS,
    };
  }

  /**
   * Consulta preliminar sin bloqueo.
   *
   * Esta consulta nunca constituye autorización definitiva.
   * El CompleteAuthChallengeUseCase vuelve a validar el desafío
   * bajo bloqueo transaccional.
   */
  private async findPreflightChallenge(
    challengeToken: string,
  ): Promise<AuthChallengeRecord> {
    let tokenHash: Buffer;

    try {
      tokenHash = this.dependencies.tokenHasher.hash(
        challengeToken,
      );
    } catch {
      throw new InvalidAuthChallengeError('MALFORMED_TOKEN');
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

    if (challenge.failedAttempts >= challenge.maxAttempts) {
      throw new InvalidAuthChallengeError('ATTEMPTS_EXCEEDED');
    }

    if (challenge.challengeType !== 'MFA_ENROLLMENT') {
      throw new InvalidAuthChallengeError('WRONG_TYPE');
    }

    return challenge;
  }

  /**
   * Construye una URI compatible con aplicaciones autenticadoras.
   */
  private createProvisioningUri(
    email: string,
    secret: string,
  ): string {
    const accountLabel = `${MFA_ISSUER}:${email}`;

    const parameters = new URLSearchParams({
      secret,
      issuer: MFA_ISSUER,
      algorithm: 'SHA1',
      digits: '6',
      period: '30',
    });

    return (
      `otpauth://totp/${encodeURIComponent(accountLabel)}` +
      `?${parameters.toString()}`
    );
  }
}
