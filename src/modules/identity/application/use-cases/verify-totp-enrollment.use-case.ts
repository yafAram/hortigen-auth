
import { randomUUID } from 'node:crypto';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
} from '../ports/auth-challenge.repository.port.js';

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
  UserStatusRepositoryPort,
} from '../ports/user-status.repository.port.js';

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

import {
  MfaEnrollmentNotAllowedError,
} from '../../domain/mfa.errors.js';

export interface VerifyTotpEnrollmentInput {
  readonly challengeToken: string;
  readonly code: string;
}

export interface VerifyTotpEnrollmentOutput {
  readonly mfaMethodId: string;
  readonly status: 'MFA_VERIFIED';
}

export interface VerifyTotpEnrollmentDependencies {
  readonly mfaMethods: MfaMethodRepositoryPort;
  readonly authChallenges: AuthChallengeRepositoryPort;
  readonly secretProtector: MfaSecretProtectorPort;
  readonly totpService: TotpServicePort;
  readonly userStatus: UserStatusRepositoryPort;
  readonly tokenHasher: TokenHasher;
  readonly challengeEngine: CompleteAuthChallengeUseCase;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

/**
 * Verifica y confirma el primer método TOTP.
 *
 * Flujo:
 * 1. Valida preliminarmente el desafío.
 * 2. Recupera el método pendiente.
 * 3. Descifra el secreto fuera de SQL.
 * 4. Verifica el código TOTP.
 * 5. Bloquea y vuelve a validar el desafío.
 * 6. Confirma el método MFA.
 * 7. Cambia el estado del usuario.
 * 8. Registra auditoría.
 * 9. Consume el desafío.
 *
 * Las operaciones definitivas se confirman en una transacción.
 */
export class VerifyTotpEnrollmentUseCase {
  public constructor(
    private readonly dependencies: VerifyTotpEnrollmentDependencies,
  ) {}

  public async execute(
    input: VerifyTotpEnrollmentInput,
  ): Promise<VerifyTotpEnrollmentOutput> {
    const challenge = await this.findPreflightChallenge(
      input.challengeToken,
    );

    /*
     * La recuperación del secreto pendiente ocurre antes
     * de abrir una transacción SQL.
     */
    const pending =
      await this.dependencies.mfaMethods.findPendingByUserId(
        challenge.userId,
      );

    if (
      !pending ||
      pending.userId !== challenge.userId
    ) {
      throw new InvalidAuthChallengeError('REQUIREMENT_NOT_MET');
    }

    /*
     * OpenBao nunca se consulta dentro de la transacción SQL.
     */
    const secret =
      await this.dependencies.secretProtector.unprotect(
        pending.secretCiphertext,
      );

    const verification =
      this.dependencies.totpService.verifyCode(
        secret,
        input.code,
        Date.now(),
      );

    const correlationId = randomUUID();

    /*
     * La validación definitiva y el consumo del desafío
     * se realizan bajo el mismo bloqueo transaccional.
     */
    const completed = await this.dependencies.challengeEngine.execute({
      challengeToken: input.challengeToken,
      expectedType: 'MFA_ENROLLMENT',

      requirement: async (lockedChallenge, context) => {
        if (lockedChallenge.userId !== challenge.userId) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * Un código incorrecto sí consume un intento.
         * El motor registra el intento y su auditoría.
         */
        if (
          !verification.accepted ||
          verification.timeStep === null
        ) {
          return {
            satisfied: false,
            countsAsFailedAttempt: true,
          };
        }

        /*
         * SQL impide confirmar métodos vencidos,
         * ya confirmados o con un intervalo TOTP repetido.
         *
         * Si falla esta operación, no se cuenta como
         * un código incorrecto.
         */
        const confirmed =
          await this.dependencies.mfaMethods.confirmPending(
            {
              mfaMethodId: pending.mfaMethodId,
              userId: lockedChallenge.userId,
              timeStep: verification.timeStep,
            },
            context,
          );

        if (!confirmed) {
          return {
            satisfied: false,
            countsAsFailedAttempt: false,
          };
        }

        /*
         * La transición de estado debe ocurrir en la misma
         * transacción que confirma el método TOTP.
         */
        const transitioned =
          await this.dependencies.userStatus.transitionStatus(
            lockedChallenge.userId,
            'MFA_ENROLLMENT_REQUIRED',
            'MFA_VERIFIED',
            context,
          );

        if (!transitioned) {
          /*
           * Se lanza una excepción para provocar rollback.
           * No debemos conservar un método confirmado si
           * el estado del usuario no pudo actualizarse.
           */
          throw new MfaEnrollmentNotAllowedError();
        }

        await this.dependencies.audit.record(
          {
            actorUserId: lockedChallenge.userId,
            eventType: 'IDENTITY.MFA_ENROLLMENT_VERIFIED',
            resourceType: 'MFA_METHOD',
            resourceId: pending.mfaMethodId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              methodType: 'TOTP',
              resultingStatus: 'MFA_VERIFIED',
            },
          },
          context,
        );

        return {
          satisfied: true,
          value: {
            mfaMethodId: pending.mfaMethodId,
            status: 'MFA_VERIFIED' as const,
          },
        };
      },
    });

    /*
     * El motor ya consumió el desafío y confirmó la auditoría.
     */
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
}
