
import { randomUUID } from 'node:crypto';

import type { MfaMethodRepositoryPort } from '../ports/mfa-method.repository.port.js';
import type { MfaSecretProtectorPort } from '../ports/mfa-secret-protector.port.js';
import type { TotpServicePort } from '../ports/totp-service.port.js';
import type { UserStatusRepositoryPort } from '../ports/user-status.repository.port.js';

import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';

import {
  InvalidTotpCodeError,
  MfaEnrollmentExpiredError,
  MfaEnrollmentNotAllowedError,
} from '../../domain/mfa.errors.js';

export interface VerifyTotpEnrollmentInput {
  readonly userId: string;
  readonly code: string;
}

export interface VerifyTotpEnrollmentOutput {
  readonly mfaMethodId: string;
  readonly status: 'MFA_VERIFIED';
}

export interface VerifyTotpEnrollmentDependencies {
  readonly mfaMethods: MfaMethodRepositoryPort;
  readonly secretProtector: MfaSecretProtectorPort;
  readonly totpService: TotpServicePort;
  readonly userStatus: UserStatusRepositoryPort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

/**
 * Verifica y confirma el primer método TOTP del usuario.
 *
 * OpenBao se consulta fuera de la transacción SQL.
 * La confirmación MFA, el cambio de estado y la auditoría
 * se ejecutan dentro de una sola transacción.
 */
export class VerifyTotpEnrollmentUseCase {
  public constructor(
    private readonly dependencies: VerifyTotpEnrollmentDependencies,
  ) {}

  public async execute(
    input: VerifyTotpEnrollmentInput,
  ): Promise<VerifyTotpEnrollmentOutput> {
    const pending =
      await this.dependencies.mfaMethods.findPendingByUserId(
        input.userId,
      );

    if (!pending || pending.userId !== input.userId) {
      throw new MfaEnrollmentExpiredError();
    }

    /*
     * No se mantiene una transacción SQL abierta
     * mientras se solicita el descifrado a OpenBao.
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

    if (
      !verification.accepted ||
      verification.timeStep === null
    ) {
      throw new InvalidTotpCodeError();
    }

    const correlationId = randomUUID();

    await this.dependencies.unitOfWork.execute(
      async (context) => {
        const confirmed =
          await this.dependencies.mfaMethods.confirmPending(
            {
              mfaMethodId: pending.mfaMethodId,
              userId: input.userId,
              timeStep: verification.timeStep!,
            },
            context,
          );

        if (!confirmed) {
          throw new MfaEnrollmentExpiredError();
        }

        const transitioned =
          await this.dependencies.userStatus.transitionStatus(
            input.userId,
            'MFA_ENROLLMENT_REQUIRED',
            'MFA_VERIFIED',
            context,
          );

        if (!transitioned) {
          throw new MfaEnrollmentNotAllowedError();
        }

        await this.dependencies.audit.record(
          {
            actorUserId: input.userId,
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
      },
    );

    return {
      mfaMethodId: pending.mfaMethodId,
      status: 'MFA_VERIFIED',
    };
  }
}
