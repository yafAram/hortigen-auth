
import { randomUUID } from 'node:crypto';

import type { UserRepositoryPort } from '../ports/user.repository.port.js';
import type { MfaMethodRepositoryPort } from '../ports/mfa-method.repository.port.js';
import type { MfaSecretProtectorPort } from '../ports/mfa-secret-protector.port.js';
import type { TotpServicePort } from '../ports/totp-service.port.js';

import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';
import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';

import { MfaEnrollmentNotAllowedError } from '../../domain/mfa.errors.js';

const MFA_ISSUER = 'HORTIGEN';
const ENROLLMENT_TTL_SECONDS = 600;

export interface StartTotpEnrollmentInput {
  readonly userId: string;
}

export interface StartTotpEnrollmentOutput {
  readonly mfaMethodId: string;
  readonly secret: string;
  readonly provisioningUri: string;
  readonly expiresInSeconds: number;
}

/**
 * Dependencias del caso de uso.
 *
 * Todas las dependencias son puertos de aplicación.
 */
export interface StartTotpEnrollmentDependencies {
  readonly users: UserRepositoryPort;
  readonly mfaMethods: MfaMethodRepositoryPort;
  readonly secretProtector: MfaSecretProtectorPort;
  readonly totpService: TotpServicePort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

/**
 * Inicia la inscripción de un usuario mediante TOTP.
 *
 * Flujo:
 * 1. Comprueba la elegibilidad del usuario.
 * 2. Genera un secreto aleatorio.
 * 3. Protege el secreto con OpenBao.
 * 4. Persiste el ciphertext en una transacción.
 * 5. Registra el evento de auditoría.
 * 6. Devuelve los datos de aprovisionamiento al usuario.
 *
 * El usuario todavía no queda activo.
 */
export class StartTotpEnrollmentUseCase {
  public constructor(
    private readonly dependencies: StartTotpEnrollmentDependencies,
  ) {}

  public async execute(
    input: StartTotpEnrollmentInput,
  ): Promise<StartTotpEnrollmentOutput> {

    /*
     * Primera comprobación para evitar llamadas innecesarias
     * al proveedor criptográfico.
     */
    const initialUser = await this.dependencies.users.findById(
      input.userId,
    );

    if (
      !initialUser ||
      initialUser.status !== 'MFA_ENROLLMENT_REQUIRED'
    ) {
      throw new MfaEnrollmentNotAllowedError();
    }

    /*
     * La generación y el cifrado se realizan fuera de la
     * transacción SQL.
     */
    const secret = this.dependencies.totpService.generateSecret();

    const ciphertext =
      await this.dependencies.secretProtector.protect(secret);

    const versionMatch = /^vault:(v\d+):/.exec(ciphertext);

    if (!versionMatch) {
      throw new Error(
        'OpenBao devolvió un ciphertext con versión inválida.',
      );
    }

    const encryptionKeyVersion = versionMatch[1]!;

    const mfaMethodId = randomUUID();
    const correlationId = randomUUID();

    /*
     * Segunda comprobación dentro de la transacción:
     * evita continuar si el estado cambió durante el cifrado.
     */
    await this.dependencies.unitOfWork.execute(
      async (context) => {

        const currentUser =
          await this.dependencies.users.findById(
            input.userId,
            context,
          );

        if (
          !currentUser ||
          currentUser.status !== 'MFA_ENROLLMENT_REQUIRED'
        ) {
          throw new MfaEnrollmentNotAllowedError();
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
      },
    );

    return {
      mfaMethodId,
      secret,
      provisioningUri: this.createProvisioningUri(
        initialUser.email,
        secret,
      ),
      expiresInSeconds: ENROLLMENT_TTL_SECONDS,
    };
  }

  /**
   * Construye la URI estándar otpauth para aplicaciones
   * autenticadoras compatibles con TOTP.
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
