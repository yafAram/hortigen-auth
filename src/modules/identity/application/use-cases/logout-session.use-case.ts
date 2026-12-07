
import { randomUUID } from 'node:crypto';

import type {
  SessionRevocationRepositoryPort,
} from '../ports/session-revocation.repository.port.js';

import type {
  UnitOfWorkPort,
} from '../../../../shared/application/ports/unit-of-work.port.js';

import type {
  SecurityAuditPort,
} from '../../../../shared/application/ports/security-audit.port.js';

export interface LogoutSessionInput {
  readonly userId: string;
  readonly sessionId: string;
}

export interface LogoutSessionDependencies {
  readonly sessionRevocation: SessionRevocationRepositoryPort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly audit: SecurityAuditPort;
}

const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Error para una identidad de sesión inválida.
 */
export class InvalidSessionIdentityError extends Error {
  public constructor() {
    super('La identidad de la sesión no es válida.');
    this.name = 'InvalidSessionIdentityError';
  }
}

/**
 * Cierra la sesión autenticada actual.
 *
 * El userId y sessionId deben proceder del principal
 * autenticado, nunca de datos proporcionados por el cliente.
 *
 * La revocación y la auditoría comparten una transacción.
 */
export class LogoutSessionUseCase {
  public constructor(
    private readonly dependencies: LogoutSessionDependencies,
  ) {}

  public async execute(
    input: LogoutSessionInput,
  ): Promise<void> {
    if (
      !UUID_PATTERN.test(input.userId) ||
      !UUID_PATTERN.test(input.sessionId)
    ) {
      throw new InvalidSessionIdentityError();
    }

    const correlationId = randomUUID();

    await this.dependencies.unitOfWork.execute(
      async (context) => {
        const revoked =
          await this.dependencies.sessionRevocation
            .revokeSession(
              input.sessionId,
              input.userId,
              'LOGOUT',
              context,
            );

        await this.dependencies.audit.record(
          {
            actorUserId: input.userId,
            eventType: 'IDENTITY.SESSION_LOGOUT',
            resourceType: 'USER_SESSION',
            resourceId: input.sessionId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              revocationApplied: revoked,
              reason: 'LOGOUT',
            },
          },
          context,
        );
      },
    );
  }
}
