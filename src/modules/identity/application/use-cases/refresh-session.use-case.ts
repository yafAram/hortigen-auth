
import { randomUUID } from 'node:crypto';

import type {
  RefreshTokenRepositoryPort,
} from '../ports/refresh-token.repository.port.js';

import type {
  UserAuthorizationRepositoryPort,
} from '../ports/user-authorization.repository.port.js';

import type {
  UnitOfWorkPort,
} from '../../../../shared/application/ports/unit-of-work.port.js';

import type {
  AccessTokenIssuerPort,
} from '../../../../shared/application/ports/access-token-issuer.port.js';

import type {
  SecurityAuditPort,
} from '../../../../shared/application/ports/security-audit.port.js';

import type {
  OpaqueTokenGenerator,
  TokenHasher,
} from './login.use-case.js';

/**
 * Entrada del caso de uso.
 */
export interface RefreshSessionInput {
  readonly refreshToken: string;
}

/**
 * Resultado de una renovación correcta.
 */
export interface RefreshSessionOutput {
  readonly userId: string;
  readonly sessionId: string;
  readonly accessToken: string;
  readonly accessTokenExpiresAtUtc: Date;
  readonly refreshToken: string;
  readonly refreshTokenExpiresAtUtc: Date;
}

/**
 * Dependencias del caso de uso.
 */
export interface RefreshSessionDependencies {
  readonly refreshTokens: RefreshTokenRepositoryPort;
  readonly authorization: UserAuthorizationRepositoryPort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly accessTokenIssuer: AccessTokenIssuerPort;
  readonly tokenGenerator: OpaqueTokenGenerator;
  readonly tokenHasher: TokenHasher;
  readonly audit: SecurityAuditPort;
  readonly refreshTokenTtlDays: number;
}

/**
 * Error genérico para tokens de renovación inválidos.
 *
 * No revela si el token no existe, expiró, fue revocado
 * o se detectó una reutilización.
 */
export class InvalidRefreshTokenError extends Error {
  public constructor() {
    super('El refresh token no es válido o ha expirado.');
    this.name = 'InvalidRefreshTokenError';
  }
}

/**
 * Renueva una sesión mediante rotación de refresh token.
 *
 * Garantías:
 * - El cliente no proporciona userId ni sessionId.
 * - Se almacena únicamente el hash del refresh token.
 * - La rotación se ejecuta dentro de una transacción.
 * - Los permisos se consultan nuevamente desde SQL.
 * - El nuevo JWT se emite con la sesión original.
 * - La reutilización revoca la familia y la sesión.
 */
export class RefreshSessionUseCase {
  public constructor(
    private readonly dependencies: RefreshSessionDependencies,
  ) {
    if (
      !Number.isInteger(dependencies.refreshTokenTtlDays) ||
      dependencies.refreshTokenTtlDays < 1 ||
      dependencies.refreshTokenTtlDays > 90
    ) {
      throw new Error(
        'La duración del refresh token no es válida.',
      );
    }
  }

  public async execute(
    input: RefreshSessionInput,
  ): Promise<RefreshSessionOutput> {
    if (
      typeof input.refreshToken !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(input.refreshToken)
    ) {
      throw new InvalidRefreshTokenError();
    }

    const currentTokenHash =
      this.dependencies.tokenHasher.hash(
        input.refreshToken,
      );

    const replacementToken =
      this.dependencies.tokenGenerator.generate();

    const replacementHash =
      this.dependencies.tokenHasher.hash(
        replacementToken,
      );

    const replacementExpiresAtUtc = new Date(
      Date.now() +
      this.dependencies.refreshTokenTtlDays *
      24 * 60 * 60 * 1000,
    );

    const correlationId = randomUUID();

    const result = await this.dependencies.unitOfWork.execute(
      async (context) => {
        const rotation =
          await this.dependencies.refreshTokens.rotate(
            {
              currentTokenHash,
              replacement: {
                refreshTokenId: randomUUID(),
                tokenHash: replacementHash,
                expiresAtUtc: replacementExpiresAtUtc,
              },
            },
            context,
          );

        if (rotation.status === 'INVALID') {
          return {
            status: 'INVALID' as const,
          };
        }

        /*
         * La reutilización debe confirmarse en SQL:
         * la transacción contiene la revocación de la familia
         * y de la sesión.
         */
        if (rotation.status === 'REUSE_DETECTED') {
          await this.dependencies.audit.record(
            {
              actorUserId: rotation.userId,
              eventType:
                'IDENTITY.REFRESH_TOKEN_REUSE_DETECTED',
              resourceType: 'USER_SESSION',
              resourceId: rotation.sessionId,
              result: 'DENIED',
              correlationId,
              metadata: {
                refreshTokenFamilyId: rotation.familyId,
              },
            },
            context,
          );

          return {
            status: 'REUSE_DETECTED' as const,
          };
        }

        /*
         * Los permisos se consultan nuevamente.
         * No confiamos en los permisos del JWT anterior.
         */
        const authorization =
          await this.dependencies.authorization
            .findEffectiveAuthorization(
              rotation.userId,
              context,
            );

        const accessToken =
          await this.dependencies.accessTokenIssuer.issue({
            userId: rotation.userId,
            sessionId: rotation.sessionId,
            roles: authorization.roles,
            permissions: authorization.permissions,
          });

        await this.dependencies.audit.record(
          {
            actorUserId: rotation.userId,
            eventType: 'IDENTITY.SESSION_REFRESHED',
            resourceType: 'USER_SESSION',
            resourceId: rotation.sessionId,
            result: 'SUCCESS',
            correlationId,
            metadata: {
              refreshTokenFamilyId: rotation.familyId,
            },
          },
          context,
        );

        return {
          status: 'ROTATED' as const,
          userId: rotation.userId,
          sessionId: rotation.sessionId,
          accessToken: accessToken.accessToken,
          accessTokenExpiresAtUtc: accessToken.expiresAtUtc,
          refreshToken: replacementToken,
          refreshTokenExpiresAtUtc:
            rotation.refreshTokenExpiresAtUtc,
        };
      },
    );

    if (result.status !== 'ROTATED') {
      throw new InvalidRefreshTokenError();
    }

    return result;
  }
}
