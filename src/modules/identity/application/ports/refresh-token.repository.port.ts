
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Datos necesarios para crear un refresh token.
 */
export interface CreateRefreshTokenInput {
  readonly refreshTokenId: string;
  readonly sessionId: string;
  readonly familyId: string;
  readonly tokenHash: Buffer;
  readonly expiresAtUtc: Date;
}

/**
 * Datos necesarios para rotar un refresh token.
 *
 * La sesión y la familia se recuperan del token original
 * dentro de la transacción SQL. Nunca se aceptan del cliente.
 */
export interface RotateRefreshTokenInput {
  readonly currentTokenHash: Buffer;
  readonly replacement: {
    readonly refreshTokenId: string;
    readonly tokenHash: Buffer;
    readonly expiresAtUtc: Date;
  };
}

/**
 * Resultado de la rotación.
 *
 * En ROTATED se devuelven los datos necesarios para emitir
 * un nuevo JWT sin confiar en información del cliente.
 */
export type RefreshTokenRotationResult =
  | {
      readonly status: 'ROTATED';
      readonly userId: string;
      readonly sessionId: string;
      readonly familyId: string;
      readonly sessionExpiresAtUtc: Date;
      readonly refreshTokenExpiresAtUtc: Date;
    }
  | {
      readonly status: 'INVALID';
    }
  | {
      readonly status: 'REUSE_DETECTED';
      readonly userId: string;
      readonly sessionId: string;
      readonly familyId: string;
    };

/**
 * Contrato de persistencia de refresh tokens.
 *
 * Los tokens originales nunca se almacenan en SQL Server.
 * Únicamente se conserva su hash SHA-256.
 */
export interface RefreshTokenRepositoryPort {
  create(
    input: CreateRefreshTokenInput,
    context: TransactionContext,
  ): Promise<void>;

  rotate(
    input: RotateRefreshTokenInput,
    context: TransactionContext,
  ): Promise<RefreshTokenRotationResult>;
}
