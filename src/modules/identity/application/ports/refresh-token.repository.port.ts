
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export interface CreateRefreshTokenInput {
  readonly refreshTokenId: string;
  readonly sessionId: string;
  readonly familyId: string;
  readonly tokenHash: Buffer;
  readonly expiresAtUtc: Date;
}

export interface RotateRefreshTokenInput {
  readonly currentTokenHash: Buffer;
  readonly replacement: CreateRefreshTokenInput;
}

export type RefreshTokenRotationResult =
  | { readonly status: 'ROTATED' }
  | { readonly status: 'INVALID' }
  | { readonly status: 'REUSE_DETECTED' };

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
