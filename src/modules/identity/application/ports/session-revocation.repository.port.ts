import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Motivos admitidos por CK_UserSessions_RevokeReason.
 */
export type SessionRevokeReason =
  | 'LOGOUT'
  | 'PASSWORD_CHANGE'
  | 'ADMIN_ACTION'
  | 'SECURITY_EVENT'
  | 'EXPIRED'
  | 'REFRESH_REUSE'
  | 'MFA_RESET';

/**
 * Revocación masiva de sesiones de un usuario.
 *
 * Etapa 1: solo lo necesario para el cambio de contraseña.
 * La Etapa 5 (módulo `sessions`) ampliará este contrato.
 */
export interface SessionRevocationRepositoryPort {
  /**
   * Revoca todas las sesiones activas del usuario y los refresh tokens
   * asociados. Devuelve el número de sesiones revocadas.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  revokeAllForUser(
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<number>;
}
