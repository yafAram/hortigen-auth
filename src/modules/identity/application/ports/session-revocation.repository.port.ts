
import type {
  TransactionContext,
} from '../../../../shared/application/ports/transaction-context.port.js';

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
 * Puerto de persistencia para revocar sesiones.
 *
 * Todas las operaciones deben ejecutarse dentro de
 * una transacción proporcionada por UnitOfWork.
 */
export interface SessionRevocationRepositoryPort {
  /**
   * Revoca todas las sesiones activas de un usuario
   * y sus refresh tokens asociados.
   *
   * Se utiliza, por ejemplo, al cambiar una contraseña.
   */
  revokeAllForUser(
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<number>;

  /**
   * Revoca una sesión específica y todos sus refresh tokens.
   *
   * La combinación sessionId/userId evita que una sesión
   * pueda revocarse usando una identidad distinta.
   *
   * Devuelve true cuando la sesión fue revocada.
   */
  revokeSession(
    sessionId: string,
    userId: string,
    reason: SessionRevokeReason,
    context: TransactionContext,
  ): Promise<boolean>;
}
