
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Datos necesarios para crear una sesión autenticada.
 */
export interface CreateUserSessionInput {
  readonly sessionId: string;
  readonly userId: string;
  readonly expiresAtUtc: Date;
  readonly ipAddress?: Buffer | null;
  readonly userAgent?: string | null;
  readonly deviceLabel?: string | null;
}

/**
 * Puerto de persistencia de sesiones.
 *
 * La capa de aplicación depende de esta abstracción,
 * nunca directamente de SQL Server.
 */
export interface UserSessionRepositoryPort {
  /**
   * Registra una sesión dentro de la transacción actual.
   */
  create(
    input: CreateUserSessionInput,
    context: TransactionContext,
  ): Promise<void>;

  /**
   * Comprueba que la sesión pertenece al usuario,
   * no está revocada y todavía no ha expirado.
   */
  isActive(
    sessionId: string,
    userId: string,
  ): Promise<boolean>;
}
