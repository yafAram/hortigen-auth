
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Autoridad efectiva de un usuario en el momento de la consulta.
 */
export interface UserAuthorization {
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

/**
 * Puerto para consultar la autorización efectiva.
 *
 * La aplicación no conoce SQL Server ni sus tablas.
 */
export interface UserAuthorizationRepositoryPort {
  findEffectiveAuthorization(
    userId: string,
    context: TransactionContext,
  ): Promise<UserAuthorization>;
}
