import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

/**
 * Algoritmos admitidos por la estructura actual de SQL Server.
 */
export type PasswordAlgorithm =
  | 'ARGON2ID'
  | 'PBKDF2'
  | 'BCRYPT';

/**
 * Información persistida de las credenciales de un usuario.
 * Nunca contiene contraseñas en texto plano.
 */
export interface UserCredentialRecord {
  readonly userId: string;
  readonly passwordHash: string;
  readonly passwordAlgorithm: PasswordAlgorithm;
  readonly mustChangePassword: boolean;
}

/**
 * Puerto de persistencia de credenciales del módulo Identity.
 */
export interface UserCredentialRepositoryPort {
  findByUserId(
    userId: string,
    context?: TransactionContext
  ): Promise<UserCredentialRecord | null>;

  save(
    credentials: UserCredentialRecord,
    context?: TransactionContext
  ): Promise<void>;
}
