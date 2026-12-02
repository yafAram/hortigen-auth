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

export interface ChangePasswordPersistenceInput {
  readonly userId: string;
  readonly expectedPreviousHash: string;
  readonly newPasswordHash: string;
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

  /**
   * Sustituye el hash Argon2id, elimina la obligación de cambio
   * de contraseña y actualiza PasswordChangedAtUtc.
   *
   * Solo escribe si el hash almacenado sigue siendo `expectedPreviousHash`
   * (control optimista). Devuelve false si otra operación lo modificó.
   *
   * Debe ejecutarse dentro de una transacción.
   */
  changePassword(
    input: ChangePasswordPersistenceInput,
    context: TransactionContext
  ): Promise<boolean>;
}
