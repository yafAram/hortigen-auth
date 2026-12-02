
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

export interface CreatePendingMfaMethodInput {
  readonly mfaMethodId: string;
  readonly userId: string;
  readonly secretCiphertext: string;
  readonly encryptionKeyVersion: string;
}

export interface PendingMfaMethod {
  readonly mfaMethodId: string;
  readonly userId: string;
  readonly secretCiphertext: string;
  readonly encryptionKeyVersion: string;
  readonly createdAtUtc: Date;
}

/**
 * Puerto de persistencia de métodos MFA.
 *
 * La aplicación trabaja con contratos y no conoce SQL Server.
 */
export interface MfaMethodRepositoryPort {
  /**
   * Crea una inscripción TOTP pendiente.
   *
   * Debe impedir inscripciones simultáneas y evitar
   * que se cree un método duplicado para el usuario.
   */
  createPending(
    input: CreatePendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<void>;

  /**
   * Recupera una inscripción pendiente que no haya vencido.
   */
  findPendingByUserId(
    userId: string,
    context: TransactionContext,
  ): Promise<PendingMfaMethod | null>;
}
