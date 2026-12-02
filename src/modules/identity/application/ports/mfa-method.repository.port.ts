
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

export interface ConfirmPendingMfaMethodInput {
  readonly mfaMethodId: string;
  readonly userId: string;
  readonly timeStep: number;
}

/**
 * Puerto de persistencia de métodos MFA.
 */
export interface MfaMethodRepositoryPort {
  createPending(
    input: CreatePendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<void>;

  /**
   * Recupera una inscripción pendiente vigente.
   *
   * Puede consultarse fuera de una transacción para
   * no mantener SQL abierto durante el descifrado.
   */
  findPendingByUserId(
    userId: string,
    context?: TransactionContext,
  ): Promise<PendingMfaMethod | null>;

  /**
   * Confirma atómicamente una inscripción pendiente.
   *
   * Impide confirmar un método vencido o aceptar
   * un intervalo TOTP ya utilizado.
   */
  confirmPending(
    input: ConfirmPendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<boolean>;
}
