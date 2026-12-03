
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
 * Método TOTP que ya fue confirmado por el usuario.
 */
export interface VerifiedMfaMethod {
  readonly mfaMethodId: string;
  readonly userId: string;
  readonly secretCiphertext: string;
  readonly encryptionKeyVersion: string;
}

/**
 * Datos necesarios para confirmar una inscripción TOTP.
 */
export interface ConfirmPendingMfaMethodInput {
  readonly mfaMethodId: string;
  readonly userId: string;
  readonly timeStep: number;
}

export interface MfaMethodRepositoryPort {
  createPending(
    input: CreatePendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<void>;

  findPendingByUserId(
    userId: string,
    context?: TransactionContext,
  ): Promise<PendingMfaMethod | null>;

  confirmPending(
    input: ConfirmPendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<boolean>;

  /**
   * Recupera el método TOTP principal y verificado.
   * El ciphertext se descifra fuera de la transacción SQL.
   */
  findVerifiedTotpByUserId(
    userId: string,
  ): Promise<VerifiedMfaMethod | null>;

  /**
   * Registra el intervalo TOTP aceptado.
   * Solo permite avanzar; nunca aceptar el mismo intervalo
   * ni uno anterior.
   */
  updateLastAcceptedTotpStep(
    mfaMethodId: string,
    userId: string,
    timeStep: number,
    context: TransactionContext,
  ): Promise<boolean>;
}
