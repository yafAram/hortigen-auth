/**
 * Representa el contexto de una transacción.
 *
 * Es una abstracción independiente del motor de base de datos.
 * La implementación concreta vive en infraestructura.
 */
export interface TransactionContext {
  readonly transactionId: string;
}