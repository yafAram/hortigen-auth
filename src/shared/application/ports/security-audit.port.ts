
import type { TransactionContext } from './transaction-context.port.js';

export interface SecurityAuditEntry {
  readonly actorUserId: string;
  readonly eventType: string;
  readonly resourceType: string;
  readonly resourceId: string;
  readonly result: 'SUCCESS' | 'FAILURE' | 'DENIED';
  readonly correlationId: string;
  readonly metadata?: Readonly<Record<string, string | number | boolean | null>>;
}

/**
 * Puerto de auditoría de eventos de seguridad.
 */
export interface SecurityAuditPort {
  record(
    entry: SecurityAuditEntry,
    context: TransactionContext,
  ): Promise<void>;
}
