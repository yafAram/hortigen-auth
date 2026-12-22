import { randomUUID } from 'node:crypto';

import type { SecurityAuditEntry, SecurityAuditPort } from './ports/security-audit.port.js';
import type { TransactionContext } from './ports/transaction-context.port.js';

export function auditSuccess(
  audit: SecurityAuditPort,
  entry: Omit<SecurityAuditEntry, 'result' | 'correlationId'>,
  context: TransactionContext,
): Promise<void> {
  return audit.record({ ...entry, result: 'SUCCESS', correlationId: randomUUID() }, context);
}
