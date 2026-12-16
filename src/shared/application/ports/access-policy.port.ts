import type { TransactionContext } from './transaction-context.port.js';

export interface ActorAccess {
  readonly userId: string;
  readonly isRoot: boolean;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

/** Autorización efectiva leída de la base (no solo del JWT) y alcance jerárquico. */
export interface AccessPolicyPort {
  requireActor(actorUserId: string, permission: string, context: TransactionContext): Promise<ActorAccess>;
  assertInScope(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void>;
}
