import type { TransactionContext } from './transaction-context.port.js';

export interface ActorAccess {
  readonly userId: string;
  readonly isRoot: boolean;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

export type AccessScope =
  | { readonly kind: 'GLOBAL' }
  | { readonly kind: 'HIERARCHY'; readonly actorUserId: string }
  | { readonly kind: 'HIERARCHY_OR_SAME_AREA'; readonly actorUserId: string };

/** Autorización efectiva leída de la base (no solo del JWT) y alcance jerárquico / de lectura. */
export interface AccessPolicyPort {
  requireActor(actorUserId: string, permission: string, context: TransactionContext): Promise<ActorAccess>;
  /** Alcance de gestión/escritura: ROOT_ADMIN o descendientes en access.UserHierarchy. */
  assertInScope(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void>;
  /** Alcance de lectura/consulta: desacoplado de gestión para permitir visibilidad entre miembros del área. */
  resolveReadScope(actor: ActorAccess): AccessScope;
  assertCanRead(actor: ActorAccess, targetUserId: string, context: TransactionContext): Promise<void>;
}