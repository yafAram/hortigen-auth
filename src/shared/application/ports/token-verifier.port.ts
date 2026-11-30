
/**
 * Identidad autenticada obtenida exclusivamente de un JWT validado.
 */
export interface AuthenticatedPrincipal {
  readonly subject: string;
  readonly tokenId: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

/**
 * Puerto de verificación de tokens.
 *
 * La capa HTTP depende de este contrato y no de jose directamente.
 */
export interface TokenVerifierPort {
  verify(token: string): Promise<AuthenticatedPrincipal>;
}
