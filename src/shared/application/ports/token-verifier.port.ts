export interface AuthenticatedPrincipal {
  readonly subject: string;
  readonly sessionId: string;
  readonly tokenId: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

export interface TokenVerifierPort {
  verify(token: string): Promise<AuthenticatedPrincipal>;
}