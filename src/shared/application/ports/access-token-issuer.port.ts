export interface IssueAccessTokenInput {
  readonly userId: string;
  readonly sessionId: string;
  readonly roles: readonly string[];
  readonly permissions: readonly string[];
}

export interface IssuedAccessToken {
  readonly accessToken: string;
  readonly expiresAtUtc: Date;
}

export interface AccessTokenIssuerPort {
  issue(input: IssueAccessTokenInput): Promise<IssuedAccessToken>;
}