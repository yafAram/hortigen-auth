import { randomUUID } from 'node:crypto';

import {
  importPKCS8,
  SignJWT,
  type CryptoKey,
} from 'jose';

import type {
  AccessTokenIssuerPort,
  IssueAccessTokenInput,
  IssuedAccessToken,
} from '../../application/ports/access-token-issuer.port.js';

export interface JwtIssuerConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly privateKey: string;
  readonly accessTokenTtlSeconds: number;
}

export class Rs256JwtTokenIssuer implements AccessTokenIssuerPort {
  private constructor(
    private readonly privateKey: CryptoKey,
    private readonly issuer: string,
    private readonly audience: string,
    private readonly accessTokenTtlSeconds: number,
  ) {}

  public static async create(
    config: JwtIssuerConfig,
  ): Promise<Rs256JwtTokenIssuer> {
    if (
      config.issuer.trim().length === 0 ||
      config.audience.trim().length === 0 ||
      config.privateKey.trim().length === 0
    ) {
      throw new Error(
        'La configuración JWT requiere issuer, audience y clave privada.',
      );
    }

    if (
      !Number.isInteger(config.accessTokenTtlSeconds) ||
      config.accessTokenTtlSeconds < 60 ||
      config.accessTokenTtlSeconds > 900
    ) {
      throw new Error(
        'La duración del access token debe estar entre 60 y 900 segundos.',
      );
    }

    const privateKey = await importPKCS8(
      config.privateKey,
      'RS256',
    );

    return new Rs256JwtTokenIssuer(
      privateKey,
      config.issuer,
      config.audience,
      config.accessTokenTtlSeconds,
    );
  }

  public async issue(
    input: IssueAccessTokenInput,
  ): Promise<IssuedAccessToken> {
    this.validateInput(input);

    const issuedAt = Math.floor(Date.now() / 1000);
    const expiresAt = issuedAt + this.accessTokenTtlSeconds;

    const accessToken = await new SignJWT({
      sid: input.sessionId,
      roles: [...new Set(input.roles)],
      permissions: [...new Set(input.permissions)],
    })
      .setProtectedHeader({
        alg: 'RS256',
        typ: 'JWT',
      })
      .setIssuer(this.issuer)
      .setAudience(this.audience)
      .setSubject(input.userId)
      .setIssuedAt(issuedAt)
      .setExpirationTime(expiresAt)
      .setJti(randomUUID())
      .sign(this.privateKey);

    return {
      accessToken,
      expiresAtUtc: new Date(expiresAt * 1000),
    };
  }

  private validateInput(input: IssueAccessTokenInput): void {
    if (
      input.userId.trim().length === 0 ||
      input.sessionId.trim().length === 0
    ) {
      throw new Error(
        'El usuario y la sesión son obligatorios para emitir un JWT.',
      );
    }

    if (
      !Array.isArray(input.roles) ||
      !Array.isArray(input.permissions) ||
      input.roles.some(
        (value) =>
          typeof value !== 'string' ||
          value.trim().length === 0 ||
          value.length > 128,
      ) ||
      input.permissions.some(
        (value) =>
          typeof value !== 'string' ||
          value.trim().length === 0 ||
          value.length > 128,
      )
    ) {
      throw new Error(
        'Los roles o permisos proporcionados no son válidos.',
      );
    }
  }
}