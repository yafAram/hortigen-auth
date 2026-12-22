
import {
  errors as joseErrors,
  importSPKI,
  jwtVerify,
  type CryptoKey,
} from 'jose';

import type {
  AuthenticatedPrincipal,
  TokenVerifierPort,
} from '../../application/ports/token-verifier.port.js';

export interface JwtVerificationConfig {
  readonly issuer: string;
  readonly audience: string;
  readonly publicKey: string;
}

/**
 * Error que representa un token inválido o con claims incorrectos.
 */
export class TokenVerificationError extends Error {
  constructor(message = 'El token no es válido.') {
    super(message);
    this.name = 'TokenVerificationError';
  }
}

/**
 * Se utiliza cuando todavía no se ha configurado la clave pública.
 * El sistema falla de forma cerrada: no acepta solicitudes protegidas.
 */
export class TokenVerificationUnavailableError extends Error {
  constructor() {
    super('La verificación de tokens no está configurada.');
    this.name = 'TokenVerificationUnavailableError';
  }
}

/**
 * Valida identificadores obligatorios del JWT.
 */
function readRequiredIdentifier(
  value: unknown,
  claimName: string,
): string {
  if (
    typeof value !== 'string' ||
    value.trim().length === 0 ||
    value.length > 128
  ) {
    throw new TokenVerificationError(
      `El claim ${claimName} no tiene un formato válido.`,
    );
  }

  return value;
}

/**
 * Valida y normaliza los claims que contienen arreglos de cadenas.
 */
function readStringArray(
  value: unknown,
  claimName: string,
): readonly string[] {
  if (value === undefined) {
    return [];
  }

  if (
    !Array.isArray(value) ||
    !value.every(
      (item: unknown) =>
        typeof item === 'string' &&
        item.trim().length > 0 &&
        item.length <= 128,
    )
  ) {
    throw new TokenVerificationError(
      `El claim ${claimName} no tiene un formato válido.`,
    );
  }

  return [...new Set(value as string[])];
}

/**
 * Adaptador criptográfico de JWT.
 *
 * Responsabilidades:
 * - Importar una clave pública SPKI.
 * - Aceptar exclusivamente RS256.
 * - Verificar firma, issuer y audience.
 * - Validar claims obligatorios.
 * - Validar el identificador de sesión (sid).
 * - Construir un principal autenticado.
 */
export class Rs256JwtTokenVerifier implements TokenVerifierPort {
  private constructor(
    private readonly publicKey: CryptoKey,
    private readonly issuer: string,
    private readonly audience: string,
  ) {}

  static async create(
    config: JwtVerificationConfig,
  ): Promise<Rs256JwtTokenVerifier> {
    if (
      config.publicKey.trim().length === 0 ||
      config.issuer.trim().length === 0 ||
      config.audience.trim().length === 0
    ) {
      throw new Error(
        'La configuración JWT requiere clave pública, issuer y audience.',
      );
    }

    const publicKey = await importSPKI(
      config.publicKey,
      'RS256',
    );

    return new Rs256JwtTokenVerifier(
      publicKey,
      config.issuer,
      config.audience,
    );
  }

  async verify(token: string): Promise<AuthenticatedPrincipal> {
    try {
      const { payload, protectedHeader } = await jwtVerify(
        token,
        this.publicKey,
        {
          algorithms: ['RS256'],
          issuer: this.issuer,
          audience: this.audience,
          requiredClaims: [
            'sub',
            'sid',
            'iat',
            'exp',
            'jti',
          ],
        },
      );

      if (protectedHeader.alg !== 'RS256') {
        throw new TokenVerificationError();
      }

      const subject = readRequiredIdentifier(
        payload.sub,
        'sub',
      );

      const sessionId = readRequiredIdentifier(
        payload.sid,
        'sid',
      );

      const tokenId = readRequiredIdentifier(
        payload.jti,
        'jti',
      );

      if (
        typeof payload.iat !== 'number' ||
        !Number.isSafeInteger(payload.iat) ||
        typeof payload.exp !== 'number' ||
        !Number.isSafeInteger(payload.exp) ||
        payload.exp <= payload.iat
      ) {
        throw new TokenVerificationError(
          'Los claims temporales del token no son válidos.',
        );
      }

      const now = Math.floor(Date.now() / 1000);

      // Se toleran hasta 60 segundos de diferencia de reloj.
      if (payload.iat > now + 60) {
        throw new TokenVerificationError(
          'El token tiene una fecha de emisión futura.',
        );
      }

      return {
        subject,
        sessionId,
        tokenId,
        roles: readStringArray(payload.roles, 'roles'),
        permissions: readStringArray(
          payload.permissions,
          'permissions',
        ),
      };
    } catch (error: unknown) {
      if (
        error instanceof TokenVerificationError ||
        error instanceof joseErrors.JOSEError
      ) {
        throw new TokenVerificationError();
      }

      throw error;
    }
  }
}

/**
 * Adaptador fail-closed utilizado mientras no se configura JWT.
 */
export class UnavailableTokenVerifier implements TokenVerifierPort {
  async verify(): Promise<AuthenticatedPrincipal> {
    throw new TokenVerificationUnavailableError();
  }
}
