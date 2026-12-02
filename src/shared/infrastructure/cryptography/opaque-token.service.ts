
import { randomBytes } from 'node:crypto';

/**
 * Genera tokens opacos criptográficamente seguros.
 *
 * El token no contiene información del usuario ni del desafío.
 * Su seguridad depende de la aleatoriedad criptográfica.
 */
export class OpaqueTokenService {
  private static readonly TOKEN_BYTES = 32;

  /**
   * Genera un token de 256 bits en formato Base64URL.
   *
   * El resultado tiene 43 caracteres y es adecuado
   * para transportarse en JSON y HTTPS.
   */
  public generate(): string {
    return randomBytes(
      OpaqueTokenService.TOKEN_BYTES,
    ).toString('base64url');
  }
}
