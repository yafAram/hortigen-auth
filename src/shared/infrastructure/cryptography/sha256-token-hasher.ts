
import { createHash } from 'node:crypto';

/**
 * Calcula el hash SHA-256 de un token opaco.
 *
 * Se devuelve un Buffer de exactamente 32 bytes,
 * compatible con VARBINARY(32) / BINARY(32) de SQL Server.
 */
export class Sha256TokenHasher {
  public hash(token: string): Buffer {
    if (
      typeof token !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(token)
    ) {
      throw new Error('El formato del token no es válido.');
    }

    return createHash('sha256')
      .update(token, 'utf8')
      .digest();
  }
}
