import argon2 from 'argon2'
import type { PasswordHasherPort } from '../../application/ports/password-hasher.port.js';

/** Adaptador Argon2id. El formato PHC almacena algoritmo, parámetros y salt. */
export class Argon2PasswordHasher implements PasswordHasherPort {
  private readonly options: argon2.Options & { type: number } = {
    type: argon2.argon2id,
    memoryCost: 19_456,
    timeCost: 2,
    parallelism: 1,
    hashLength: 32
  };

  public hash(plainText: string): Promise<string> {
    return argon2.hash(plainText, this.options);
  }

  public async verify(passwordHash: string, plainText: string): Promise<boolean> {
    try {
      return await argon2.verify(passwordHash, plainText);
    } catch {
      // Un hash malformado nunca debe convertirse en un bypass de autenticación.
      return false;
    }
  }

  public needsRehash(passwordHash: string): boolean {
    try {
      return argon2.needsRehash(passwordHash, this.options);
    } catch {
      return true;
    }
  }
}
