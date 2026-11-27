/** Puerto de salida para hash y verificación de contraseñas. */
export interface PasswordHasherPort {
  hash(plainText: string): Promise<string>;
  verify(passwordHash: string, plainText: string): Promise<boolean>;
  needsRehash(passwordHash: string): boolean;
}
