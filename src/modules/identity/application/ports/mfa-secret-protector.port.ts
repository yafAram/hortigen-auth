
/**
 * Puerto responsable de proteger los secretos utilizados
 * por los mecanismos de autenticación multifactor.
 *
 * La capa de aplicación no conoce el proveedor criptográfico.
 * La implementación concreta pertenece a infraestructura.
 */
export interface MfaSecretProtectorPort {
  /**
   * Cifra un secreto MFA y devuelve su representación protegida.
   *
   * @param plaintext Secreto original en texto plano.
   */
  protect(plaintext: string): Promise<string>;

  /**
   * Recupera el secreto original a partir de su representación cifrada.
   *
   * @param ciphertext Valor cifrado previamente por el proveedor.
   */
  unprotect(ciphertext: string): Promise<string>;
}
