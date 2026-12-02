
/**
 * Resultado de verificar un código TOTP.
 *
 * El intervalo identificado deberá persistirse de forma atómica
 * para impedir que el mismo código se acepte más de una vez.
 */
export interface TotpVerificationResult {
  readonly accepted: boolean;
  readonly timeStep: number | null;
}

/**
 * Puerto de aplicación para operaciones TOTP.
 *
 * No conoce SQL Server, Fastify ni proveedores externos.
 */
export interface TotpServicePort {
  /**
   * Genera un secreto criptográficamente aleatorio en Base32.
   */
  generateSecret(): string;

  /**
   * Genera un código TOTP para una marca de tiempo Unix.
   *
   * @param secret Secreto Base32.
   * @param timestampMs Marca de tiempo en milisegundos.
   */
  generateCode(
    secret: string,
    timestampMs: number,
  ): string;

  /**
   * Verifica un código dentro de la ventana temporal permitida.
   *
   * Devuelve el intervalo coincidente para que la capa de
   * aplicación pueda aplicar la protección contra replay.
   */
  verifyCode(
    secret: string,
    code: string,
    timestampMs: number,
  ): TotpVerificationResult;
}
