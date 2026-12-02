
/**
 * Error HTTP controlado.
 *
 * Permite devolver respuestas seguras sin exponer
 * detalles internos de la aplicación.
 */
export class HttpError extends Error {
  public constructor(
    public readonly statusCode: number,
    public readonly publicMessage: string,
    public readonly publicError: string,
  ) {
    super(publicMessage);
    this.name = 'HttpError';
  }

  /**
   * Error genérico para solicitudes sin autenticación.
   */
  public static unauthorized(): HttpError {
    return new HttpError(
      401,
      'Se requiere autenticación válida.',
      'Unauthorized',
    );
  }

  /**
   * Error genérico para credenciales incorrectas,
   * cuentas bloqueadas o cuentas no elegibles.
   *
   * No revela si el correo existe.
   */
  public static invalidCredentials(): HttpError {
    return new HttpError(
      401,
      'Correo o contraseña no válidos.',
      'Unauthorized',
    );
  }

  /**
   * Error para usuarios autenticados sin permisos.
   */
  public static forbidden(): HttpError {
    return new HttpError(
      403,
      'No tienes permisos para realizar esta operación.',
      'Forbidden',
    );
  }

  /**
   * Error de validación de entrada.
   */
  public static badRequest(): HttpError {
    return new HttpError(
      400,
      'La información enviada no es válida.',
      'Bad Request',
    );
  }

  /**
   * Error por conflicto de recursos.
   */
  public static conflict(): HttpError {
    return new HttpError(
      409,
      'El recurso entra en conflicto con un registro existente.',
      'Conflict',
    );
  }

  /**
   * Error por indisponibilidad de infraestructura.
   */
  public static serviceUnavailable(): HttpError {
    return new HttpError(
      503,
      'El servicio de autenticación no está disponible.',
      'Service Unavailable',
    );
  }
}
