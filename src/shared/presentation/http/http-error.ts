
/**
 * Error HTTP controlado.
 *
 * Permite devolver respuestas seguras sin exponer errores internos.
 */
export class HttpError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly publicMessage: string,
    public readonly publicError: string,
  ) {
    super(publicMessage);
    this.name = 'HttpError';
  }

  static unauthorized(): HttpError {
    return new HttpError(
      401,
      'Se requiere autenticación válida.',
      'Unauthorized',
    );
  }

  static forbidden(): HttpError {
    return new HttpError(
      403,
      'No tienes permisos para realizar esta operación.',
      'Forbidden',
    );
  }

  static serviceUnavailable(): HttpError {
    return new HttpError(
      503,
      'El servicio de autenticación no está disponible.',
      'Service Unavailable',
    );
  }


static badRequest(): HttpError {
  return new HttpError(
    400,
    'La información enviada no es válida.',
    'Bad Request',
  );
}

static conflict(): HttpError {
  return new HttpError(
    409,
    'El recurso entra en conflicto con un registro existente.',
    'Conflict',
  );
}

}
