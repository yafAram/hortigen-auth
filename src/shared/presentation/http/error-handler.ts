import type { FastifyInstance } from 'fastify';


/**
 * Valida si el error es un error HTTP y devuelve el código de estado correspondiente.
 * Si no es un error HTTP, devuelve 500 (Internal Server Error).
 */
function getHttpStatusCode(error: unknown): number {
  if (
    typeof error === 'object' &&
    error !== null &&
    'statusCode' in error &&
    typeof error.statusCode === 'number' &&
    error.statusCode >= 400 &&
    error.statusCode < 500
  ) {
    return error.statusCode;
  }

  return 500;
}

/**
 * Centraliza la respuesta HTTP de errores inesperados.
 * No expone mensajes internos ni trazas al consumidor.
 */
export function registerErrorHandler(app: FastifyInstance): void {
  app.setErrorHandler((error, request, reply) => {
    const statusCode = getHttpStatusCode(error);

    if (statusCode >= 500) {
      request.log.error({ err: error, requestId: request.id }, 'Error interno no controlado');
    } else {
      request.log.warn({ err: error, requestId: request.id }, 'Solicitud rechazada');
    }

    return reply.code(statusCode).send({
      error: statusCode >= 500 ? 'Internal Server Error' : 'Bad Request',
      message: statusCode >= 500 ? 'Ocurrió un error interno.' : 'La solicitud no es válida.',
      statusCode,
      requestId: request.id,
    });
  });
}
