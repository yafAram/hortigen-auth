
import type { FastifyInstance } from 'fastify';
import { HttpError } from './http-error.js';

/**
 * Determina el estado HTTP sin confiar en propiedades arbitrarias
 * para exponer mensajes internos.
 */
function getHttpStatusCode(error: unknown): number {
  if (error instanceof HttpError) {
    return error.statusCode;
  }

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

function getSafeErrorResponse(
  error: unknown,
  statusCode: number,
): {
  error: string;
  message: string;
} {
  if (error instanceof HttpError) {
    return {
      error: error.publicError,
      message: error.publicMessage,
    };
  }

  if (statusCode === 400) {
    return {
      error: 'Bad Request',
      message: 'La solicitud no es válida.',
    };
  }

  if (statusCode === 404) {
    return {
      error: 'Not Found',
      message: 'El recurso solicitado no existe.',
    };
  }

  if (statusCode === 413) {
    return {
      error: 'Payload Too Large',
      message: 'El contenido de la solicitud es demasiado grande.',
    };
  }

  return {
    error: 'Internal Server Error',
    message: 'Ocurrió un error interno.',
  };
}

/**
 * Centraliza el tratamiento de errores HTTP.
 */
export function registerErrorHandler(
  app: FastifyInstance,
): void {
  app.setErrorHandler((error, request, reply) => {
    const statusCode = getHttpStatusCode(error);

    if (statusCode >= 500) {
      request.log.error(
        {
          err: error,
          requestId: request.id,
        },
        'Error interno no controlado',
      );
    } else {
      request.log.warn(
        {
          statusCode,
          requestId: request.id,
        },
        'Solicitud rechazada',
      );
    }

    const response = getSafeErrorResponse(error, statusCode);

    return reply.code(statusCode).send({
      ...response,
      statusCode,
      requestId: request.id,
    });
  });
}
