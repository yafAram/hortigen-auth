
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

/**
 * Construye respuestas públicas sin revelar información interna.
 */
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

  switch (statusCode) {
    case 400:
      return {
        error: 'Bad Request',
        message: 'La solicitud no es válida.',
      };

    case 404:
      return {
        error: 'Not Found',
        message: 'El recurso solicitado no existe.',
      };

    case 413:
      return {
        error: 'Payload Too Large',
        message: 'El contenido de la solicitud es demasiado grande.',
      };

    case 429:
      return {
        error: 'Too Many Requests',
        message: 'Demasiadas solicitudes. Inténtalo más tarde.',
      };

    default:
      return {
        error: 'Internal Server Error',
        message: 'Ocurrió un error interno.',
      };
  }
}

/**
 * Registra el manejador centralizado de errores HTTP.
 *
 * Responsabilidades:
 * - Determinar el estado HTTP.
 * - Evitar filtrar información interna.
 * - Registrar errores en los logs.
 * - Mantener un contrato de respuesta uniforme.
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

    const response = getSafeErrorResponse(
      error,
      statusCode,
    );

    return reply.code(statusCode).send({
      ...response,
      statusCode,
      requestId: request.id,
    });
  });
}
