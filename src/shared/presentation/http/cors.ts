import type { FastifyInstance } from 'fastify';

const ALLOWED_METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
const ALLOWED_HEADERS = 'Authorization, Content-Type, X-Request-Id';
const PREFLIGHT_MAX_AGE_SECONDS = '600';

export type CorsHeaders = Readonly<Record<string, string>>;

/**
 * Decide qué cabeceras CORS corresponden a un origen. Función pura.
 *
 * - Lista vacía: CORS desactivado (solo mismo origen).
 * - Origen en la lista: se refleja y se permiten credenciales (cookie de refresco).
 * - "*" (solo fuera de producción): cualquier origen, sin credenciales.
 */
export function resolveCorsHeaders(
  origin: string | undefined,
  allowedOrigins: readonly string[],
  isPreflight: boolean,
): CorsHeaders | null {
  if (!origin) {
    return null;
  }

  const wildcard = allowedOrigins.includes('*');

  if (!wildcard && !allowedOrigins.includes(origin)) {
    return null;
  }

  const headers: Record<string, string> = {
    'Access-Control-Allow-Origin': wildcard ? '*' : origin,
    Vary: 'Origin',
  };

  if (!wildcard) {
    headers['Access-Control-Allow-Credentials'] = 'true';
  }

  if (isPreflight) {
    headers['Access-Control-Allow-Methods'] = ALLOWED_METHODS;
    headers['Access-Control-Allow-Headers'] = ALLOWED_HEADERS;
    headers['Access-Control-Max-Age'] = PREFLIGHT_MAX_AGE_SECONDS;
  }

  return headers;
}

export function registerCors(
  app: FastifyInstance,
  allowedOrigins: readonly string[],
  nodeEnv: string,
): void {
  if (allowedOrigins.length === 0) {
    return;
  }

  if (nodeEnv === 'production' && allowedOrigins.includes('*')) {
    throw new Error('WEB_ALLOWED_ORIGINS no admite "*" en producción.');
  }

  app.addHook('onRequest', async (request, reply) => {
    const origin = request.headers.origin;
    const isPreflight =
      request.method === 'OPTIONS' &&
      typeof request.headers['access-control-request-method'] === 'string';

    const headers = resolveCorsHeaders(
      typeof origin === 'string' ? origin : undefined,
      allowedOrigins,
      isPreflight,
    );

    if (headers) {
      reply.headers({ ...headers });
    }

    if (isPreflight) {
      // Origen no permitido: sin cabeceras CORS, el navegador bloquea la petición.
      return reply.code(headers ? 204 : 403).send();
    }

    return undefined;
  });
}
