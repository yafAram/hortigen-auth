
import cors from '@fastify/cors';
import type { FastifyInstance } from 'fastify';

/**
 * Registra la política CORS de HORTIGEN AUTH.
 *
 * Permite exclusivamente los orígenes configurados.
 * Admite solicitudes con credenciales para autenticación Web.
 */
export async function registerCors(
  app: FastifyInstance,
): Promise<void> {
  const allowedOrigins = (
    process.env.CORS_ORIGINS ?? 'http://localhost:5173'
  )
    .split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);

  await app.register(cors, {
    origin: allowedOrigins,

    credentials: true,

    methods: [
      'GET',
      'POST',
      'PUT',
      'PATCH',
      'DELETE',
      'OPTIONS',
    ],

    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'Cache-Control',
    ],

    optionsSuccessStatus: 204,
    preflight: true,
  });
}
