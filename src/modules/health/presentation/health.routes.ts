import type { FastifyInstance } from 'fastify';

export interface HealthDependencies {
  readonly databaseEnabled: boolean;
  readonly databasePing: () => Promise<boolean>;
}

const liveResponseSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['status', 'service'],
  properties: {
    status: { type: 'string', const: 'ok' },
    service: { type: 'string' }
  }
} as const;

const readyResponseSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['status', 'dependencies'],
  properties: {
    status: { type: 'string', enum: ['ready', 'not_ready'] },
    dependencies: {
      type: 'object',
      additionalProperties: false,
      required: ['database'],
      properties: {
        database: { type: 'string', enum: ['connected', 'disabled', 'unavailable'] }
      }
    }
  }
} as const;

/**
 * Rutas operativas. No contienen lógica de negocio de identidad.
 */
export async function registerHealthRoutes(
  app: FastifyInstance,
  dependencies: HealthDependencies
): Promise<void> {
  app.get('/health/live', {
    schema: { response: { 200: liveResponseSchema } }
  }, async () => ({
    status: 'ok' as const,
    service: 'hortigen-auth'
  }));

  app.get('/health/ready', {
    schema: {
      response: {
        200: readyResponseSchema,
        503: readyResponseSchema
      }
    }
  }, async (_request, reply) => {
    if (!dependencies.databaseEnabled) {
      return reply.code(200).send({
        status: 'ready' as const,
        dependencies: { database: 'disabled' as const }
      });
    }

    const connected = await dependencies.databasePing();
    if (!connected) {
      return reply.code(503).send({
        status: 'not_ready' as const,
        dependencies: { database: 'unavailable' as const }
      });
    }

    return reply.code(200).send({
      status: 'ready' as const,
      dependencies: { database: 'connected' as const }
    });
  });
}
