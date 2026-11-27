
import { randomUUID } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';

import type { AppConfig } from '../config/environment.js';

import { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import {
  Rs256JwtTokenVerifier,
  UnavailableTokenVerifier,
} from '../../shared/infrastructure/cryptography/rs256-jwt-token-verifier.js';

import {
  createSecurityGuards,
} from '../../shared/presentation/http/authentication-guard.js';

import {
  registerErrorHandler,
} from '../../shared/presentation/http/error-handler.js';

import {
  registerHealthRoutes,
} from '../../modules/health/presentation/health.routes.js';

export interface DatabaseHealthPort {
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

export interface AppDependencies {
  readonly config: AppConfig;
  readonly database?: DatabaseHealthPort;
}

/**
 * Composition Root.
 *
 * Construye la aplicación y conecta las implementaciones concretas
 * de infraestructura con los componentes de presentación.
 */
export async function createApp(
  dependencies: AppDependencies,
): Promise<FastifyInstance> {
  const { config } = dependencies;

  const database: DatabaseHealthPort =
    dependencies.database ??
    new SqlServerConnection(config.database);

  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: {
        paths: [
          'req.headers.authorization',
          'req.headers.cookie',
          'password',
          'token',
          'refreshToken',
          'secret',
        ],
        censor: '[REDACTED]',
      },
    },

    ajv: {
      customOptions: {
        coerceTypes: false,
        removeAdditional: false,
        useDefaults: false,
        strict: 'log',
      },
    },

    disableRequestLogging: true,
    requestIdHeader: 'x-request-id',
    genReqId: () => randomUUID(),
  });

  registerErrorHandler(app);

  // Inicialización del verificador JWT.
  // Una clave incorrecta impide el arranque.
  // Una clave ausente provoca denegación de acceso en rutas protegidas.
  const tokenVerifier = config.jwt.publicKey.trim().length > 0
    ? await Rs256JwtTokenVerifier.create(config.jwt)
    : new UnavailableTokenVerifier();

  // Decoradores compartidos por los controladores HTTP.
  app.decorateRequest('auth', null);

  app.decorate(
    'security',
    createSecurityGuards(tokenVerifier),
  );

  // Endpoints públicos de supervisión.
  await app.register(async (scope) => {
    await registerHealthRoutes(scope, {
      databaseEnabled: config.database.enabled,
      databasePing: () => database.ping(),
    });
  });

  app.addHook('onClose', async () => {
    await database.close();
  });

  return app;
}
