
import { randomUUID } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';

import Fastify, {
  LogController,
  type FastifyInstance,
} from 'fastify';

import type { AppConfig } from '../config/environment.js';
import type { IdentityHttpDependencies } from './create-identity-http-dependencies.js';

import { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import {
  Rs256JwtTokenVerifier,
  UnavailableTokenVerifier,
} from '../../shared/infrastructure/cryptography/rs256-jwt-token-verifier.js';

import { createSecurityGuards } from '../../shared/presentation/http/authentication-guard.js';
import { registerErrorHandler } from '../../shared/presentation/http/error-handler.js';

import { registerHealthRoutes } from '../../modules/health/presentation/health.routes.js';
import { registerIdentityRoutes } from '../../modules/identity/presentation/http/identity.routes.js';

export interface DatabaseHealthPort {
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

export interface AppDependencies {
  readonly config: AppConfig;
  readonly database?: DatabaseHealthPort;
  readonly identity?: IdentityHttpDependencies;
}

export async function createApp(
  dependencies: AppDependencies,
): Promise<FastifyInstance> {
  const { config } = dependencies;

  const database: DatabaseHealthPort =
    dependencies.database ??
    new SqlServerConnection(config.database);

  const app = Fastify({
    bodyLimit: 16 * 1024,

    logger: {
      level: config.logLevel,
      redact: {
        paths: [
          'req.headers.authorization',
          'req.headers.cookie',
          'req.body.password',
          'req.body.temporaryPassword',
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

    logController: new LogController({
      disableRequestLogging: true,
    }),

    requestIdHeader: 'x-request-id',
    genReqId: () => randomUUID(),
  });

  app.addHook('onClose', async () => {
    await database.close();
  });

  try {
    registerErrorHandler(app);

    const tokenVerifier =
      config.jwt.publicKey.trim().length > 0
        ? await Rs256JwtTokenVerifier.create(config.jwt)
        : new UnavailableTokenVerifier();

    app.decorateRequest('auth', null);

    app.decorate(
      'security',
      createSecurityGuards(tokenVerifier),
    );

    await app.register(async (scope) => {
      await registerHealthRoutes(scope, {
        databaseEnabled: config.database.enabled,
        databasePing: () => database.ping(),
      });
    });

    if (dependencies.identity) {
      const identityDependencies = dependencies.identity;

      await app.register(
        async (scope) => {
          /*
           * Límite general para las rutas de Identity.
           * La clave predeterminada utiliza la IP del cliente.
           */
          await scope.register(rateLimit, {
            global: true,
            max: 200,
            timeWindow: '1 minute',
            skipOnError: false,
            errorResponseBuilder: () => ({
              statusCode: 429,
              error: 'Too Many Requests',
              message: 'Demasiadas solicitudes. Inténtalo más tarde.',
            }),
          });

          await registerIdentityRoutes(
            scope,
            identityDependencies,
          );
        },
        {
          prefix: '/api/v1/identity',
        },
      );
    }

    return app;
  } catch (error) {
    await app.close().catch(() => undefined);
    throw error;
  }
}
