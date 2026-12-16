
import { randomUUID } from 'node:crypto';

import rateLimit from '@fastify/rate-limit';
import { Redis } from 'ioredis';

import {
  createAppResourceShutdown,
} from './app-resource-shutdown.js';

import type {
  UserSessionRepositoryPort,
} from '../../modules/identity/application/ports/user-session.repository.port.js';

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
import { registerCors } from '../../shared/presentation/http/cors.js';
import { registerErrorHandler } from '../../shared/presentation/http/error-handler.js';

import { registerHealthRoutes } from '../../modules/health/presentation/health.routes.js';
import { registerIdentityRoutes } from '../../modules/identity/presentation/http/identity.routes.js';
import { registerUserAdminRoutes } from '../../modules/identity/presentation/http/user-admin.routes.js';
import { registerAccessRoutes } from '../../modules/access/presentation/http/access.routes.js';
import { registerOrganizationRoutes } from '../../modules/organization/presentation/http/organization.routes.js';
import type { AdministrationDependencies } from './create-administration-dependencies.js';

export interface DatabaseHealthPort {
  ping(): Promise<boolean>;
  close(): Promise<void>;
}

export interface AppDependencies {
  readonly config: AppConfig;
  readonly database?: DatabaseHealthPort;
  readonly identity?: IdentityHttpDependencies;
  /** Usuarios, roles y organización. Requiere la migración 006. */
  readonly administration?: AdministrationDependencies;
    /**
   * Permite inyectar el repositorio de sesiones cuando la
   * aplicación se compone sin registrar el módulo Identity.
   *
   * En la configuración normal, se utiliza identity.sessions.
   */
  readonly sessionRepository?: UserSessionRepositoryPort;
}

/**
 * Crea el cliente Redis cuando existe una URL configurada.
 *
 * En desarrollo y pruebas puede utilizarse el almacenamiento
 * en memoria del plugin cuando Redis no está configurado.
 *
 * En producción, la configuración de Redis es obligatoria.
 */
function createRateLimitRedisClient(
  config: AppConfig,
): Redis | null {
  const redisUrl = config.rateLimit.redisUrl.trim();

  if (redisUrl.length === 0) {
    if (config.nodeEnv === 'production') {
      throw new Error(
        'RATE_LIMIT_REDIS_URL es obligatoria en producción.',
      );
    }

    return null;
  }

  return new Redis(redisUrl, {
    lazyConnect: true,
    connectTimeout: 5_000,
    maxRetriesPerRequest: 1,
    enableOfflineQueue: false,
  });
}

export async function createApp(
  dependencies: AppDependencies,
): Promise<FastifyInstance> {
  const { config } = dependencies;

  const database: DatabaseHealthPort =
    dependencies.database ??
    new SqlServerConnection(config.database);

  let redisClient: Redis | null = null;

  const trustedProxyIps = [
    ...config.rateLimit.trustedProxyIps,
  ];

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
          'req.body.newPassword',
          'req.body.challengeToken',
          'password',
          'newPassword',
          'challengeToken',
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

    /*
     * Solo confiamos en proxies explícitamente configurados.
     *
     * Si la lista está vacía, trustProxy permanece en false.
     * No confiamos indiscriminadamente en X-Forwarded-For.
     */
    trustProxy:
      trustedProxyIps.length > 0
        ? trustedProxyIps
        : false,
  });

  
  /**
   * Liberación ordenada de recursos al cerrar Fastify.
   *
   * Se garantiza la liberación de Identity incluso si falla
   * el cierre de SQL Server o Redis.
   */
  app.addHook(
  'onClose',
  createAppResourceShutdown({
    closeDatabase: () => database.close(),

    closeRateLimitStore: async () => {
      if (!redisClient) {
        return;
      }

      if (redisClient.status === 'ready') {
        await redisClient.quit();
        return;
      }

      redisClient.disconnect();
    },

    closeIdentity: () => {
      dependencies.identity?.close();
    },
  }),
);


  try {
    registerErrorHandler(app);
    registerCors(app, config.webAllowedOrigins ?? [], config.nodeEnv);

    const tokenVerifier =
      config.jwt.publicKey.trim().length > 0
        ? await Rs256JwtTokenVerifier.create(config.jwt)
        : new UnavailableTokenVerifier();

app.decorateRequest('auth', null);

/*
 * Repositorio de sesiones.
 *
 * Prioridad:
 * 1. Repositorio proporcionado por el módulo Identity.
 * 2. Repositorio inyectado explícitamente.
 * 3. null: las rutas protegidas responderán 503.
 *
 * Nunca se omite la validación de sesiones.
 */
const sessionRepository =
  dependencies.identity?.sessions ??
  dependencies.sessionRepository ??
  null;

app.decorate(
  'security',
  createSecurityGuards(
    tokenVerifier,
    sessionRepository,
  ),
);

    /*
     * Health endpoints.
     */
    await app.register(async (scope) => {
      await registerHealthRoutes(scope, {
        databaseEnabled: config.database.enabled,
        databasePing: () => database.ping(),
      });
    });

    /*
     * Identity endpoints.
     */
    if (dependencies.identity) {
      const identityDependencies = dependencies.identity;

      /*
       * Inicialización de Redis.
       *
       * Si Redis está configurado pero no responde,
       * el servidor no debe iniciar con almacenamiento
       * alternativo en memoria.
       */
      redisClient = createRateLimitRedisClient(config);

      if (redisClient) {
        await redisClient.connect();
        await redisClient.ping();

        app.log.info(
          'Rate limiter conectado a Redis correctamente.',
        );
      } else {
        app.log.warn(
          'Rate limiter utilizando almacenamiento en memoria. ' +
          'Esta configuración no debe utilizarse en despliegamientos distribuidos.',
        );
      }

      await app.register(
        async (scope) => {
          await scope.register(rateLimit, {
            global: true,

            /*
             * Límite general de Identity.
             */
            max: 300,
            timeWindow: '1 minute',

            /*
             * No omitir el control si falla el almacenamiento.
             */
            skipOnError: false,

            /*
             * Redis proporciona almacenamiento compartido
             * entre instancias cuando está configurado.
             */
            ...(redisClient
              ? {
                  redis: redisClient,
                }
              : {}),

            nameSpace: 'hortigen:identity:rate-limit:',

            errorResponseBuilder: () => ({
              statusCode: 429,
              error: 'Too Many Requests',
              message:
                'Demasiadas solicitudes. Inténtalo más tarde.',
            }),
          });

          // Los módulos comparten el límite de solicitudes de este ámbito.
          const administration = dependencies.administration;

          await scope.register(async (identity) => {
            await registerIdentityRoutes(identity, identityDependencies);

            if (administration) {
              await registerUserAdminRoutes(identity, administration.users);
            }
          }, { prefix: '/identity' });

          if (administration) {
            await scope.register(
              async (access) => registerAccessRoutes(access, administration.access),
              { prefix: '/access' },
            );
            await scope.register(
              async (organization) => registerOrganizationRoutes(organization, administration.organization),
              { prefix: '/organization' },
            );
          }
        },
        {
          prefix: '/api/v1',
        },
      );
    }

    return app;
  } catch (error) {
    /*
     * Liberación de recursos si falla el arranque.
     */
    await app.close().catch(() => undefined);

    throw error;
  }
}
