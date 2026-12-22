
import { loadConfig } from './app/config/environment.js';

import { createApp } from './app/composition-root/create-app.js';

import {
  createIdentityHttpDependencies,
} from './app/composition-root/create-identity-http-dependencies.js';

import {
  createAdministrationDependencies,
} from './app/composition-root/create-administration-dependencies.js';

import {
  SqlServerConnection,
} from './shared/infrastructure/database/sql-server-connection.js';

/**
 * Inicia la aplicación y administra su ciclo de vida.
 */
async function main(): Promise<void> {
  let database: SqlServerConnection | null = null;
  let app: Awaited<ReturnType<typeof createApp>> | null = null;

  try {
    const config = loadConfig();

    database = new SqlServerConnection(config.database);

    await database.connect();

    const identity = await createIdentityHttpDependencies(
      database,
      config,
    );

    app = await createApp({
      config,
      database,
      identity,
      administration: createAdministrationDependencies(database),
    });

    let isShuttingDown = false;

    const shutdown = async (signal: string): Promise<void> => {
      if (isShuttingDown) {
        return;
      }

      isShuttingDown = true;

      app?.log.info(
        { signal },
        'Iniciando apagado controlado',
      );

      try {
        await app?.close();
        process.exitCode = 0;
      } catch (error) {
        app?.log.error(
          { err: error },
          'Error durante el apagado',
        );

        process.exitCode = 1;
      }
    };

    process.once('SIGINT', () => {
      void shutdown('SIGINT');
    });

    process.once('SIGTERM', () => {
      void shutdown('SIGTERM');
    });

    const address = await app.listen({
      host: config.host,
      port: config.port,
    });

    app.log.info(
      {
        address,
        appName: config.appName,
        openBaoEnabled: config.openBao.enabled,
      },
      'HORTIGEN Auth iniciado',
    );
  } catch (error) {
    if (app) {
      await app.close().catch(() => undefined);
    } else if (database) {
      await database.close().catch(() => undefined);
    }

    console.error(
      'Error fatal al inicializar HORTIGEN Auth:',
      error,
    );

    process.exitCode = 1;
  }
}

void main();
