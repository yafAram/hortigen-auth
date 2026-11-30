
import { loadConfig } from './app/config/environment.js';
import { createApp } from './app/composition-root/create-app.js';
import { SqlServerConnection } from './shared/infrastructure/database/sql-server-connection.js';

/**
 * Inicia la aplicación y administra su ciclo de vida.
 */
async function main(): Promise<void> {
  let database: SqlServerConnection | null = null;
  let app: Awaited<ReturnType<typeof createApp>> | null = null;

  try {
    // La configuración también queda protegida por el manejador.
    const config = loadConfig();

    database = new SqlServerConnection(config.database);

    /*
     * Si SQL está habilitado, debe conectarse antes
     * de aceptar tráfico HTTP.
     */
    await database.connect();

    app = await createApp({
      config,
      database,
    });

    let isShuttingDown = false;

    /**
     * Ejecuta el apagado controlado de la aplicación.
     */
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
      },
      'HORTIGEN Auth iniciado',
    );
  } catch (error) {
    /*
     * Si Fastify fue creado, su hook onClose administra
     * el cierre de la conexión SQL.
     *
     * Si la conexión falló antes de crear Fastify,
     * se cierra directamente.
     */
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
