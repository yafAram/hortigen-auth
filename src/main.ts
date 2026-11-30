
import { loadConfig } from './app/config/environment.js';
import { createApp } from './app/composition-root/create-app.js';
import { SqlServerConnection } from './shared/infrastructure/database/sql-server-connection.js';

/**
 * Inicia la aplicación y administra su ciclo de vida.
 */
async function main(): Promise<void> {
  const config = loadConfig();

  const database = new SqlServerConnection(
    config.database,
  );

  let app: Awaited<ReturnType<typeof createApp>> | null = null;

  try {
    /*
     * Si SQL está habilitado, debe conectarse antes
     * de aceptar tráfico HTTP.
     */
    await database.connect();

    app = await createApp({
      config,
      database,
    });

    /*
     * Apagado controlado.
     *
     * Evita registrar múltiples procesos de apagado
     * para la misma instancia.
     */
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

    process.once(
      'SIGINT',
      () => void shutdown('SIGINT'),
    );

    process.once(
      'SIGTERM',
      () => void shutdown('SIGTERM'),
    );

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
     * Si Fastify llegó a crearse, su hook onClose
     * administra la liberación de SQL.
     *
     * Si createApp falló, su propio bloque catch
     * ya intentó liberar los recursos.
     *
     * Si falló la conexión antes de crear Fastify,
     * cerramos directamente el adaptador SQL.
     */
    if (app) {
      await app.close().catch(() => undefined);
    } else {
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
