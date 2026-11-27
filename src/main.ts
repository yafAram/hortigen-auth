import { loadConfig } from './app/config/environment.js';
import { createApp } from './app/composition-root/create-app.js';
import { SqlServerConnection } from './shared/infrastructure/database/sql-server-connection.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const database = new SqlServerConnection(config.database);

  // Si SQL está habilitado, debe conectarse antes de aceptar tráfico.
  await database.connect();

  const app = await createApp({ config, database });

  const shutdown = async (signal: string): Promise<void> => {
    app.log.info({ signal }, 'Iniciando apagado controlado');
    try {
      await app.close();
      process.exitCode = 0;
    } catch (error) {
      app.log.error({ err: error }, 'Error durante el apagado');
      process.exitCode = 1;
    }
  };

  process.once('SIGINT', () => void shutdown('SIGINT'));
  process.once('SIGTERM', () => void shutdown('SIGTERM'));

  try {
    const address = await app.listen({ host: config.host, port: config.port });
    app.log.info({ address, appName: config.appName }, 'HORTIGEN Auth iniciado');
  } catch (error) {
    app.log.error({ err: error }, 'No fue posible iniciar HORTIGEN Auth');
    await app.close().catch(() => undefined);
    process.exitCode = 1;
  }
}

main().catch((error: unknown) => {
  // No se imprime configuración ni secretos. El detalle queda disponible al entorno de desarrollo.
  console.error('Error fatal al inicializar HORTIGEN Auth:', error);
  process.exitCode = 1;
});
