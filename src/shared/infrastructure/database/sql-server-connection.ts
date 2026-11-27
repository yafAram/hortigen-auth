import sql from 'mssql';
import type { AppConfig } from '../../../app/config/environment.js';

/**
 * Encapsula el ciclo de vida del pool de conexiones a SQL Server.
 * La capa de aplicación no debe depender directamente de este adaptador.
 */
export class SqlServerConnection {
  private pool: sql.ConnectionPool | null = null;

  public constructor(private readonly config: AppConfig['database']) {}

  public get isConnected(): boolean {
    return this.pool?.connected ?? false;
  }

  public async connect(): Promise<void> {
    if (!this.config.enabled) return;
    if (this.pool?.connected) return;

    const pool = new sql.ConnectionPool({
      server: this.config.server,
      port: this.config.port,
      database: this.config.name,
      user: this.config.user,
      password: this.config.password,
      connectionTimeout: this.config.connectionTimeoutMs,
      requestTimeout: this.config.requestTimeoutMs,
      pool: {
        max: this.config.poolMax,
        min: this.config.poolMin,
        idleTimeoutMillis: 30000
      },
      options: {
        encrypt: this.config.encrypt,
        trustServerCertificate: this.config.trustServerCertificate
      }
    });

    this.pool = pool;

    try {
      await pool.connect();
      await pool.request().query('SELECT 1 AS [connection_test];');
    } catch (error) {
      this.pool = null;
      await pool.close().catch(() => undefined);
      throw new Error('No fue posible establecer conexión con SQL Server.', { cause: error });
    }
  }

  public async ping(): Promise<boolean> {
    if (!this.config.enabled) return true;
    if (!this.pool?.connected) return false;

    try {
      await this.pool.request().query('SELECT 1 AS [health_check];');
      return true;
    } catch {
      return false;
    }
  }

  public getPool(): sql.ConnectionPool {
    if (!this.pool?.connected) {
      throw new Error('El pool de SQL Server no está conectado.');
    }
    return this.pool;
  }

  public async close(): Promise<void> {
    const currentPool = this.pool;
    this.pool = null;
    if (currentPool) await currentPool.close();
  }
}
