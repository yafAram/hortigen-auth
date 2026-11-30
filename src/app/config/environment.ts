
import 'dotenv/config';

export interface AppConfig {
  readonly appName: string;
  readonly nodeEnv: 'development' | 'test' | 'production';
  readonly host: string;
  readonly port: number;
  readonly logLevel: string;

  readonly jwt: {
    readonly issuer: string;
    readonly audience: string;
    readonly publicKey: string;
  };

  readonly database: {
    readonly enabled: boolean;
    readonly server: string;
    readonly port: number;
    readonly name: string;
    readonly user: string;
    readonly password: string;
    readonly encrypt: boolean;
    readonly trustServerCertificate: boolean;
    readonly poolMax: number;
    readonly poolMin: number;
    readonly connectionTimeoutMs: number;
    readonly requestTimeoutMs: number;
  };
}

/**
 * Lee variables de configuración convencionales.
 * Elimina espacios externos porque no representan parte
 * del valor esperado para estas variables.
 */
function readString(
  name: string,
  fallback: string,
): string {
  const value = process.env[name];

  return value === undefined || value.trim() === ''
    ? fallback
    : value.trim();
}

/**
 * Lee secretos preservando exactamente su contenido.
 *
 * Se utiliza trim() exclusivamente para comprobar
 * si el valor está vacío, nunca para modificarlo.
 */
function readSecret(
  name: string,
  fallback = '',
): string {
  const value = process.env[name];

  return value === undefined || value.trim() === ''
    ? fallback
    : value;
}

function readInteger(
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = process.env[name];

  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }

  const value = Number(raw);

  if (
    !Number.isInteger(value) ||
    value < min ||
    value > max
  ) {
    throw new Error(
      `La variable ${name} debe ser un entero entre ${min} y ${max}.`,
    );
  }

  return value;
}

function readBoolean(
  name: string,
  fallback: boolean,
): boolean {
  const raw = process.env[name];

  if (raw === undefined || raw.trim() === '') {
    return fallback;
  }

  const normalized = raw.trim().toLowerCase();

  if (['true', '1', 'yes'].includes(normalized)) {
    return true;
  }

  if (['false', '0', 'no'].includes(normalized)) {
    return false;
  }

  throw new Error(
    `La variable ${name} debe ser true o false.`,
  );
}

/**
 * Construye y valida la configuración de la aplicación.
 *
 * Las validaciones se ejecutan antes de inicializar
 * infraestructura o aceptar solicitudes HTTP.
 */
export function loadConfig(): AppConfig {
  const nodeEnv = readString(
    'NODE_ENV',
    'development',
  );

  if (
    !['development', 'test', 'production'].includes(nodeEnv)
  ) {
    throw new Error(
      'NODE_ENV debe ser development, test o production.',
    );
  }

  const config: AppConfig = {
    appName: readString(
      'APP_NAME',
      'hortigen-auth',
    ),

    nodeEnv: nodeEnv as AppConfig['nodeEnv'],

    host: readString(
      'HOST',
      '127.0.0.1',
    ),

    port: readInteger(
      'PORT',
      3000,
      1,
      65535,
    ),

    logLevel: readString(
      'LOG_LEVEL',
      'info',
    ),

    jwt: {
      issuer: readString(
        'JWT_ISSUER',
        'https://auth.hortigen.local',
      ),

      audience: readString(
        'JWT_AUDIENCE',
        'hortigen-api',
      ),

      publicKey: readSecret(
        'JWT_PUBLIC_KEY',
      ).replace(/\\n/g, '\n'),
    },

    database: {
      enabled: readBoolean(
        'DATABASE_ENABLED',
        false,
      ),

      server: readString(
        'DB_SERVER',
        'localhost',
      ),

      port: readInteger(
        'DB_PORT',
        1433,
        1,
        65535,
      ),

      name: readString(
        'DB_NAME',
        'HORTIGEN',
      ),

      user: readString(
        'DB_USER',
        'hortigen_app',
      ),

      password: readSecret(
        'DB_PASSWORD',
      ),

      encrypt: readBoolean(
        'DB_ENCRYPT',
        true,
      ),

      trustServerCertificate: readBoolean(
        'DB_TRUST_SERVER_CERTIFICATE',
        false,
      ),

      poolMax: readInteger(
        'DB_POOL_MAX',
        10,
        1,
        100,
      ),

      poolMin: readInteger(
        'DB_POOL_MIN',
        0,
        0,
        100,
      ),

      connectionTimeoutMs: readInteger(
        'DB_CONNECTION_TIMEOUT_MS',
        15000,
        1000,
        120000,
      ),

      requestTimeoutMs: readInteger(
        'DB_REQUEST_TIMEOUT_MS',
        15000,
        1000,
        120000,
      ),
    },
  };

  // Validaciones generales de persistencia.
  if (
    config.database.poolMin >
    config.database.poolMax
  ) {
    throw new Error(
      'DB_POOL_MIN no puede ser mayor que DB_POOL_MAX.',
    );
  }

  if (
    config.database.enabled &&
    config.database.password.trim().length === 0
  ) {
    throw new Error(
      'DB_PASSWORD es obligatorio cuando DATABASE_ENABLED=true.',
    );
  }

  // Validaciones específicas de producción.
  if (config.nodeEnv === 'production') {
    if (!config.database.enabled) {
      throw new Error(
        'DATABASE_ENABLED debe ser true en producción.',
      );
    }

    if (config.jwt.publicKey.trim().length === 0) {
      throw new Error(
        'JWT_PUBLIC_KEY es obligatoria en producción.',
      );
    }

    if (config.database.trustServerCertificate) {
      throw new Error(
        'DB_TRUST_SERVER_CERTIFICATE no puede estar habilitado en producción.',
      );
    }
  }

  return config;
}
