
import { readFile } from 'node:fs/promises';

import type {
  MfaSecretProtectorPort,
} from '../../application/ports/mfa-secret-protector.port.js';

/**
 * Configuración necesaria para conectarse a OpenBao Transit.
 */
export interface OpenBaoTransitConfig {
  readonly address: string;
  readonly tokenFile: string;
  readonly keyName: string;
  readonly timeoutMs: number;
}

interface TransitResponse<T> {
  readonly data: T;
}

interface TransitEncryptData {
  readonly ciphertext: string;
}

interface TransitDecryptData {
  readonly plaintext: string;
}

/**
 * Límites defensivos para las operaciones criptográficas.
 */
const MAX_TOKEN_LENGTH = 8192;
const MAX_SECRET_BYTES = 4096;
const MAX_CIPHERTEXT_LENGTH = 8192;
const MAX_RESPONSE_BYTES = 16 * 1024;

/**
 * Error genérico para fallos de comunicación o respuestas inválidas.
 *
 * No expone información interna del proveedor.
 */
export class OpenBaoUnavailableError extends Error {
  public constructor() {
    super('El servicio criptográfico no está disponible.');
    this.name = 'OpenBaoUnavailableError';
  }
}

/**
 * Error de configuración del adaptador.
 */
export class OpenBaoConfigurationError extends Error {
  public constructor() {
    super('La configuración del servicio criptográfico no es válida.');
    this.name = 'OpenBaoConfigurationError';
  }
}

/**
 * Adaptador de infraestructura para OpenBao Transit.
 *
 * Responsabilidades:
 * - Cargar el token desde un archivo protegido.
 * - Comunicarse exclusivamente mediante HTTPS.
 * - Cifrar y descifrar secretos MFA.
 * - Limitar tiempos de espera y tamaño de respuestas.
 * - Evitar la exposición de credenciales y secretos.
 *
 * No contiene reglas de negocio ni depende de SQL Server.
 */
export class OpenBaoTransitSecretProtector
  implements MfaSecretProtectorPort {

  private constructor(
    private readonly address: string,
    private readonly token: string,
    private readonly keyName: string,
    private readonly timeoutMs: number,
  ) {}

  /**
   * Construye el adaptador y carga el token de servicio.
   */
  public static async create(
    config: OpenBaoTransitConfig,
  ): Promise<OpenBaoTransitSecretProtector> {
    let parsedAddress: URL;

    try {
      parsedAddress = new URL(config.address);
    } catch {
      throw new OpenBaoConfigurationError();
    }

    if (
      parsedAddress.protocol !== 'https:' ||
      parsedAddress.username.length > 0 ||
      parsedAddress.password.length > 0 ||
      parsedAddress.search.length > 0 ||
      parsedAddress.hash.length > 0 ||
      parsedAddress.pathname !== '/'
    ) {
      throw new OpenBaoConfigurationError();
    }

    if (
      !/^[A-Za-z0-9_-]{1,128}$/.test(config.keyName) ||
      !Number.isInteger(config.timeoutMs) ||
      config.timeoutMs < 1000 ||
      config.timeoutMs > 120000 ||
      config.tokenFile.trim().length === 0
    ) {
      throw new OpenBaoConfigurationError();
    }

    let token: string;

    try {
      token = (await readFile(config.tokenFile, 'utf8')).trim();
    } catch {
      throw new OpenBaoConfigurationError();
    }

    if (
      token.length === 0 ||
      token.length > MAX_TOKEN_LENGTH ||
      /[\r\n]/.test(token)
    ) {
      throw new OpenBaoConfigurationError();
    }

    return new OpenBaoTransitSecretProtector(
      parsedAddress.origin,
      token,
      config.keyName,
      config.timeoutMs,
    );
  }

  /**
   * Cifra un secreto MFA.
   *
   * El texto original nunca se persiste desde este adaptador.
   * El resultado es el ciphertext que puede almacenarse en SQL.
   */
  public async protect(plaintext: string): Promise<string> {
    if (
      typeof plaintext !== 'string' ||
      plaintext.length === 0
    ) {
      throw new Error('El secreto MFA no puede estar vacío.');
    }

    const plaintextBuffer = Buffer.from(plaintext, 'utf8');

    if (
      plaintextBuffer.length === 0 ||
      plaintextBuffer.length > MAX_SECRET_BYTES ||
      plaintextBuffer.toString('utf8') !== plaintext
    ) {
      throw new Error('El secreto MFA tiene un formato inválido.');
    }

    const encodedPlaintext = plaintextBuffer.toString('base64');

    const response = await this.request<TransitEncryptData>(
      'encrypt',
      {
        plaintext: encodedPlaintext,
      },
    );

    const ciphertext = response.data.ciphertext;

    if (
      typeof ciphertext !== 'string' ||
      ciphertext.length > MAX_CIPHERTEXT_LENGTH ||
      !/^vault:v\d+:[A-Za-z0-9+/]+={0,2}$/.test(ciphertext)
    ) {
      throw new OpenBaoUnavailableError();
    }

    return ciphertext;
  }

  /**
   * Descifra un secreto MFA previamente protegido.
   */
  public async unprotect(ciphertext: string): Promise<string> {
    if (
      typeof ciphertext !== 'string' ||
      ciphertext.length > MAX_CIPHERTEXT_LENGTH ||
      !/^vault:v\d+:[A-Za-z0-9+/]+={0,2}$/.test(ciphertext)
    ) {
      throw new Error('El secreto cifrado tiene un formato inválido.');
    }

    const response = await this.request<TransitDecryptData>(
      'decrypt',
      {
        ciphertext,
      },
    );

    const encodedPlaintext = response.data.plaintext;

    if (typeof encodedPlaintext !== 'string') {
      throw new OpenBaoUnavailableError();
    }

    const decoded = Buffer.from(encodedPlaintext, 'base64');

    // Buffer.from puede aceptar algunas cadenas Base64 mal formadas.
    // La comparación exige una representación canónica.
    if (
      decoded.length === 0 ||
      decoded.length > MAX_SECRET_BYTES ||
      decoded.toString('base64') !== encodedPlaintext
    ) {
      throw new OpenBaoUnavailableError();
    }

    const plaintext = decoded.toString('utf8');

    // Rechaza secuencias UTF-8 inválidas.
    if (!Buffer.from(plaintext, 'utf8').equals(decoded)) {
      throw new OpenBaoUnavailableError();
    }

    return plaintext;
  }

  /**
   * Ejecuta una operación autenticada contra Transit.
   *
   * No se realizan reintentos automáticos:
   * los fallos deben propagarse para que el caso de uso
   * pueda fallar de forma segura y controlada.
   */
  private async request<T>(
    operation: 'encrypt' | 'decrypt',
    body: Readonly<Record<string, string>>,
  ): Promise<TransitResponse<T>> {
    try {
      const response = await fetch(
        `${this.address}/v1/transit/${operation}/${encodeURIComponent(this.keyName)}`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            'x-vault-token': this.token,
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(this.timeoutMs),
          redirect: 'error',
          cache: 'no-store',
        },
      );

      if (!response.ok) {
        throw new OpenBaoUnavailableError();
      }

      const contentType = response.headers
        .get('content-type')
        ?.split(';', 1)[0]
        ?.trim()
        .toLowerCase();

      if (contentType !== 'application/json') {
        throw new OpenBaoUnavailableError();
      }

      const contentLength = response.headers.get('content-length');

      if (contentLength !== null) {
        const declaredLength = Number(contentLength);

        if (
          !Number.isSafeInteger(declaredLength) ||
          declaredLength < 0 ||
          declaredLength > MAX_RESPONSE_BYTES
        ) {
          throw new OpenBaoUnavailableError();
        }
      }

      const result = await this.readJsonResponse(response);

      if (
        typeof result !== 'object' ||
        result === null ||
        !('data' in result) ||
        typeof result.data !== 'object' ||
        result.data === null
      ) {
        throw new OpenBaoUnavailableError();
      }

      return result as TransitResponse<T>;
    } catch {
      // No propagar mensajes HTTP, tokens, cabeceras o datos internos.
      throw new OpenBaoUnavailableError();
    }
  }

  /**
   * Lee el cuerpo HTTP con un límite estricto de bytes.
   */
  private async readJsonResponse(
    response: Response,
  ): Promise<unknown> {
    if (!response.body) {
      throw new OpenBaoUnavailableError();
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];

    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();

        if (done) {
          break;
        }

        totalBytes += value.byteLength;

        if (totalBytes > MAX_RESPONSE_BYTES) {
          await reader.cancel().catch(() => undefined);
          throw new OpenBaoUnavailableError();
        }

        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const rawBody = Buffer
      .concat(chunks, totalBytes)
      .toString('utf8');

    try {
      return JSON.parse(rawBody) as unknown;
    } catch {
      throw new OpenBaoUnavailableError();
    }
  }
}
