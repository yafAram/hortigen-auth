
import { readFile } from 'node:fs/promises';

import type {
  MfaSecretProtectorPort,
} from '../../application/ports/mfa-secret-protector.port.js';

export interface OpenBaoTransitConfig {
  readonly address: string;
  readonly tokenFile: string;
  readonly keyName: string;
  readonly timeoutMs: number;
}

interface TransitResponse<T> {
  readonly data?: T;
}

interface TransitEncryptData {
  readonly ciphertext?: string;
}

interface TransitDecryptData {
  readonly plaintext?: string;
}

export class OpenBaoUnavailableError extends Error {
  public constructor() {
    super('El servicio criptográfico no está disponible.');
    this.name = 'OpenBaoUnavailableError';
  }
}

export class OpenBaoConfigurationError extends Error {
  public constructor() {
    super('La configuración del servicio criptográfico no es válida.');
    this.name = 'OpenBaoConfigurationError';
  }
}

/**
 * Adaptador de infraestructura para OpenBao Transit.
 *
 * Implementa el puerto de protección de secretos MFA.
 * No expone tokens, secretos ni errores internos del proveedor.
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
   * Construye el adaptador y carga el token desde un archivo.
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
      token.length > 8192 ||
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
   */
  public async protect(plaintext: string): Promise<string> {
    if (
      typeof plaintext !== 'string' ||
      Buffer.byteLength(plaintext, 'utf8') === 0
    ) {
      throw new Error('El secreto MFA no puede estar vacío.');
    }

    const encodedPlaintext = Buffer
      .from(plaintext, 'utf8')
      .toString('base64');

    const response = await this.request<TransitEncryptData>(
      'encrypt',
      {
        plaintext: encodedPlaintext,
      },
    );

    const ciphertext = response.data?.ciphertext;

    if (
      typeof ciphertext !== 'string' ||
      !/^vault:v\d+:[A-Za-z0-9+/=]+$/.test(ciphertext)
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
      !/^vault:v\d+:[A-Za-z0-9+/=]+$/.test(ciphertext)
    ) {
      throw new Error('El secreto cifrado tiene un formato inválido.');
    }

    const response = await this.request<TransitDecryptData>(
      'decrypt',
      {
        ciphertext,
      },
    );

    const encodedPlaintext = response.data?.plaintext;

    if (typeof encodedPlaintext !== 'string') {
      throw new OpenBaoUnavailableError();
    }

    const decoded = Buffer.from(encodedPlaintext, 'base64');

    if (
      decoded.length === 0 ||
      decoded.toString('base64') !== encodedPlaintext
    ) {
      throw new OpenBaoUnavailableError();
    }

    const plaintext = decoded.toString('utf8');

    // Evita aceptar secuencias UTF-8 inválidas que Buffer
    // podría sustituir silenciosamente por caracteres de reemplazo.
    if (!Buffer.from(plaintext, 'utf8').equals(decoded)) {
      throw new OpenBaoUnavailableError();
    }

    return plaintext;
  }

  /**
   * Ejecuta una operación autenticada contra Transit.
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
            'x-vault-token': this.token,
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(this.timeoutMs),
        },
      );

      if (!response.ok) {
        throw new OpenBaoUnavailableError();
      }

      const result: unknown = await response.json();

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
      throw new OpenBaoUnavailableError();
    }
  }
}
