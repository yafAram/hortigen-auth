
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

interface TransitEncryptResponse {
  readonly data?: {
    readonly ciphertext?: string;
  };
}

interface TransitDecryptResponse {
  readonly data?: {
    readonly plaintext?: string;
  };
}

export class OpenBaoUnavailableError extends Error {
  constructor() {
    super('El servicio criptográfico no está disponible.');
    this.name = 'OpenBaoUnavailableError';
  }
}

/**
 * Adaptador de cifrado basado en OpenBao Transit.
 *
 * Responsabilidades:
 * - Autenticarse mediante un token de servicio.
 * - Cifrar secretos MFA.
 * - Descifrar secretos MFA.
 * - Validar las respuestas del servicio.
 *
 * No registra secretos, tokens ni contenido descifrado.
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
   * Construye el adaptador leyendo el token desde un archivo.
   *
   * El token no debe almacenarse directamente en el código
   * ni en variables de entorno convencionales.
   */
  public static async create(
    config: OpenBaoTransitConfig,
  ): Promise<OpenBaoTransitSecretProtector> {
    const address = config.address.replace(/\/+$/, '');

    const parsedAddress = new URL(address);

    const isLocalDevelopment =
      parsedAddress.hostname === 'localhost' ||
      parsedAddress.hostname === '127.0.0.1';

    if (
      parsedAddress.protocol !== 'https:' &&
      !isLocalDevelopment
    ) {
      throw new Error(
        'OpenBao debe utilizar HTTPS fuera del entorno local.',
      );
    }

    if (
      config.keyName.trim().length === 0 ||
      config.timeoutMs < 1000 ||
      config.timeoutMs > 120000
    ) {
      throw new Error(
        'La configuración de OpenBao no es válida.',
      );
    }

    const token = (
      await readFile(config.tokenFile, 'utf8')
    ).trim();

    if (token.length === 0) {
      throw new Error(
        'El archivo de autenticación de OpenBao está vacío.',
      );
    }

    return new OpenBaoTransitSecretProtector(
      address,
      token,
      config.keyName,
      config.timeoutMs,
    );
  }

  /**
   * Protege un secreto utilizando Transit.
   */
  public async protect(
    plaintext: string,
  ): Promise<string> {
    if (plaintext.length === 0) {
      throw new Error(
        'No se puede cifrar un secreto vacío.',
      );
    }

    const encodedPlaintext = Buffer
      .from(plaintext, 'utf8')
      .toString('base64');

    const response = await this.request<TransitEncryptResponse>(
      `encrypt/${encodeURIComponent(this.keyName)}`,
      {
        plaintext: encodedPlaintext,
      },
    );

    const ciphertext = response.data?.ciphertext;

    if (
      typeof ciphertext !== 'string' ||
      !ciphertext.startsWith('vault:v')
    ) {
      throw new OpenBaoUnavailableError();
    }

    return ciphertext;
  }

  /**
   * Recupera un secreto previamente protegido.
   */
  public async unprotect(
    ciphertext: string,
  ): Promise<string> {
    if (!/^vault:v\d+:[A-Za-z0-9+/=]+$/.test(ciphertext)) {
      throw new Error(
        'El secreto cifrado tiene un formato inválido.',
      );
    }

    const response = await this.request<TransitDecryptResponse>(
      `decrypt/${encodeURIComponent(this.keyName)}`,
      {
        ciphertext,
      },
    );

    const encodedPlaintext = response.data?.plaintext;

    if (typeof encodedPlaintext !== 'string') {
      throw new OpenBaoUnavailableError();
    }

    const decoded = Buffer.from(
      encodedPlaintext,
      'base64',
    );

    if (
      decoded.length === 0 ||
      decoded.toString('base64') !== encodedPlaintext
    ) {
      throw new OpenBaoUnavailableError();
    }

    return decoded.toString('utf8');
  }

  /**
   * Ejecuta solicitudes autenticadas a OpenBao.
   *
   * No incluye el cuerpo de error ni el token en excepciones,
   * evitando filtrar información sensible.
   */
  private async request<T>(
    operation: string,
    body: Readonly<Record<string, string>>,
  ): Promise<T> {
    try {
      const response = await fetch(
        `${this.address}/v1/transit/${operation}`,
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
        !('data' in result)
      ) {
        throw new OpenBaoUnavailableError();
      }

      return result as T;
    } catch {
      throw new OpenBaoUnavailableError();
    }
  }
}
