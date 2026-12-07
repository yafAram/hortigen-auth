
import { readFile } from 'node:fs/promises';

/**
 * Configuración del ciclo de vida del token de OpenBao.
 */
export interface OpenBaoTokenLifecycleConfig {
  readonly address: string;
  readonly tokenFile: string;
  readonly timeoutMs: number;
}

/**
 * Estructura mínima de la respuesta de renovación.
 */
interface TokenRenewalResponse {
  readonly auth?: {
    readonly lease_duration?: number;
    readonly renewable?: boolean;
  };
}

/**
 * Error genérico del ciclo de vida del token.
 *
 * No expone credenciales ni respuestas internas de OpenBao.
 */
export class OpenBaoTokenLifecycleError extends Error {
  public constructor() {
    super('No fue posible mantener la autenticación con OpenBao.');
    this.name = 'OpenBaoTokenLifecycleError';
  }
}

const MAX_TOKEN_LENGTH = 8192;
const MAX_RESPONSE_BYTES = 16 * 1024;
const MAX_RETRY_DELAY_MS = 30_000;

/**
 * Administra la credencial de servicio de OpenBao.
 *
 * Responsabilidades:
 * - Leer el token desde un archivo protegido.
 * - Validar su configuración.
 * - Renovar el token mediante renew-self.
 * - Programar renovaciones antes de su expiración.
 * - Reintentar renovaciones fallidas mientras el token siga vigente.
 * - Evitar renovaciones concurrentes.
 * - Detener correctamente los recursos temporizados.
 *
 * El token no se registra ni se expone mediante propiedades públicas.
 */
export class OpenBaoTokenLifecycle {
  private renewalTimer:
    ReturnType<typeof setTimeout> | null = null;

  private token: string;

  private expiresAt = 0;

  private started = false;

  private renewalInProgress = false;

  private constructor(
    private readonly address: string,
    token: string,
    private readonly timeoutMs: number,
  ) {
    this.token = token;
  }

  /**
   * Crea el administrador y carga el token inicial.
   */
  public static async create(
    config: OpenBaoTokenLifecycleConfig,
  ): Promise<OpenBaoTokenLifecycle> {
    let parsedAddress: URL;

    try {
      parsedAddress = new URL(config.address);
    } catch {
      throw new OpenBaoTokenLifecycleError();
    }

    if (
      parsedAddress.protocol !== 'https:' ||
      parsedAddress.username.length > 0 ||
      parsedAddress.password.length > 0 ||
      parsedAddress.search.length > 0 ||
      parsedAddress.hash.length > 0 ||
      parsedAddress.pathname !== '/' ||
      config.tokenFile.trim().length === 0 ||
      !Number.isInteger(config.timeoutMs) ||
      config.timeoutMs < 1000 ||
      config.timeoutMs > 120000
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

    let token: string;

    try {
      token = (
        await readFile(config.tokenFile, 'utf8')
      ).trim();
    } catch {
      throw new OpenBaoTokenLifecycleError();
    }

    if (
      token.length === 0 ||
      token.length > MAX_TOKEN_LENGTH ||
      /[\r\n]/.test(token)
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

    return new OpenBaoTokenLifecycle(
      parsedAddress.origin,
      token,
      config.timeoutMs,
    );
  }

  /**
   * Inicia el ciclo de renovación.
   *
   * La aplicación no debe utilizar este administrador
   * hasta que la renovación inicial haya sido validada.
   */
  public async start(): Promise<void> {
    if (this.started) {
      return;
    }

    const leaseDuration = await this.renewToken();

    this.expiresAt =
      Date.now() + leaseDuration * 1000;

    this.started = true;

    this.scheduleRenewal(
      Math.max(1000, Math.floor(leaseDuration * 500)),
    );
  }

  /**
   * Obtiene el token activo únicamente mientras siga vigente.
   */
  public getToken(): string {
    if (
      !this.started ||
      Date.now() >= this.expiresAt
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

    return this.token;
  }

  /**
   * Detiene las renovaciones programadas.
   */
  public stop(): void {
    this.started = false;

    if (this.renewalTimer !== null) {
      clearTimeout(this.renewalTimer);
      this.renewalTimer = null;
    }
  }

  /**
   * Renueva el token autenticado.
   *
   * OpenBao mantiene la identidad del token durante
   * renew-self; no se reemplaza la credencial local.
   */
  private async renewToken(): Promise<number> {
    if (this.renewalInProgress) {
      throw new OpenBaoTokenLifecycleError();
    }

    this.renewalInProgress = true;

    try {
      const response = await fetch(
        `${this.address}/v1/auth/token/renew-self`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json',
            'x-vault-token': this.token,
          },
          body: '{}',
          signal: AbortSignal.timeout(this.timeoutMs),
          redirect: 'error',
          cache: 'no-store',
        },
      );

      if (!response.ok) {
        throw new OpenBaoTokenLifecycleError();
      }

      const contentType = response.headers
        .get('content-type')
        ?.split(';', 1)[0]
        ?.trim()
        .toLowerCase();

      if (contentType !== 'application/json') {
        throw new OpenBaoTokenLifecycleError();
      }

      const contentLength =
        response.headers.get('content-length');

      if (contentLength !== null) {
        const declaredLength = Number(contentLength);

        if (
          !Number.isSafeInteger(declaredLength) ||
          declaredLength < 0 ||
          declaredLength > MAX_RESPONSE_BYTES
        ) {
          throw new OpenBaoTokenLifecycleError();
        }
      }

      const rawBody = await response.text();

      if (
        Buffer.byteLength(rawBody, 'utf8') >
        MAX_RESPONSE_BYTES
      ) {
        throw new OpenBaoTokenLifecycleError();
      }

      let result: TokenRenewalResponse;

      try {
        result = JSON.parse(rawBody) as TokenRenewalResponse;
      } catch {
        throw new OpenBaoTokenLifecycleError();
      }

      const leaseDuration =
        result.auth?.lease_duration;

      if (
        result.auth?.renewable !== true ||
        typeof leaseDuration !== 'number' ||
        !Number.isSafeInteger(leaseDuration) ||
        leaseDuration <= 0
      ) {
        throw new OpenBaoTokenLifecycleError();
      }

      return leaseDuration;
    } catch {
      throw new OpenBaoTokenLifecycleError();
    } finally {
      this.renewalInProgress = false;
    }
  }

  /**
   * Programa la siguiente renovación.
   */
  private scheduleRenewal(delayMs: number): void {
    if (!this.started) {
      return;
    }

    if (this.renewalTimer !== null) {
      clearTimeout(this.renewalTimer);
    }

    this.renewalTimer = setTimeout(() => {
      this.renewalTimer = null;

      void this.executeScheduledRenewal();
    }, delayMs);

    this.renewalTimer.unref();
  }

  /**
   * Ejecuta la renovación y aplica reintentos controlados.
   */
  private async executeScheduledRenewal(): Promise<void> {
    if (!this.started) {
      return;
    }

    try {
      const leaseDuration = await this.renewToken();

      if (!this.started) {
        return;
      }

      this.expiresAt =
        Date.now() + leaseDuration * 1000;

      this.scheduleRenewal(
        Math.max(1000, Math.floor(leaseDuration * 500)),
      );
    } catch {
      if (!this.started) {
        return;
      }

      const remainingMs = this.expiresAt - Date.now();

      if (remainingMs <= 1000) {
        return;
      }

      const retryDelay = Math.max(
        1000,
        Math.min(
          MAX_RETRY_DELAY_MS,
          Math.floor(remainingMs / 4),
        ),
      );

      this.scheduleRenewal(retryDelay);
    }
  }
}
