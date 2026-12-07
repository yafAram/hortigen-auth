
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
 * Límites defensivos de comunicación.
 */
const MAX_TOKEN_LENGTH = 8192;
const MAX_RESPONSE_BYTES = 16 * 1024;
const MAX_RETRY_DELAY_MS = 30_000;
const MIN_RENEWAL_DELAY_MS = 1000;

/**
 * Error genérico del ciclo de vida del token.
 *
 * No expone credenciales, respuestas HTTP ni información
 * interna del servidor OpenBao.
 */
export class OpenBaoTokenLifecycleError extends Error {
  public constructor() {
    super('No fue posible mantener la autenticación con OpenBao.');
    this.name = 'OpenBaoTokenLifecycleError';
  }
}

/**
 * Administra la autenticación de servicio con OpenBao.
 *
 * Responsabilidades:
 * - Leer el token desde un archivo protegido.
 * - Validar la configuración de conexión.
 * - Renovar el token mediante auth/token/renew-self.
 * - Programar renovaciones antes de su expiración.
 * - Reintentar renovaciones fallidas mientras el token siga vigente.
 * - Evitar inicializaciones y renovaciones concurrentes.
 * - Cancelar solicitudes pendientes durante el apagado.
 * - Liberar los recursos temporizados.
 *
 * El token nunca se registra ni se expone mediante
 * propiedades públicas.
 */
export class OpenBaoTokenLifecycle {
  private renewalTimer:
    ReturnType<typeof setTimeout> | null = null;

  private renewalAbortController: AbortController | null = null;

  private startPromise: Promise<void> | null = null;

  private token: string;

  private expiresAt = 0;

  private started = false;

  private stopped = false;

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
   *
   * La renovación no comienza automáticamente.
   */
  public static async create(
    config: OpenBaoTokenLifecycleConfig,
  ): Promise<OpenBaoTokenLifecycle> {
    if (
      typeof config.address !== 'string' ||
      typeof config.tokenFile !== 'string' ||
      !Number.isInteger(config.timeoutMs) ||
      config.timeoutMs < 1000 ||
      config.timeoutMs > 120000 ||
      config.tokenFile.trim().length === 0 ||
      config.address.trim() !== config.address
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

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
      parsedAddress.pathname !== '/'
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
   * Las llamadas concurrentes comparten la misma
   * inicialización y no producen renovaciones duplicadas.
   */
  public start(): Promise<void> {
    if (this.stopped) {
      return Promise.reject(
        new OpenBaoTokenLifecycleError(),
      );
    }

    if (this.started) {
      return Promise.resolve();
    }

    if (this.startPromise !== null) {
      return this.startPromise;
    }

    const operation = this.initialize();

    const trackedOperation = operation.finally(() => {
      if (this.startPromise === trackedOperation) {
        this.startPromise = null;
      }
    });

    this.startPromise = trackedOperation;

    return trackedOperation;
  }

  /**
   * Completa la inicialización y programa la primera renovación.
   */
  private async initialize(): Promise<void> {
    try {
      const leaseDuration = await this.renewToken();

      // Evita reactivar el servicio si stop() fue llamado
      // mientras la renovación inicial estaba pendiente.
      if (this.stopped) {
        throw new OpenBaoTokenLifecycleError();
      }

      this.expiresAt =
        Date.now() + leaseDuration * 1000;

      this.started = true;

      this.scheduleRenewal(
        this.calculateRenewalDelay(leaseDuration),
      );
    } catch {
      this.started = false;
      this.expiresAt = 0;

      throw new OpenBaoTokenLifecycleError();
    }
  }

  /**
   * Obtiene el token activo únicamente mientras siga vigente.
   */
  public getToken(): string {
    if (
      !this.started ||
      this.stopped ||
      Date.now() >= this.expiresAt
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

    return this.token;
  }

  /**
   * Detiene definitivamente el ciclo de vida.
   *
   * La operación es idempotente.
   *
   * También invalida la credencial en memoria y cancela
   * cualquier solicitud de renovación pendiente.
   */
  public stop(): void {
    if (this.stopped) {
      return;
    }

    this.stopped = true;
    this.started = false;
    this.expiresAt = 0;

    if (this.renewalTimer !== null) {
      clearTimeout(this.renewalTimer);
      this.renewalTimer = null;
    }

    if (this.renewalAbortController !== null) {
      this.renewalAbortController.abort();
      this.renewalAbortController = null;
    }

    this.token = '';
  }

  /**
   * Renueva el token autenticado.
   *
   * OpenBao conserva la identidad del token durante renew-self.
   * La credencial local no necesita ser reemplazada.
   */
  private async renewToken(): Promise<number> {
    if (
      this.stopped ||
      this.renewalInProgress
    ) {
      throw new OpenBaoTokenLifecycleError();
    }

    this.renewalInProgress = true;

    const abortController = new AbortController();

    this.renewalAbortController = abortController;

    try {
      const signal = AbortSignal.any([
        AbortSignal.timeout(this.timeoutMs),
        abortController.signal,
      ]);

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
          signal,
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

      const result = await this.readJsonResponse(response);

      if (
        typeof result !== 'object' ||
        result === null ||
        !('auth' in result) ||
        typeof result.auth !== 'object' ||
        result.auth === null
      ) {
        throw new OpenBaoTokenLifecycleError();
      }

      const auth = result.auth;

      if (
        !('renewable' in auth) ||
        auth.renewable !== true ||
        !('lease_duration' in auth) ||
        typeof auth.lease_duration !== 'number' ||
        !Number.isSafeInteger(auth.lease_duration) ||
        auth.lease_duration <= 0
      ) {
        throw new OpenBaoTokenLifecycleError();
      }

      return auth.lease_duration;
    } catch {
      throw new OpenBaoTokenLifecycleError();
    } finally {
      this.renewalInProgress = false;

      if (
        this.renewalAbortController === abortController
      ) {
        this.renewalAbortController = null;
      }
    }
  }

  /**
   * Lee una respuesta JSON con límite estricto de memoria.
   *
   * No utiliza response.text(), porque esa operación carga
   * el cuerpo completo antes de poder comprobar su tamaño.
   */
  private async readJsonResponse(
    response: Response,
  ): Promise<unknown> {
    if (response.body === null) {
      throw new OpenBaoTokenLifecycleError();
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

          throw new OpenBaoTokenLifecycleError();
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
      throw new OpenBaoTokenLifecycleError();
    }
  }

  /**
   * Calcula la renovación al 50 % del tiempo concedido.
   */
  private calculateRenewalDelay(
    leaseDuration: number,
  ): number {
    return Math.max(
      MIN_RENEWAL_DELAY_MS,
      Math.floor(leaseDuration * 500),
    );
  }

  /**
   * Programa la siguiente renovación.
   */
  private scheduleRenewal(delayMs: number): void {
    if (
      !this.started ||
      this.stopped
    ) {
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
   * Ejecuta una renovación programada.
   *
   * Si falla, reintenta mientras el token conserve
   * suficiente tiempo de vigencia.
   */
  private async executeScheduledRenewal(): Promise<void> {
    if (
      !this.started ||
      this.stopped
    ) {
      return;
    }

    try {
      const leaseDuration = await this.renewToken();

      if (
        !this.started ||
        this.stopped
      ) {
        return;
      }

      this.expiresAt =
        Date.now() + leaseDuration * 1000;

      this.scheduleRenewal(
        this.calculateRenewalDelay(leaseDuration),
      );
    } catch {
      if (
        !this.started ||
        this.stopped
      ) {
        return;
      }

      const remainingMs = this.expiresAt - Date.now();

      if (remainingMs <= MIN_RENEWAL_DELAY_MS) {
        // El token está demasiado cerca de expirar.
        // No se programan reintentos fuera de su vigencia.
        return;
      }

      const retryDelay = Math.max(
        MIN_RENEWAL_DELAY_MS,
        Math.min(
          MAX_RETRY_DELAY_MS,
          Math.floor(remainingMs / 4),
        ),
      );

      this.scheduleRenewal(retryDelay);
    }
  }
}
