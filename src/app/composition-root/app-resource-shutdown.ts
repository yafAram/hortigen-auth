
/**
 * Dependencias necesarias para liberar los recursos
 * administrados por la aplicación.
 */
export interface AppResourceShutdownDependencies {
  readonly closeDatabase: () => Promise<void>;
  readonly closeRateLimitStore: () => Promise<void>;
  readonly closeIdentity: () => void;
}

/**
 * Crea un procedimiento de apagado controlado.
 *
 * Garantías:
 * - Cierra los recursos en un orden definido.
 * - Intenta cerrar Redis aunque falle SQL Server.
 * - Intenta cerrar Identity aunque falle SQL Server o Redis.
 * - Evita ejecutar varias veces el procedimiento de cierre.
 *
 * La promesa se conserva incluso si el cierre falla,
 * porque todos los recursos ya habrán tenido su intento
 * de liberación.
 */
export function createAppResourceShutdown(
  dependencies: AppResourceShutdownDependencies,
): () => Promise<void> {
  let shutdownPromise: Promise<void> | null = null;

  return (): Promise<void> => {
    if (shutdownPromise) {
      return shutdownPromise;
    }

    shutdownPromise = (async (): Promise<void> => {
      try {
        await dependencies.closeDatabase();
      } finally {
        try {
          await dependencies.closeRateLimitStore();
        } finally {
          dependencies.closeIdentity();
        }
      }
    })();

    return shutdownPromise;
  };
}
