export type DomainErrorKind = 'INVALID' | 'FORBIDDEN' | 'NOT_FOUND' | 'CONFLICT';

/** Error de negocio independiente del transporte HTTP. */
export class DomainError extends Error {
  public constructor(
    public readonly kind: DomainErrorKind,
    message: string,
  ) {
    super(message);
    this.name = 'DomainError';
  }
}

/** SQL Server devuelve GUID en mayúsculas: comparar sin distinguirlas. */
export const sameId = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();
