export interface BootstrapRootAdminData {
  readonly userId: string;
  readonly email: string;
  readonly normalizedEmail: string;
  readonly displayName: string;
  readonly passwordHash: string;
}

/**
 * Puerto de salida para la inicialización atómica del administrador raíz.
 * La implementación debe crear usuario, credencial, jerarquía, rol y auditoría
 * en una sola transacción de SQL Server.
 */
export interface RootAdminBootstrapPort {
  bootstrap(data: BootstrapRootAdminData): Promise<void>;
}
