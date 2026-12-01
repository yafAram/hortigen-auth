/** Errores de negocio del módulo Identity. */
export class InvalidUserDataError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'InvalidUserDataError';
  }
}

export class EmailAlreadyExistsError extends Error {
  public constructor() {
    super('Ya existe una cuenta asociada al correo proporcionado.');
    this.name = 'EmailAlreadyExistsError';
  }
}

export class RootAdminAlreadyBootstrappedError extends Error {
  public constructor() {
    super('El administrador raíz ya fue inicializado.');
    this.name = 'RootAdminAlreadyBootstrappedError';
  }
}

export class RootAdminRoleNotConfiguredError extends Error {
  public constructor() {
    super('No existe un rol ROOT_ADMIN activo en access.Roles.');
    this.name = 'RootAdminRoleNotConfiguredError';
  }
}


export class UserNotEligibleToCreateUsersError extends Error {
  public constructor() {
    super('El usuario responsable no está habilitado para administrar usuarios.');
    this.name = 'UserNotEligibleToCreateUsersError';
  }
}

export class UserNotFoundError extends Error {
  public constructor() {
    super('El usuario solicitado no existe.');
    this.name = 'UserNotFoundError';
  }
}
