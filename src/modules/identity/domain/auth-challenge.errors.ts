/**
 * Motivos internos por los que un desafío puede ser rechazado.
 *
 * IMPORTANTE: estos valores se usan únicamente para auditoría
 * y diagnóstico. Nunca deben exponerse al cliente HTTP, porque
 * permitirían distinguir tokens inexistentes, vencidos o consumidos.
 */
export type AuthChallengeRejectionReason =
  | 'MALFORMED_TOKEN'
  | 'NOT_FOUND'
  | 'ALREADY_CONSUMED'
  | 'EXPIRED'
  | 'ATTEMPTS_EXCEEDED'
  | 'WRONG_TYPE'
  | 'REQUIREMENT_NOT_MET'
  | 'CONSUMPTION_CONFLICT';

/**
 * Error genérico para cualquier desafío no utilizable.
 *
 * El mensaje público es idéntico para todos los motivos.
 */
export class InvalidAuthChallengeError extends Error {
  public constructor(
    public readonly reason: AuthChallengeRejectionReason,
  ) {
    super('El desafío de autenticación no es válido o ha vencido.');
    this.name = 'InvalidAuthChallengeError';
  }
}

/**
 * Códigos de la política de contraseñas.
 *
 * Es seguro devolverlos al cliente: no revelan información
 * sobre cuentas ni sobre el estado del desafío.
 */
export type NewPasswordViolation =
  | 'PASSWORD_TOO_SHORT'
  | 'PASSWORD_TOO_LONG'
  | 'PASSWORD_BLANK'
  | 'PASSWORD_REUSED'
  | 'PASSWORD_CONTAINS_EMAIL';

const NEW_PASSWORD_MESSAGES: Readonly<Record<NewPasswordViolation, string>> = {
  PASSWORD_TOO_SHORT: 'La nueva contraseña debe tener al menos 12 caracteres.',
  PASSWORD_TOO_LONG: 'La nueva contraseña no puede superar 1024 bytes UTF-8.',
  PASSWORD_BLANK: 'La nueva contraseña no puede estar compuesta solo por espacios.',
  PASSWORD_REUSED: 'La nueva contraseña debe ser distinta de la contraseña actual.',
  PASSWORD_CONTAINS_EMAIL: 'La nueva contraseña no puede contener tu correo electrónico.',
};

export class InvalidNewPasswordError extends Error {
  public constructor(
    public readonly violation: NewPasswordViolation,
  ) {
    super(NEW_PASSWORD_MESSAGES[violation]);
    this.name = 'InvalidNewPasswordError';
  }
}
