
export class MfaEnrollmentNotAllowedError extends Error {
  public constructor() {
    super('El usuario no puede iniciar una inscripción MFA.');
    this.name = 'MfaEnrollmentNotAllowedError';
  }
}

export class MfaMethodAlreadyExistsError extends Error {
  public constructor() {
    super('El usuario ya tiene un método TOTP activo o pendiente.');
    this.name = 'MfaMethodAlreadyExistsError';
  }
}

export class MfaEnrollmentExpiredError extends Error {
  public constructor() {
    super('La inscripción MFA ha vencido o no existe.');
    this.name = 'MfaEnrollmentExpiredError';
  }
}

export class InvalidTotpCodeError extends Error {
  public constructor() {
    super('El código TOTP no es válido.');
    this.name = 'InvalidTotpCodeError';
  }
}
