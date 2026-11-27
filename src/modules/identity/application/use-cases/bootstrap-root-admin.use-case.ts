import { randomUUID } from 'node:crypto';
import type { PasswordHasherPort } from '../ports/password-hasher.port.js';
import type { RootAdminBootstrapPort } from '../ports/root-admin-bootstrap.port.js';
import { InvalidUserDataError } from '../../domain/identity.errors.js';
import { User } from '../../domain/user.entity.js';

export interface BootstrapRootAdminInput {
  readonly email: string;
  readonly displayName: string;
  readonly password: string;
}

export interface BootstrapRootAdminOutput {
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly status: 'MFA_ENROLLMENT_REQUIRED';
}

/** Caso de uso ejecutado una sola vez desde el proceso local de bootstrap. */
export class BootstrapRootAdminUseCase {
  public constructor(
    private readonly passwordHasher: PasswordHasherPort,
    private readonly bootstrapPort: RootAdminBootstrapPort
  ) {}

  public async execute(input: BootstrapRootAdminInput): Promise<BootstrapRootAdminOutput> {
    this.validatePassword(input.password);

    const user = User.create({
      id: randomUUID(),
      email: input.email,
      displayName: input.displayName,
      status: 'MFA_ENROLLMENT_REQUIRED'
    });

    const passwordHash = await this.passwordHasher.hash(input.password);

    await this.bootstrapPort.bootstrap({
      userId: user.id,
      email: user.email,
      normalizedEmail: user.normalizedEmail,
      displayName: user.displayName,
      passwordHash
    });

    return {
      userId: user.id,
      email: user.email,
      displayName: user.displayName,
      status: 'MFA_ENROLLMENT_REQUIRED'
    };
  }

  private validatePassword(password: string): void {
    // Se mide también en bytes para limitar entradas desproporcionadas sin
    // imponer reglas artificiales de composición de caracteres.
    const byteLength = Buffer.byteLength(password, 'utf8');
    if (password.length < 12 || byteLength > 1024) {
      throw new InvalidUserDataError(
        'La contraseña debe tener al menos 12 caracteres y no superar 1024 bytes UTF-8.'
      );
    }
  }
}
