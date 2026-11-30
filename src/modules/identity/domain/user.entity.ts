
import { InvalidUserDataError } from './identity.errors.js';
import type { UserStatus } from './user-status.js';

export interface CreateUserProps {
  readonly id: string;
  readonly email: string;
  readonly displayName: string;
  readonly status: UserStatus;
  readonly managerUserId?: string | null;
}

/**
 * Entidad de dominio User.
 *
 * No depende de Fastify, SQL Server ni bibliotecas externas.
 */
export class User {
  private constructor(
    public readonly id: string,
    public readonly email: string,
    public readonly normalizedEmail: string,
    public readonly displayName: string,
    public readonly status: UserStatus,
    public readonly managerUserId: string | null,
  ) {}

  public static create(props: CreateUserProps): User {
    const email = props.email.trim();
    const displayName = props.displayName.trim();
    const managerUserId = props.managerUserId ?? null;

    if (!props.id || props.id.length > 36) {
      throw new InvalidUserDataError(
        'El identificador del usuario no es válido.',
      );
    }

    if (
      email.length === 0 ||
      email.length > 320 ||
      !/^\S+@\S+\.\S+$/.test(email)
    ) {
      throw new InvalidUserDataError(
        'El correo electrónico no es válido.',
      );
    }

    if (
      displayName.length < 2 ||
      displayName.length > 160
    ) {
      throw new InvalidUserDataError(
        'El nombre debe tener entre 2 y 160 caracteres.',
      );
    }

    if (
      managerUserId !== null &&
      (
        managerUserId.length > 36 ||
        managerUserId === props.id
      )
    ) {
      throw new InvalidUserDataError(
        'El administrador responsable no es válido.',
      );
    }

    return new User(
      props.id,
      email,
      email.toLocaleLowerCase('en-US'),
      displayName,
      props.status,
      managerUserId,
    );
  }
}
