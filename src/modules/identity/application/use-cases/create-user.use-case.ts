
import { randomUUID } from 'node:crypto';

import type { PasswordHasherPort } from '../ports/password-hasher.port.js';
import type { UserRepositoryPort } from '../ports/user.repository.port.js';
import type { UserCredentialRepositoryPort } from '../ports/user-credential.repository.port.js';
import type { UserHierarchyRepositoryPort } from '../ports/user-hierarchy.repository.port.js';

import type { SecurityAuditPort } from '../../../../shared/application/ports/security-audit.port.js';
import type { UnitOfWorkPort } from '../../../../shared/application/ports/unit-of-work.port.js';

import { User } from '../../domain/user.entity.js';

import {
  EmailAlreadyExistsError,
  InvalidUserDataError,
  UserNotEligibleToCreateUsersError,
} from '../../domain/identity.errors.js';

export interface CreateUserInput {
  readonly actorUserId: string;
  readonly email: string;
  readonly displayName: string;
  readonly temporaryPassword: string;
}

export interface CreateUserOutput {
  readonly userId: string;
  readonly email: string;
  readonly displayName: string;
  readonly status: string;
  readonly managerUserId: string;
}

export interface CreateUserDependencies {
  readonly users: UserRepositoryPort;
  readonly credentials: UserCredentialRepositoryPort;
  readonly hierarchy: UserHierarchyRepositoryPort;
  readonly audit: SecurityAuditPort;
  readonly unitOfWork: UnitOfWorkPort;
  readonly passwordHasher: PasswordHasherPort;
}

/**
 * Caso de uso de creación de usuarios.
 *
 * Crea usuario, credencial, jerarquía y auditoría
 * dentro de una única transacción.
 */
export class CreateUserUseCase {
  public constructor(
    private readonly dependencies: CreateUserDependencies,
  ) {}

  public async execute(
    input: CreateUserInput,
  ): Promise<CreateUserOutput> {
    this.validatePassword(input.temporaryPassword);

    const userId = randomUUID();

    const user = User.create({
      id: userId,
      email: input.email,
      displayName: input.displayName,
      status: 'MFA_ENROLLMENT_REQUIRED',
      managerUserId: input.actorUserId,
    });

    // El cálculo criptográfico se realiza antes de abrir la transacción.
    const passwordHash = await this.dependencies.passwordHasher.hash(
      input.temporaryPassword,
    );

    const correlationId = randomUUID();

    await this.dependencies.unitOfWork.execute(async (context) => {
      const actor = await this.dependencies.users.findById(
        input.actorUserId,
        context,
      );

      if (!actor || actor.status !== 'ACTIVE') {
        throw new UserNotEligibleToCreateUsersError();
      }

      const emailExists =
        await this.dependencies.users.existsByNormalizedEmail(
          user.normalizedEmail,
          context,
        );

      if (emailExists) {
        throw new EmailAlreadyExistsError();
      }

      await this.dependencies.users.save(user, context);

      await this.dependencies.credentials.save(
        {
          userId: user.id,
          passwordHash,
          passwordAlgorithm: 'ARGON2ID',
          mustChangePassword: true,
        },
        context,
      );

      await this.dependencies.hierarchy.addUserUnderManager(
        actor.id,
        user.id,
        context,
      );

      await this.dependencies.audit.record(
        {
          actorUserId: actor.id,
          eventType: 'IDENTITY.USER_CREATED',
          resourceType: 'USER',
          resourceId: user.id,
          result: 'SUCCESS',
          correlationId,
          metadata: {
            managerUserId: actor.id,
            initialStatus: user.status,
          },
        },
        context,
      );
    });

    return {
      userId: user.id,
      email: user.email,
      displayName: user.displayName,
      status: user.status,
      managerUserId: input.actorUserId,
    };
  }

  private validatePassword(password: string): void {
    const byteLength = Buffer.byteLength(password, 'utf8');

    if (password.length < 12 || byteLength > 1024) {
      throw new InvalidUserDataError(
        'La contraseña temporal debe tener al menos 12 caracteres y no superar 1024 bytes UTF-8.',
      );
    }
  }
}
