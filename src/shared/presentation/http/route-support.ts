import type { FastifyInstance, FastifyRequest } from 'fastify';

import { EmailAlreadyExistsError, InvalidUserDataError } from '../../../modules/identity/domain/identity.errors.js';
import { DomainError, type DomainErrorKind } from '../../domain/domain.errors.js';
import { HttpError } from './http-error.js';

const STATUS: Record<DomainErrorKind, readonly [number, string]> = {
  INVALID: [400, 'Bad Request'],
  FORBIDDEN: [403, 'Forbidden'],
  NOT_FOUND: [404, 'Not Found'],
  CONFLICT: [409, 'Conflict'],
};

export const uuid = {
  type: 'string',
  pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
} as const;

export const text = (minLength: number, maxLength: number) => ({ type: 'string', minLength, maxLength }) as const;

export const object = (
  properties: Record<string, unknown>,
  required: readonly string[] = [],
  extra: Record<string, unknown> = {},
) => ({ type: 'object', additionalProperties: false, properties, required: [...required], ...extra });

export const params = (...names: string[]) =>
  object(Object.fromEntries(names.map((name) => [name, uuid])), names);

export function guard(app: FastifyInstance, permission: string) {
  return [app.security.authenticate, app.security.requirePermissions(permission)];
}

export function actorOf(request: FastifyRequest): string {
  if (!request.auth) {
    throw HttpError.unauthorized();
  }

  return request.auth.subject;
}

/** Ejecuta un caso de uso y traduce errores de dominio a HTTP. */
export async function respond<T>(operation: Promise<T>): Promise<{ success: true; data: T }> {
  try {
    return { success: true, data: await operation };
  } catch (error) {
    if (error instanceof DomainError) {
      const [status, label] = STATUS[error.kind];
      throw new HttpError(status, error.message, label);
    }

    if (error instanceof InvalidUserDataError) {
      throw new HttpError(400, error.message, 'Bad Request');
    }

    if (error instanceof EmailAlreadyExistsError) {
      throw HttpError.conflict();
    }

    throw error;
  }
}
