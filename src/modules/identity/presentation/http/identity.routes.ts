
import type {
  FastifyInstance,
  FastifyRequest,
} from 'fastify';

import type { IdentityHttpDependencies } from '../../../../app/composition-root/create-identity-http-dependencies.js';

import {
  EmailAlreadyExistsError,
  InvalidUserDataError,
  UserNotEligibleToCreateUsersError,
} from '../../domain/identity.errors.js';

import { HttpError } from '../../../../shared/presentation/http/http-error.js';

interface CreateUserBody {
  email: string;
  displayName: string;
  temporaryPassword: string;
}

/**
 * Rutas HTTP del módulo Identity.
 */
export async function registerIdentityRoutes(
  app: FastifyInstance,
  dependencies: IdentityHttpDependencies,
): Promise<void> {
  app.post<{ Body: CreateUserBody }>(
    '/users',
    {
      preHandler: [
        app.security.authenticate,
        app.security.requirePermissions('users.create'),
      ],

      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: [
            'email',
            'displayName',
            'temporaryPassword',
          ],
          properties: {
            email: {
              type: 'string',
              minLength: 5,
              maxLength: 320,
              pattern: '^\\S+@\\S+\\.\\S+$',
            },
            displayName: {
              type: 'string',
              minLength: 2,
              maxLength: 160,
            },
            temporaryPassword: {
              type: 'string',
              minLength: 12,
              maxLength: 1024,
            },
          },
        },
      },
    },
    async (
      request: FastifyRequest<{ Body: CreateUserBody }>,
      reply,
    ) => {
      const principal = request.auth;

      if (!principal) {
        throw HttpError.unauthorized();
      }

      try {
        const result = await dependencies.createUser.execute({
          actorUserId: principal.subject,
          email: request.body.email,
          displayName: request.body.displayName,
          temporaryPassword: request.body.temporaryPassword,
        });

        return reply.code(201).send({
          success: true,
          data: result,
        });
      } catch (error) {
        if (error instanceof InvalidUserDataError) {
          throw HttpError.badRequest();
        }

        if (error instanceof EmailAlreadyExistsError) {
          throw HttpError.conflict();
        }

        if (error instanceof UserNotEligibleToCreateUsersError) {
          throw HttpError.forbidden();
        }

        throw error;
      }
    },
  );
}
