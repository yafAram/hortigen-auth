
import type {
  FastifyInstance,
  FastifyRequest,
  preHandlerHookHandler,
} from 'fastify';

import type {
  UserSessionRepositoryPort,
} from '../../../modules/identity/application/ports/user-session.repository.port.js';

import type {
  AuthenticatedPrincipal,
  TokenVerifierPort,
} from '../../application/ports/token-verifier.port.js';

import {
  TokenVerificationUnavailableError,
  TokenVerificationError,
} from '../../infrastructure/cryptography/rs256-jwt-token-verifier.js';

import { HttpError } from './http-error.js';

/**
 * Extensión de Fastify para almacenar el principal autenticado.
 */
declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthenticatedPrincipal | null;
  }

  interface FastifyInstance {
    security: SecurityGuards;
  }
}

export interface SecurityGuards {
  readonly authenticate: preHandlerHookHandler;

  requirePermissions(
    ...permissions: string[]
  ): preHandlerHookHandler;
}

/**
 * Extrae exclusivamente un Bearer JWT correctamente formado.
 */
function extractBearerToken(
  request: FastifyRequest,
): string {
  const authorization = request.headers.authorization;

  if (
    typeof authorization !== 'string' ||
    authorization.length > 8192
  ) {
    throw HttpError.unauthorized();
  }

  const match =
    /^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(
      authorization,
    );

  if (!match?.[1]) {
    throw HttpError.unauthorized();
  }

  return match[1];
}

/**
 * Construye los guards HTTP.
 *
 * authenticate:
 * - Verifica la firma y los claims del JWT.
 * - Comprueba que la sesión exista y permanezca activa.
 * - Establece request.auth.
 *
 * requirePermissions:
 * - Exige que el principal autenticado tenga todos
 *   los permisos solicitados.
 */
export function createSecurityGuards(
  tokenVerifier: TokenVerifierPort,
  sessions: UserSessionRepositoryPort | null,
): SecurityGuards {
  const authenticate: preHandlerHookHandler = async (
    request,
  ) => {
    /*
     * Sin repositorio de sesiones no es posible garantizar
     * que el token pertenezca a una sesión vigente.
     *
     * Se rechaza el acceso sin intentar autenticar.
     */
    if (!sessions) {
      throw HttpError.serviceUnavailable();
    }

    const token = extractBearerToken(request);

    try {
      const principal = await tokenVerifier.verify(token);

      const active = await sessions.isActive(
        principal.sessionId,
        principal.subject,
      );

      if (!active) {
        throw HttpError.unauthorized();
      }

      request.auth = principal;
    } catch (error: unknown) {
      if (
        error instanceof TokenVerificationUnavailableError
      ) {
        throw HttpError.serviceUnavailable();
      }

      if (
        error instanceof TokenVerificationError ||
        error instanceof HttpError
      ) {
        throw HttpError.unauthorized();
      }

      /*
       * Los errores de SQL u otra infraestructura
       * no deben convertirse en errores 401.
       * Se propagan al manejador global de errores.
       */
      throw error;
    }
  };

  const requirePermissions = (
    ...permissions: string[]
  ): preHandlerHookHandler => {
    if (
      permissions.length === 0 ||
      permissions.some(
        (permission) =>
          permission.trim().length === 0 ||
          permission.length > 128,
      )
    ) {
      throw new Error(
        'La política de autorización requiere permisos válidos.',
      );
    }

    return async (request) => {
      const principal = request.auth;

      if (!principal) {
        throw HttpError.unauthorized();
      }

      const hasAllPermissions = permissions.every(
        (permission) =>
          principal.permissions.includes(permission),
      );

      if (!hasAllPermissions) {
        throw HttpError.forbidden();
      }
    };
  };

  return {
    authenticate,
    requirePermissions,
  };
}
