
import sql from 'mssql';

import type {
  UserAuthorization,
  UserAuthorizationRepositoryPort,
} from '../../application/ports/user-authorization.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface AuthorizationRow {
  Kind: 'ROLE' | 'PERMISSION';
  Code: string;
}

/**
 * Adaptador SQL Server para consultar los roles y permisos
 * efectivos de un usuario.
 */
export class SqlServerUserAuthorizationRepository
  implements UserAuthorizationRepositoryPort {

  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async findEffectiveAuthorization(
    userId: string,
    context: TransactionContext,
  ): Promise<UserAuthorization> {
    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
        userId,
      )
    ) {
      throw new Error('El identificador de usuario no es válido.');
    }

    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción no pertenece a SQL Server.',
      );
    }

    const request = new sql.Request(context.transaction);

    request.input(
      'userId',
      sql.UniqueIdentifier,
      userId,
    );

    const result = await request.query<AuthorizationRow>(`
      SET NOCOUNT ON;

      /*
       * Roles asignados y vigentes.
       */
      SELECT DISTINCT
        CAST('ROLE' AS varchar(20)) AS [Kind],
        r.[Code] AS [Code]
      FROM [access].[RoleAssignments] AS ra
      INNER JOIN [access].[Roles] AS r
        ON r.[RoleId] = ra.[RoleId]
      WHERE ra.[UserId] = @userId
        AND ra.[RevokedAtUtc] IS NULL
        AND (
          ra.[ExpiresAtUtc] IS NULL
          OR ra.[ExpiresAtUtc] > SYSUTCDATETIME()
        )
        AND r.[IsActive] = 1

      UNION ALL

      /*
       * Permisos asociados a los roles vigentes.
       */
      SELECT DISTINCT
        CAST('PERMISSION' AS varchar(20)) AS [Kind],
        p.[Code] AS [Code]
      FROM [access].[RoleAssignments] AS ra
      INNER JOIN [access].[Roles] AS r
        ON r.[RoleId] = ra.[RoleId]
      INNER JOIN [access].[RolePermissions] AS rp
        ON rp.[RoleId] = r.[RoleId]
      INNER JOIN [access].[Permissions] AS p
        ON p.[PermissionId] = rp.[PermissionId]
      WHERE ra.[UserId] = @userId
        AND ra.[RevokedAtUtc] IS NULL
        AND (
          ra.[ExpiresAtUtc] IS NULL
          OR ra.[ExpiresAtUtc] > SYSUTCDATETIME()
        )
        AND r.[IsActive] = 1
        AND p.[IsActive] = 1;
    `);

    const roles = new Set<string>();
    const permissions = new Set<string>();

    for (const row of result.recordset) {
      if (row.Kind === 'ROLE') {
        roles.add(row.Code);
      } else if (row.Kind === 'PERMISSION') {
        permissions.add(row.Code);
      }
    }

    return {
      roles: [...roles].sort(),
      permissions: [...permissions].sort(),
    };
  }
}
