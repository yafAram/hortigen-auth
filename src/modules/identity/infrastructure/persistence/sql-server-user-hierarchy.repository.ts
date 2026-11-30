
import sql from 'mssql';

import type { UserHierarchyRepositoryPort } from '../../application/ports/user-hierarchy.repository.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

/**
 * Adaptador SQL Server para la jerarquía de usuarios.
 *
 * La relación directa ManagerUserId ya se guarda en Users.
 * Este adaptador materializa el cierre transitivo en UserHierarchy.
 */
export class SqlServerUserHierarchyRepository
  implements UserHierarchyRepositoryPort {

  public async addUserUnderManager(
    managerUserId: string,
    userId: string,
    context: TransactionContext,
  ): Promise<void> {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error('Contexto SQL Server inválido.');
    }

    if (managerUserId === userId) {
      throw new Error('Un usuario no puede ser su propio responsable.');
    }

    const request = new sql.Request(context.transaction);

    request
      .input('managerUserId', sql.UniqueIdentifier, managerUserId)
      .input('userId', sql.UniqueIdentifier, userId);

    await request.query(`
      SET NOCOUNT ON;

      -- Verificar la relación directa almacenada en Users.
      IF NOT EXISTS (
        SELECT 1
        FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
        WHERE [UserId] = @userId
          AND [ManagerUserId] = @managerUserId
      )
      BEGIN
        THROW 51010, 'La relación directa del usuario no es válida.', 1;
      END;

      -- Verificar que el responsable tenga una jerarquía válida.
      IF NOT EXISTS (
        SELECT 1
        FROM [access].[UserHierarchy] WITH (UPDLOCK, HOLDLOCK)
        WHERE [AncestorUserId] = @managerUserId
          AND [DescendantUserId] = @managerUserId
          AND [Depth] = 0
      )
      BEGIN
        THROW 51011, 'El responsable no tiene una jerarquía inicializada.', 1;
      END;

      -- Evitar ciclos.
      IF EXISTS (
        SELECT 1
        FROM [access].[UserHierarchy]
        WHERE [AncestorUserId] = @userId
          AND [DescendantUserId] = @managerUserId
      )
      BEGIN
        THROW 51012, 'La relación produciría un ciclo jerárquico.', 1;
      END;

      -- Copiar todos los antecesores del responsable.
      INSERT INTO [access].[UserHierarchy]
      (
        [AncestorUserId],
        [DescendantUserId],
        [Depth]
      )
      SELECT
        [AncestorUserId],
        @userId,
        [Depth] + 1
      FROM [access].[UserHierarchy] WITH (UPDLOCK, HOLDLOCK)
      WHERE [DescendantUserId] = @managerUserId;

      -- Crear la relación reflexiva del nuevo usuario.
      INSERT INTO [access].[UserHierarchy]
      (
        [AncestorUserId],
        [DescendantUserId],
        [Depth]
      )
      VALUES
      (
        @userId,
        @userId,
        0
      );
    `);
  }
}
