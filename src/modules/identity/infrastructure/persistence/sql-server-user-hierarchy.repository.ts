
import sql from 'mssql';

import type { UserHierarchyRepositoryPort } from '../../application/ports/user-hierarchy.repository.port.js';
import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

/**
 * Adaptador SQL Server para la jerarquía de usuarios.
 *
 * Las escrituras se realizan mediante un procedimiento almacenado
 * con permisos específicos, evitando conceder escritura directa
 * sobre access.UserHierarchy al usuario de ejecución.
 *
 * La operación utiliza la misma transacción que el caso de uso
 * de creación de usuarios.
 */
export class SqlServerUserHierarchyRepository
  implements UserHierarchyRepositoryPort {

  private static readonly PROCEDURE_NAME =
    'access.AddUserUnderManager';

  /**
   * Agrega un usuario como descendiente de su responsable.
   *
   * @param managerUserId Identificador del responsable.
   * @param userId Identificador del nuevo usuario.
   * @param context Contexto de la transacción SQL Server.
   */
  public async addUserUnderManager(
    managerUserId: string,
    userId: string,
    context: TransactionContext,
  ): Promise<void> {

    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    if (managerUserId === userId) {
      throw new Error(
        'Un usuario no puede ser su propio responsable.',
      );
    }

    const request = new sql.Request(context.transaction);

    request
      .input(
        'ManagerUserId',
        sql.UniqueIdentifier,
        managerUserId,
      )
      .input(
        'UserId',
        sql.UniqueIdentifier,
        userId,
      );

    await request.execute(
      SqlServerUserHierarchyRepository.PROCEDURE_NAME,
    );
  }
}
