import sql from 'mssql';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';
import { runSql } from '../../../../shared/infrastructure/database/sql-server-query.js';
import type { HierarchyQueryPort } from '../../application/ports/hierarchy-query.port.js';

export class SqlServerHierarchyQueryRepository implements HierarchyQueryPort {
  public async isDescendant(ancestorUserId: string, userId: string, context: TransactionContext): Promise<boolean> {
    const rows = await runSql(context, `
      SELECT 1 AS [Found] FROM [access].[UserHierarchy]
      WHERE [AncestorUserId] = @ancestor AND [DescendantUserId] = @userId;`,
      { ancestor: [sql.UniqueIdentifier, ancestorUserId], userId: [sql.UniqueIdentifier, userId] });

    return rows.length > 0;
  }
}
