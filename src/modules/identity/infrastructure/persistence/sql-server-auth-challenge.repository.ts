
import sql from 'mssql';

import type {
  AuthChallengeRepositoryPort,
  CreateAuthChallengeInput,
  CreatedAuthChallenge,
} from '../../application/ports/auth-challenge.repository.port.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface AuthChallengeRow {
  ChallengeId: string;
  ExpiresAtUtc: Date;
}

/**
 * Adaptador SQL Server para identity.AuthChallenges.
 */
export class SqlServerAuthChallengeRepository
  implements AuthChallengeRepositoryPort {

  private static readonly TTL_MINUTES = 5;

  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async create(
    input: CreateAuthChallengeInput,
    context: TransactionContext,
  ): Promise<CreatedAuthChallenge> {
    const transaction = this.getTransaction(context);

    if (
      !Buffer.isBuffer(input.tokenHash) ||
      input.tokenHash.length !== 32
    ) {
      throw new Error(
        'El hash del desafío debe contener exactamente 32 bytes.',
      );
    }

    const request = new sql.Request(transaction);

    request
      .input('userId', sql.UniqueIdentifier, input.userId)
      .input(
        'challengeType',
        sql.VarChar(30),
        input.challengeType,
      )
      .input('tokenHash', sql.Binary, input.tokenHash)
      .input(
        'ttlMinutes',
        sql.Int,
        SqlServerAuthChallengeRepository.TTL_MINUTES,
      );

    const result = await request.query<AuthChallengeRow>(`
      SET NOCOUNT ON;

      /*
       * Serializa la emisión de desafíos para el usuario.
       * El bloqueo permanece activo hasta finalizar la transacción.
       */
      DECLARE @LockedUserId uniqueidentifier;

      SELECT @LockedUserId = [UserId]
      FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;

      IF @LockedUserId IS NULL
      BEGIN
        THROW 51020, 'AUTH_CHALLENGE_USER_NOT_FOUND', 1;
      END;

      /*
       * Invalida los desafíos anteriores del mismo tipo.
       */
      UPDATE [identity].[AuthChallenges]
      SET [ConsumedAtUtc] = SYSUTCDATETIME()
      WHERE [UserId] = @userId
        AND [ChallengeType] = @challengeType
        AND [ConsumedAtUtc] IS NULL;

      /*
       * El token original nunca se almacena.
       * Solo se persiste su hash SHA-256.
       */
      INSERT INTO [identity].[AuthChallenges]
      (
        [UserId],
        [ChallengeType],
        [TokenHash],
        [CreatedAtUtc],
        [ExpiresAtUtc],
        [FailedAttempts],
        [MaxAttempts]
      )
      OUTPUT
        inserted.[ChallengeId],
        inserted.[ExpiresAtUtc]
      VALUES
      (
        @userId,
        @challengeType,
        @tokenHash,
        SYSUTCDATETIME(),
        DATEADD(MINUTE, @ttlMinutes, SYSUTCDATETIME()),
        0,
        5
      );
    `);

    const row = result.recordset[0];

    if (!row) {
      throw new Error(
        'SQL Server no devolvió el desafío recién creado.',
      );
    }

    return {
      challengeId: row.ChallengeId,
      expiresAtUtc: row.ExpiresAtUtc,
    };
  }

  private getTransaction(
    context: TransactionContext,
  ): sql.Transaction {
    if (!(context instanceof SqlServerTransactionContext)) {
      throw new Error(
        'El contexto de transacción proporcionado no pertenece a SQL Server.',
      );
    }

    return context.transaction;
  }
}
