
import sql from 'mssql';

import type {
  AuthChallengeRecord,
  AuthChallengeRepositoryPort,
  AuthChallengeType,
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

interface AuthChallengeStateRow {
  ChallengeId: string;
  UserId: string;
  ChallengeType: string;
  FailedAttempts: number;
  MaxAttempts: number;
  IsConsumed: boolean;
  IsExpired: boolean;
}

const CHALLENGE_TYPES: readonly AuthChallengeType[] = [
  'PASSWORD_CHANGE',
  'MFA_ENROLLMENT',
  'LOGIN_MFA',
];

/**
 * Adaptador SQL Server para identity.AuthChallenges.
 */
export class SqlServerAuthChallengeRepository
  implements AuthChallengeRepositoryPort {

/**
 * Tiempo de vida de cada tipo de desafío, expresado en minutos.
 *
 * MFA dispone de más tiempo para facilitar el uso de aplicaciones
 * autenticadoras sin prolongar innecesariamente otros desafíos.
 */
private static readonly TTL_MINUTES_BY_TYPE: Readonly<
  Record<AuthChallengeType, number>
> = {
  PASSWORD_CHANGE: 5,
  MFA_ENROLLMENT: 10,
  LOGIN_MFA: 10,
};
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
  SqlServerAuthChallengeRepository.TTL_MINUTES_BY_TYPE[input.challengeType],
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


  /**
   * Consulta preliminar de un desafío sin adquirir bloqueos.
   *
   * El resultado solo permite preparar operaciones externas.
   * La validación definitiva se realiza posteriormente mediante
   * findByTokenHashForUpdate dentro de una transacción.
   */
  public async findByTokenHash(
    tokenHash: Buffer,
  ): Promise<AuthChallengeRecord | null> {
    this.assertTokenHash(tokenHash);

    const request = this.database.getPool().request();

    request.input('tokenHash', sql.Binary, tokenHash);

    const result = await request.query<AuthChallengeStateRow>(`
      SET NOCOUNT ON;

      SELECT TOP (1)
        c.[ChallengeId] AS ChallengeId,
        c.[UserId] AS UserId,
        c.[ChallengeType] AS ChallengeType,
        c.[FailedAttempts] AS FailedAttempts,
        c.[MaxAttempts] AS MaxAttempts,
        CAST(
          CASE
            WHEN c.[ConsumedAtUtc] IS NOT NULL THEN 1
            ELSE 0
          END AS bit
        ) AS IsConsumed,
        CAST(
          CASE
            WHEN c.[ExpiresAtUtc] <= SYSUTCDATETIME() THEN 1
            ELSE 0
          END AS bit
        ) AS IsExpired
      FROM [identity].[AuthChallenges] AS c
      WHERE c.[TokenHash] = @tokenHash;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    if (
      !CHALLENGE_TYPES.includes(
        row.ChallengeType as AuthChallengeType,
      )
    ) {
      throw new Error(
        'El tipo de desafío almacenado no está permitido.',
      );
    }

    return {
      challengeId: row.ChallengeId,
      userId: row.UserId,
      challengeType: row.ChallengeType as AuthChallengeType,
      failedAttempts: row.FailedAttempts,
      maxAttempts: row.MaxAttempts,
      isConsumed: row.IsConsumed,
      isExpired: row.IsExpired,
    };
  }


  public async findByTokenHashForUpdate(
    tokenHash: Buffer,
    context: TransactionContext,
  ): Promise<AuthChallengeRecord | null> {
    const transaction = this.getTransaction(context);

    this.assertTokenHash(tokenHash);

    const request = new sql.Request(transaction);

    request.input('tokenHash', sql.Binary, tokenHash);

    /*
     * Orden de bloqueo: Users -> AuthChallenges.
     *
     * create() y el login ya bloquean primero la fila del usuario y
     * después tocan sus desafíos. Respetar el mismo orden evita
     * interbloqueos entre un login y la finalización de un desafío.
     * UserId es inmutable para un desafío, por lo que leerlo sin
     * bloqueo para decidir qué usuario bloquear es seguro.
     *
     * UPDLOCK + ROWLOCK en el desafío: una segunda solicitud con el
     * mismo token espera hasta que la primera confirme o revierta y
     * después lee el estado definitivo.
     *
     * La vigencia se calcula con SYSUTCDATETIME() del servidor SQL.
     */
    const result = await request.query<AuthChallengeStateRow>(`
      SET NOCOUNT ON;

      DECLARE @OwnerUserId uniqueidentifier;

      SELECT TOP (1) @OwnerUserId = [UserId]
      FROM [identity].[AuthChallenges]
      WHERE [TokenHash] = @tokenHash;

      IF @OwnerUserId IS NOT NULL
      BEGIN
        SELECT @OwnerUserId = [UserId]
        FROM [identity].[Users] WITH (UPDLOCK, ROWLOCK)
        WHERE [UserId] = @OwnerUserId;
      END;

      SELECT TOP (1)
        c.[ChallengeId]    AS ChallengeId,
        c.[UserId]         AS UserId,
        c.[ChallengeType]  AS ChallengeType,
        c.[FailedAttempts] AS FailedAttempts,
        c.[MaxAttempts]    AS MaxAttempts,
        CAST(
          CASE WHEN c.[ConsumedAtUtc] IS NOT NULL THEN 1 ELSE 0 END
          AS bit
        ) AS IsConsumed,
        CAST(
          CASE WHEN c.[ExpiresAtUtc] <= SYSUTCDATETIME() THEN 1 ELSE 0 END
          AS bit
        ) AS IsExpired
      FROM [identity].[AuthChallenges] AS c WITH (UPDLOCK, ROWLOCK)
      WHERE c.[TokenHash] = @tokenHash;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    if (!CHALLENGE_TYPES.includes(row.ChallengeType as AuthChallengeType)) {
      throw new Error(
        `El tipo de desafío almacenado no está permitido: ${row.ChallengeType}.`,
      );
    }

    return {
      challengeId: row.ChallengeId,
      userId: row.UserId,
      challengeType: row.ChallengeType as AuthChallengeType,
      failedAttempts: row.FailedAttempts,
      maxAttempts: row.MaxAttempts,
      isConsumed: row.IsConsumed,
      isExpired: row.IsExpired,
    };
  }

  public async registerFailedAttempt(
    challengeId: string,
    context: TransactionContext,
  ): Promise<void> {
    const transaction = this.getTransaction(context);

    const request = new sql.Request(transaction);

    request.input('challengeId', sql.UniqueIdentifier, challengeId);

    /*
     * La condición FailedAttempts < MaxAttempts evita superar
     * CK_AuthChallenges_Attempts y no altera desafíos ya cerrados.
     */
    await request.query(`
      UPDATE [identity].[AuthChallenges]
      SET [FailedAttempts] = [FailedAttempts] + 1
      WHERE [ChallengeId] = @challengeId
        AND [ConsumedAtUtc] IS NULL
        AND [FailedAttempts] < [MaxAttempts];
    `);
  }

  public async consume(
    challengeId: string,
    context: TransactionContext,
  ): Promise<boolean> {
    const transaction = this.getTransaction(context);

    const request = new sql.Request(transaction);

    request.input('challengeId', sql.UniqueIdentifier, challengeId);

    /*
     * Consumo atómico: el UPDATE solo afecta una fila si el desafío
     * sigue sin consumir, vigente y con intentos disponibles.
     * No se usa SET NOCOUNT ON para poder leer rowsAffected.
     */
    const result = await request.query(`
      UPDATE [identity].[AuthChallenges]
      SET [ConsumedAtUtc] = SYSUTCDATETIME()
      WHERE [ChallengeId] = @challengeId
        AND [ConsumedAtUtc] IS NULL
        AND [ExpiresAtUtc] > SYSUTCDATETIME()
        AND [FailedAttempts] < [MaxAttempts];
    `);

    return result.rowsAffected[0] === 1;
  }

  private assertTokenHash(tokenHash: Buffer): void {
    if (!Buffer.isBuffer(tokenHash) || tokenHash.length !== 32) {
      throw new Error(
        'El hash del desafío debe contener exactamente 32 bytes.',
      );
    }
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
