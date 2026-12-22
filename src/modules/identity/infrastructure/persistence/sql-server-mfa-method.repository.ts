
import sql from 'mssql';

import type {
  MfaMethodRepositoryPort,
  CreatePendingMfaMethodInput,
  PendingMfaMethod,
  ConfirmPendingMfaMethodInput,
  VerifiedMfaMethod,
} from '../../application/ports/mfa-method.repository.port.js';


import { MfaMethodAlreadyExistsError } from '../../domain/mfa.errors.js';

import type { TransactionContext } from '../../../../shared/application/ports/transaction-context.port.js';

import type { SqlServerConnection } from '../../../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerTransactionContext } from '../../../../shared/infrastructure/database/sql-server-transaction-context.js';

interface MfaMethodRow {
  MfaMethodId: string;
  UserId: string;
  SecretCiphertext: Buffer;
  EncryptionKeyVersion: string;
  CreatedAtUtc: Date;
}

export class SqlServerMfaMethodRepository
  implements MfaMethodRepositoryPort {

  private static readonly ENROLLMENT_TTL_MINUTES = 10;

  public constructor(
    private readonly database: SqlServerConnection,
  ) {}

  public async createPending(
    input: CreatePendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<void> {
    const transaction = this.getTransaction(context);

    const ciphertextBuffer = Buffer.from(
      input.secretCiphertext,
      'utf8',
    );

    if (
      ciphertextBuffer.length === 0 ||
      ciphertextBuffer.length > 8192
    ) {
      throw new Error('El ciphertext MFA tiene un tamaño inválido.');
    }

    const versionMatch = /^vault:(v\d+):/.exec(
      input.secretCiphertext,
    );

    if (
      !versionMatch ||
      versionMatch[1] !== input.encryptionKeyVersion
    ) {
      throw new Error(
        'La versión de cifrado MFA no coincide con el ciphertext.',
      );
    }

    const request = new sql.Request(transaction);

    request
      .input('userId', sql.UniqueIdentifier, input.userId)
      .input('mfaMethodId', sql.UniqueIdentifier, input.mfaMethodId)
      .input(
        'secretCiphertext',
        sql.VarBinary(sql.MAX),
        ciphertextBuffer,
      )
      .input(
        'encryptionKeyVersion',
        sql.VarChar(100),
        input.encryptionKeyVersion,
      )
      .input(
        'ttlMinutes',
        sql.Int,
        SqlServerMfaMethodRepository.ENROLLMENT_TTL_MINUTES,
      );

    try {
      await request.query(`
        SET NOCOUNT ON;

        UPDATE [identity].[MfaMethods]
        SET [RevokedAtUtc] = SYSUTCDATETIME()
        WHERE [UserId] = @userId
          AND [MethodType] = 'TOTP'
          AND [VerifiedAtUtc] IS NULL
          AND [RevokedAtUtc] IS NULL
          AND [CreatedAtUtc] <
            DATEADD(MINUTE, -@ttlMinutes, SYSUTCDATETIME());

        IF EXISTS (
          SELECT 1
          FROM [identity].[MfaMethods]
            WITH (
              UPDLOCK,
              HOLDLOCK,
              INDEX([IX_MfaMethods_User_Active])
            )
          WHERE [UserId] = @userId
            AND [MethodType] = 'TOTP'
            AND [RevokedAtUtc] IS NULL
        )
        BEGIN
          THROW 51001, 'MFA_METHOD_ALREADY_EXISTS', 1;
        END;

        INSERT INTO [identity].[MfaMethods]
        (
          [MfaMethodId],
          [UserId],
          [MethodType],
          [FriendlyName],
          [SecretCiphertext],
          [EncryptionKeyVersion],
          [LastAcceptedTotpStep],
          [IsPrimary],
          [VerifiedAtUtc]
        )
        VALUES
        (
          @mfaMethodId,
          @userId,
          'TOTP',
          N'Authenticator application',
          @secretCiphertext,
          @encryptionKeyVersion,
          NULL,
          0,
          NULL
        );
      `);
    } catch (error: unknown) {
      if (
        typeof error === 'object' &&
        error !== null &&
        'number' in error &&
        (error as { number?: number }).number === 51001
      ) {
        throw new MfaMethodAlreadyExistsError();
      }

      throw error;
    }
  }
  
  
  public async findVerifiedTotpByUserId(
    userId: string,
  ): Promise<VerifiedMfaMethod | null> {
    const request = this.database.getPool().request();

    request.input(
      'userId',
      sql.UniqueIdentifier,
      userId,
    );

    const result = await request.query<{
      MfaMethodId: string;
      UserId: string;
      SecretCiphertext: Buffer;
      EncryptionKeyVersion: string;
    }>(`
      SELECT TOP (1)
        [MfaMethodId],
        [UserId],
        [SecretCiphertext],
        [EncryptionKeyVersion]
      FROM [identity].[MfaMethods]
      WHERE [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [VerifiedAtUtc] IS NOT NULL
        AND [RevokedAtUtc] IS NULL
        AND [IsPrimary] = 1
      ORDER BY [VerifiedAtUtc] DESC;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    return {
      mfaMethodId: row.MfaMethodId,
      userId: row.UserId,
      secretCiphertext: row.SecretCiphertext.toString('utf8'),
      encryptionKeyVersion: row.EncryptionKeyVersion,
    };
  }

  public async updateLastAcceptedTotpStep(
    mfaMethodId: string,
    userId: string,
    timeStep: number,
    context: TransactionContext,
  ): Promise<boolean> {
    if (
      !Number.isSafeInteger(timeStep) ||
      timeStep < 0
    ) {
      throw new Error('El intervalo TOTP no es válido.');
    }

    const request = new sql.Request(
      this.getTransaction(context),
    );

    request
      .input('mfaMethodId', sql.UniqueIdentifier, mfaMethodId)
      .input('userId', sql.UniqueIdentifier, userId)
      .input('timeStep', sql.BigInt, timeStep);

    const result = await request.query<{ MfaMethodId: string }>(`
      UPDATE [identity].[MfaMethods]
      SET
        [LastAcceptedTotpStep] = @timeStep,
        [LastUsedAtUtc] = SYSUTCDATETIME()
      OUTPUT inserted.[MfaMethodId]
      WHERE [MfaMethodId] = @mfaMethodId
        AND [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [VerifiedAtUtc] IS NOT NULL
        AND [RevokedAtUtc] IS NULL
        AND (
          [LastAcceptedTotpStep] IS NULL
          OR [LastAcceptedTotpStep] < @timeStep
        );
    `);

    return result.recordset.length === 1;
  }


  public async findPendingByUserId(
    userId: string,
    context?: TransactionContext,
  ): Promise<PendingMfaMethod | null> {
    const request = this.createRequest(context);

    request
      .input('userId', sql.UniqueIdentifier, userId)
      .input(
        'ttlMinutes',
        sql.Int,
        SqlServerMfaMethodRepository.ENROLLMENT_TTL_MINUTES,
      );

    const result = await request.query<MfaMethodRow>(`
      SELECT TOP (1)
        [MfaMethodId],
        [UserId],
        [SecretCiphertext],
        [EncryptionKeyVersion],
        [CreatedAtUtc]
      FROM [identity].[MfaMethods]
      WHERE [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [VerifiedAtUtc] IS NULL
        AND [RevokedAtUtc] IS NULL
        AND [CreatedAtUtc] >=
          DATEADD(MINUTE, -@ttlMinutes, SYSUTCDATETIME())
      ORDER BY [CreatedAtUtc] DESC;
    `);

    const row = result.recordset[0];

    if (!row) {
      return null;
    }

    return {
      mfaMethodId: row.MfaMethodId,
      userId: row.UserId,
      secretCiphertext: row.SecretCiphertext.toString('utf8'),
      encryptionKeyVersion: row.EncryptionKeyVersion,
      createdAtUtc: row.CreatedAtUtc,
    };
  }

  public async confirmPending(
    input: ConfirmPendingMfaMethodInput,
    context: TransactionContext,
  ): Promise<boolean> {
    const request = new sql.Request(
      this.getTransaction(context),
    );

    request
      .input('userId', sql.UniqueIdentifier, input.userId)
      .input(
        'mfaMethodId',
        sql.UniqueIdentifier,
        input.mfaMethodId,
      )
      .input('timeStep', sql.BigInt, input.timeStep)
      .input(
        'ttlMinutes',
        sql.Int,
        SqlServerMfaMethodRepository.ENROLLMENT_TTL_MINUTES,
      );

    const result = await request.query<{ Confirmed: boolean }>(`
      SET NOCOUNT ON;

      /*
       * Serializa las operaciones MFA del usuario.
       * El bloqueo se conserva hasta terminar la transacción.
       */
      DECLARE @LockedUserId uniqueidentifier;

      SELECT @LockedUserId = [UserId]
      FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
      WHERE [UserId] = @userId;

      IF @LockedUserId IS NULL
      BEGIN
        SELECT CAST(0 AS bit) AS [Confirmed];
        RETURN;
      END;

      DECLARE @UpdatedMethods TABLE
      (
        [MfaMethodId] uniqueidentifier
      );

      UPDATE [identity].[MfaMethods]
      SET
        [VerifiedAtUtc] = SYSUTCDATETIME(),
        [LastAcceptedTotpStep] = @timeStep,
        [LastUsedAtUtc] = SYSUTCDATETIME()
      OUTPUT inserted.[MfaMethodId]
        INTO @UpdatedMethods([MfaMethodId])
      WHERE [MfaMethodId] = @mfaMethodId
        AND [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [VerifiedAtUtc] IS NULL
        AND [RevokedAtUtc] IS NULL
        AND [CreatedAtUtc] >=
          DATEADD(MINUTE, -@ttlMinutes, SYSUTCDATETIME())
        AND (
          [LastAcceptedTotpStep] IS NULL
          OR [LastAcceptedTotpStep] < @timeStep
        );

      IF NOT EXISTS (SELECT 1 FROM @UpdatedMethods)
      BEGIN
        SELECT CAST(0 AS bit) AS [Confirmed];
        RETURN;
      END;

      /*
       * El método se convierte en principal solamente
       * si el usuario todavía no tiene otro método principal.
       */
      IF NOT EXISTS (
        SELECT 1
        FROM [identity].[MfaMethods]
        WHERE [UserId] = @userId
          AND [IsPrimary] = 1
          AND [RevokedAtUtc] IS NULL
      )
      BEGIN
        UPDATE [identity].[MfaMethods]
        SET [IsPrimary] = 1
        WHERE [MfaMethodId] = @mfaMethodId
          AND [UserId] = @userId;
      END;

      SELECT CAST(1 AS bit) AS [Confirmed];
    `);

    return result.recordset[0]?.Confirmed === true;
  }

  private createRequest(
    context?: TransactionContext,
  ): sql.Request {
    if (context === undefined) {
      return this.database.getPool().request();
    }

    return new sql.Request(this.getTransaction(context));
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
