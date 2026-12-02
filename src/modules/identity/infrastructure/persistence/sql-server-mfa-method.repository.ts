
import sql from 'mssql';

import type {
  MfaMethodRepositoryPort,
  CreatePendingMfaMethodInput,
  PendingMfaMethod,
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

/**
 * Adaptador SQL Server para persistencia de métodos MFA.
 *
 * Las reglas de negocio permanecen en los casos de uso.
 * Este adaptador garantiza las condiciones de persistencia
 * y concurrencia necesarias para proteger las inscripciones.
 */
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
      throw new Error(
        'El ciphertext MFA tiene un tamaño inválido.',
      );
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
      .input(
        'mfaMethodId',
        sql.UniqueIdentifier,
        input.mfaMethodId,
      )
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

    /*
     * HOLDLOCK mantiene bloqueado el rango de claves durante
     * la transacción. UPDLOCK evita que dos solicitudes
     * concurrentes inicien la misma inscripción.
     *
     * Se utiliza el índice filtrado existente para métodos
     * no revocados del usuario.
     */
    const result = await request.query<{
      ExistingMethod: number;
    }>(`
      SET NOCOUNT ON;

      -- Revoca inscripciones pendientes que superaron su vigencia.
      UPDATE [identity].[MfaMethods]
      SET [RevokedAtUtc] = SYSUTCDATETIME()
      WHERE [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [VerifiedAtUtc] IS NULL
        AND [RevokedAtUtc] IS NULL
        AND [CreatedAtUtc] <
          DATEADD(MINUTE, -@ttlMinutes, SYSUTCDATETIME());

      -- Comprueba si ya existe un método TOTP no revocado.
      SELECT TOP (1)
        CAST(1 AS int) AS [ExistingMethod]
      FROM [identity].[MfaMethods]
        WITH (
          UPDLOCK,
          HOLDLOCK,
          INDEX([IX_MfaMethods_User_Active])
        )
      WHERE [UserId] = @userId
        AND [MethodType] = 'TOTP'
        AND [RevokedAtUtc] IS NULL;

      IF @@ROWCOUNT > 0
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
    `).catch((error: unknown) => {
      if (
        typeof error === 'object' &&
        error !== null &&
        'number' in error &&
        (error as { number?: number }).number === 51001
      ) {
        throw new MfaMethodAlreadyExistsError();
      }

      throw error;
    });

    void result;
  }

  public async findPendingByUserId(
    userId: string,
    context: TransactionContext,
  ): Promise<PendingMfaMethod | null> {

    const request = new sql.Request(
      this.getTransaction(context),
    );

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
