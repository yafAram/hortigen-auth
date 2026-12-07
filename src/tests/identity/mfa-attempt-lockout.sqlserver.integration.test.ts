
/**
 * HORTIGEN AUTH
 *
 * Pruebas de integración reales para el bloqueo MFA por usuario.
 *
 * Requisitos:
 * - SQL Server de pruebas.
 * - Migraciones 001, 002, 003 y 004 aplicadas.
 * - Usuario de base de datos con permisos mínimos necesarios.
 *
 * Activación:
 * SQLSERVER_INTEGRATION_TEST=true
 *
 * Variables:
 * DB_SERVER
 * DB_PORT
 * DB_NAME
 * DB_USER
 * DB_PASSWORD
 * DB_ENCRYPT
 * DB_TRUST_SERVER_CERTIFICATE
 *
 * Las pruebas crean un usuario sintético y no eliminan registros.
 */

import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';

import {
  after,
  before,
  describe,
  test,
} from 'node:test';

import { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';

import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';

import { SqlServerAuthChallengeRepository } from '../../modules/identity/infrastructure/persistence/sql-server-auth-challenge.repository.js';

import { SqlServerMfaAttemptRepository } from '../../modules/identity/infrastructure/persistence/sql-server-mfa-attempt.repository.js';

import { OpaqueTokenService } from '../../shared/infrastructure/cryptography/opaque-token.service.js';

import { Sha256TokenHasher } from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

import sql from 'mssql';

const enabled =
  process.env.SQLSERVER_INTEGRATION_TEST === 'true';

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MINUTES = 15;

describe(
  'HORTIGEN AUTH | MFA lockout por usuario en SQL Server',
  {
    skip: enabled
      ? false
      : 'Integración real deshabilitada.',
  },
  () => {
    const database = new SqlServerConnection({
      enabled: true,
      server: process.env.DB_SERVER ?? 'localhost',
      port: Number(process.env.DB_PORT ?? 1433),
      name: process.env.DB_NAME ?? 'HORTIGEN',
      user: process.env.DB_USER ?? 'hortigen_app',
      password: process.env.DB_PASSWORD ?? '',
      encrypt:
        (process.env.DB_ENCRYPT ?? 'true') === 'true',
      trustServerCertificate:
        (process.env.DB_TRUST_SERVER_CERTIFICATE ?? 'false') === 'true',
      poolMax: 10,
      poolMin: 0,
      connectionTimeoutMs: 15_000,
      requestTimeoutMs: 15_000,
    });

    const unitOfWork =
      new SqlServerUnitOfWork(database);

    const mfaAttempts =
      new SqlServerMfaAttemptRepository(database);

    const authChallenges =
      new SqlServerAuthChallengeRepository(database);

    const tokenGenerator =
      new OpaqueTokenService();

    const tokenHasher =
      new Sha256TokenHasher();

    const userId = randomUUID();

    const email =
      `it-mfa-${userId}@hortigen.test`;

    before(async () => {
      await database.connect();

      /*
       * Usuario sintético para las pruebas.
       * No se utilizan cuentas reales.
       */
      await database
        .getPool()
        .request()
        .input(
          'userId',
          sql.UniqueIdentifier,
          userId,
        )
        .input(
          'email',
          sql.NVarChar(320),
          email,
        )
        .query(`
          INSERT INTO [identity].[Users]
          (
            [UserId],
            [Email],
            [NormalizedEmail],
            [DisplayName],
            [Status]
          )
          VALUES
          (
            @userId,
            @email,
            @email,
            N'MFA Integration Test',
            'MFA_ENROLLMENT_REQUIRED'
          );
        `);
    });

    after(async () => {
      try {
        /*
         * No eliminamos datos.
         * El usuario queda deshabilitado.
         */
        await database
          .getPool()
          .request()
          .input(
            'userId',
            sql.UniqueIdentifier,
            userId,
          )
          .query(`
            UPDATE [identity].[Users]
            SET
              [Status] = 'DISABLED',
              [DeactivatedAtUtc] = SYSUTCDATETIME()
            WHERE [UserId] = @userId;
          `);
      } finally {
        await database.close();
      }
    });

    /**
     * Crea un desafío nuevo y registra un fallo MFA
     * dentro de una transacción SQL.
     *
     * Cada ejecución genera un desafío diferente,
     * pero utiliza siempre el mismo usuario.
     */
    async function registerFailureWithNewChallenge() {
      const challengeToken =
        tokenGenerator.generate();

      return unitOfWork.execute(async (context) => {
        const challenge =
          await authChallenges.create(
            {
              userId,
              challengeType: 'LOGIN_MFA',
              tokenHash:
                tokenHasher.hash(challengeToken),
            },
            context,
          );

        const state =
          await mfaAttempts.registerFailure(
            userId,
            MAX_FAILED_ATTEMPTS,
            LOCKOUT_MINUTES,
            context,
          );

        return {
          challengeId: challenge.challengeId,
          state,
        };
      });
    }

    /**
     * Consulta el estado del contador dentro
     * de una transacción.
     */
    async function getMfaState() {
      return unitOfWork.execute((context) =>
        mfaAttempts.findStateForUpdate(
          userId,
          context,
        ),
      );
    }

    /**
     * Restablece el estado para aislar los escenarios.
     */
    async function resetMfaState() {
      await unitOfWork.execute((context) =>
        mfaAttempts.resetAfterSuccess(
          userId,
          context,
        ),
      );
    }

    test(
      '01. Cinco fallos en cinco desafíos diferentes bloquean al usuario',
      async () => {
        const challengeIds = new Set<string>();

        for (let attempt = 1; attempt <= 5; attempt += 1) {
          const result =
            await registerFailureWithNewChallenge();

          challengeIds.add(result.challengeId);

          assert.equal(
            result.state.failedAttempts,
            attempt,
            `El contador debería ser ${attempt}.`,
          );

          if (attempt < MAX_FAILED_ATTEMPTS) {
            assert.equal(
              result.state.isLocked,
              false,
            );
          }
        }

        /*
         * Confirma que los cinco intentos utilizaron
         * cinco desafíos distintos.
         */
        assert.equal(
          challengeIds.size,
          MAX_FAILED_ATTEMPTS,
          'Cada intento debe utilizar un desafío diferente.',
        );

        const state = await getMfaState();

        assert.equal(
          state.failedAttempts,
          MAX_FAILED_ATTEMPTS,
        );

        assert.equal(
          state.isLocked,
          true,
        );

        assert.ok(
          state.lockedUntilUtc instanceof Date,
          'Debe existir una fecha de finalización del bloqueo.',
        );

        assert.ok(
          state.lockedUntilUtc.getTime() > Date.now(),
          'El bloqueo debe permanecer vigente.',
        );
      },
    );

    test(
      '02. Un usuario bloqueado no acumula más fallos',
      async () => {
        const beforeState = await getMfaState();

        assert.equal(beforeState.isLocked, true);

        const result =
          await registerFailureWithNewChallenge();

        assert.equal(
          result.state.isLocked,
          true,
        );

        assert.equal(
          result.state.failedAttempts,
          beforeState.failedAttempts,
          'El contador no debe aumentar durante el bloqueo.',
        );

        assert.equal(
          result.state.lockedUntilUtc?.getTime(),
          beforeState.lockedUntilUtc?.getTime(),
          'El bloqueo vigente no debe extenderse.',
        );

        /*
         * Restablecimiento para los siguientes escenarios.
         */
        await resetMfaState();

        const resetState = await getMfaState();

        assert.equal(
          resetState.failedAttempts,
          0,
        );

        assert.equal(
          resetState.isLocked,
          false,
        );

        assert.equal(
          resetState.lockedUntilUtc,
          null,
        );
      },
    );

    test(
      '03. Una autenticación exitosa restablece el contador',
      async () => {
        await registerFailureWithNewChallenge();
        await registerFailureWithNewChallenge();

        const beforeState = await getMfaState();

        assert.equal(
          beforeState.failedAttempts,
          2,
        );

        await resetMfaState();

        const afterState = await getMfaState();

        assert.equal(
          afterState.failedAttempts,
          0,
        );

        assert.equal(
          afterState.lockedUntilUtc,
          null,
        );

        assert.equal(
          afterState.isLocked,
          false,
        );
      },
    );

    test(
      '04. Cinco solicitudes concurrentes no evitan el bloqueo',
      async () => {
        await resetMfaState();

        const results = await Promise.all(
          Array.from(
            { length: MAX_FAILED_ATTEMPTS },
            () => registerFailureWithNewChallenge(),
          ),
        );

        const challengeIds = new Set(
          results.map((result) => result.challengeId),
        );

        assert.equal(
          challengeIds.size,
          MAX_FAILED_ATTEMPTS,
          'Las solicitudes deben generar desafíos diferentes.',
        );

        const state = await getMfaState();

        assert.equal(
          state.failedAttempts,
          MAX_FAILED_ATTEMPTS,
        );

        assert.equal(
          state.isLocked,
          true,
        );
      },
    );
  },
);
