/**
 * Pruebas de integración REAL contra SQL Server.
 *
 * Se omiten salvo que SQLSERVER_INTEGRATION_TEST=true.
 * Usan una base de pruebas con las migraciones 001 y 002 aplicadas,
 * con el usuario de aplicación (mínimo privilegio) y datos sintéticos.
 *
 * Variables: DB_SERVER, DB_PORT, DB_NAME, DB_USER, DB_PASSWORD,
 * DB_ENCRYPT, DB_TRUST_SERVER_CERTIFICATE.
 *
 * Nota: el rol hortigen_runtime solo tiene SELECT/INSERT/UPDATE sobre
 * el esquema identity y no puede borrar auditoría (DENY DELETE). Por eso
 * la prueba NO elimina datos: crea un usuario sintético único
 * (it-<guid>@hortigen.test), lo deja en estado DISABLED al terminar y
 * conserva sus desafíos y eventos de auditoría. Úsela solo en una base
 * de pruebas.
 */
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { after, before, describe, test } from 'node:test';

import sql from 'mssql';

import { SqlServerConnection } from '../../shared/infrastructure/database/sql-server-connection.js';
import { SqlServerUnitOfWork } from '../../shared/infrastructure/database/sql-server-unit-of-work.js';
import { SqlServerSecurityAuditRepository } from '../../shared/infrastructure/database/sql-server-security-audit.repository.js';

import { SqlServerAuthChallengeRepository } from '../../modules/identity/infrastructure/persistence/sql-server-auth-challenge.repository.js';

import { CompleteAuthChallengeUseCase } from '../../modules/identity/application/use-cases/complete-auth-challenge.use-case.js';
import { InvalidAuthChallengeError } from '../../modules/identity/domain/auth-challenge.errors.js';

import { OpaqueTokenService } from '../../shared/infrastructure/cryptography/opaque-token.service.js';
import { Sha256TokenHasher } from '../../shared/infrastructure/cryptography/sha256-token-hasher.js';

const enabled = process.env.SQLSERVER_INTEGRATION_TEST === 'true';

describe(
  'HORTIGEN AUTH | AuthChallenges en SQL Server real',
  { skip: enabled ? false : 'Integración real deshabilitada.' },
  () => {
    const database = new SqlServerConnection({
      enabled: true,
      server: process.env.DB_SERVER ?? 'localhost',
      port: Number(process.env.DB_PORT ?? 1433),
      name: process.env.DB_NAME ?? 'HORTIGEN',
      user: process.env.DB_USER ?? 'hortigen_app',
      password: process.env.DB_PASSWORD ?? '',
      encrypt: (process.env.DB_ENCRYPT ?? 'true') === 'true',
      trustServerCertificate:
        (process.env.DB_TRUST_SERVER_CERTIFICATE ?? 'false') === 'true',
      poolMax: 10,
      poolMin: 0,
      connectionTimeoutMs: 15_000,
      requestTimeoutMs: 15_000,
    });

    const challenges = new SqlServerAuthChallengeRepository(database);
    const unitOfWork = new SqlServerUnitOfWork(database);
    const tokenHasher = new Sha256TokenHasher();
    const tokenGenerator = new OpaqueTokenService();

    const engine = new CompleteAuthChallengeUseCase({
      authChallenges: challenges,
      tokenHasher,
      unitOfWork,
      audit: new SqlServerSecurityAuditRepository(),
    });

    const userId = randomUUID();
    const email = `it-${userId}@hortigen.test`;

    before(async () => {
      await database.connect();

      await database
        .getPool()
        .request()
        .input('userId', sql.UniqueIdentifier, userId)
        .input('email', sql.NVarChar(320), email)
        .query(`
          INSERT INTO [identity].[Users]
            ([UserId], [Email], [NormalizedEmail], [DisplayName], [Status])
          VALUES
            (@userId, @email, @email, N'Integration Test', 'MFA_ENROLLMENT_REQUIRED');
        `);
    });

    after(async () => {
      try {
        const request = database.getPool().request();

        request.input('userId', sql.UniqueIdentifier, userId);

        // UPDATE está permitido para hortigen_runtime; DELETE no.
        await request.query(`
          UPDATE [identity].[Users]
          SET [Status] = 'DISABLED',
              [DeactivatedAtUtc] = SYSUTCDATETIME()
          WHERE [UserId] = @userId;
        `);
      } finally {
        await database.close();
      }
    });

    async function issueChallenge(
      type: 'PASSWORD_CHANGE' | 'LOGIN_MFA' = 'PASSWORD_CHANGE',
    ): Promise<string> {
      const token = tokenGenerator.generate();

      await unitOfWork.execute((context) =>
        challenges.create(
          {
            userId,
            challengeType: type,
            tokenHash: tokenHasher.hash(token),
          },
          context,
        ),
      );

      return token;
    }

    const succeed = async () =>
      ({ satisfied: true, value: 'ok' }) as const;

    test('01. Consumo único con 8 solicitudes concurrentes', async () => {
      const token = await issueChallenge();

      const results = await Promise.allSettled(
        Array.from({ length: 8 }, () =>
          engine.execute({
            challengeToken: token,
            expectedType: 'PASSWORD_CHANGE',
            requirement: succeed,
          }),
        ),
      );

      assert.equal(
        results.filter((r) => r.status === 'fulfilled').length,
        1,
      );

      for (const result of results) {
        if (result.status === 'rejected') {
          assert.ok(result.reason instanceof InvalidAuthChallengeError);
        }
      }
    });

    test('02. Los intentos fallidos se confirman y agotan el desafío', async () => {
      const token = await issueChallenge();

      for (let i = 0; i < 5; i += 1) {
        await assert.rejects(
          () =>
            engine.execute({
              challengeToken: token,
              expectedType: 'PASSWORD_CHANGE',
              requirement: async () => ({
                satisfied: false,
                countsAsFailedAttempt: true,
              }),
            }),
          InvalidAuthChallengeError,
        );
      }

      await assert.rejects(
        () =>
          engine.execute({
            challengeToken: token,
            expectedType: 'PASSWORD_CHANGE',
            requirement: succeed,
          }),
        (error: unknown) =>
          error instanceof InvalidAuthChallengeError &&
          error.reason === 'ATTEMPTS_EXCEEDED',
      );
    });

    test('03. Un desafío vencido se rechaza con el reloj de SQL Server', async () => {
      const token = await issueChallenge();

      await database
        .getPool()
        .request()
        .input('hash', sql.Binary, tokenHasher.hash(token))
        .query(`
          -- Mueve CreatedAtUtc antes para respetar CK_AuthChallenges_Expiry.
          UPDATE [identity].[AuthChallenges]
          SET [CreatedAtUtc] = DATEADD(MINUTE, -20, SYSUTCDATETIME()),
              [ExpiresAtUtc] = DATEADD(MINUTE, -10, SYSUTCDATETIME())
          WHERE [TokenHash] = @hash;
        `);

      await assert.rejects(
        () =>
          engine.execute({
            challengeToken: token,
            expectedType: 'PASSWORD_CHANGE',
            requirement: succeed,
          }),
        (error: unknown) =>
          error instanceof InvalidAuthChallengeError &&
          error.reason === 'EXPIRED',
      );
    });

    test('04. Un tipo incorrecto no consume el desafío', async () => {
      const token = await issueChallenge('LOGIN_MFA');

      await assert.rejects(
        () =>
          engine.execute({
            challengeToken: token,
            expectedType: 'PASSWORD_CHANGE',
            requirement: succeed,
          }),
        (error: unknown) =>
          error instanceof InvalidAuthChallengeError &&
          error.reason === 'WRONG_TYPE',
      );

      const completed = await engine.execute({
        challengeToken: token,
        expectedType: 'LOGIN_MFA',
        requirement: succeed,
      });

      assert.equal(completed.value, 'ok');
    });

    test('05. Si el requisito lanza un error, el desafío sigue disponible', async () => {
      const token = await issueChallenge();

      await assert.rejects(
        () =>
          engine.execute({
            challengeToken: token,
            expectedType: 'PASSWORD_CHANGE',
            requirement: async () => {
              throw new Error('fallo simulado');
            },
          }),
        /fallo simulado/,
      );

      const completed = await engine.execute({
        challengeToken: token,
        expectedType: 'PASSWORD_CHANGE',
        requirement: succeed,
      });

      assert.equal(completed.value, 'ok');
    });
  },
);
