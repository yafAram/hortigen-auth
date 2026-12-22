
/*
 * ============================================================
 * HORTIGEN AUTH
 * Migration: 004_user_mfa_security.sql
 * Description: Persistent MFA attempt tracking and lockout.
 * Database: Microsoft SQL Server 2022
 * ============================================================
 *
 * Security policy defaults:
 *   - Maximum failed MFA attempts: 5
 *   - Lockout duration: 15 minutes
 *
 * Important:
 *   - Does not modify existing authentication tables.
 *   - One security record per user.
 *   - All timestamps are stored in UTC.
 */

 use HORTIGEN
 GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

BEGIN TRY
    BEGIN TRANSACTION;

    /*
     * Validate the parent table.
     */
    IF OBJECT_ID(N'[identity].[Users]', N'U') IS NULL
    BEGIN
        THROW 51040,
            'Required table identity.Users does not exist.',
            1;
    END;

    /*
     * Create persistent MFA security state.
     */
    IF OBJECT_ID(N'[identity].[UserMfaSecurity]', N'U') IS NULL
    BEGIN
        CREATE TABLE [identity].[UserMfaSecurity]
        (
            [UserId] UNIQUEIDENTIFIER NOT NULL,

            [FailedAttempts] TINYINT NOT NULL
                CONSTRAINT [DF_UserMfaSecurity_FailedAttempts]
                DEFAULT (0),

            [LockedUntilUtc] DATETIME2(3) NULL,

            [LastFailedAtUtc] DATETIME2(3) NULL,

            [CreatedAtUtc] DATETIME2(3) NOT NULL
                CONSTRAINT [DF_UserMfaSecurity_CreatedAtUtc]
                DEFAULT (SYSUTCDATETIME()),

            [UpdatedAtUtc] DATETIME2(3) NOT NULL
                CONSTRAINT [DF_UserMfaSecurity_UpdatedAtUtc]
                DEFAULT (SYSUTCDATETIME()),

            CONSTRAINT [PK_UserMfaSecurity]
                PRIMARY KEY CLUSTERED ([UserId]),

            CONSTRAINT [FK_UserMfaSecurity_Users]
                FOREIGN KEY ([UserId])
                REFERENCES [identity].[Users] ([UserId]),

            CONSTRAINT [CK_UserMfaSecurity_FailedAttempts]
                CHECK ([FailedAttempts] BETWEEN 0 AND 20),

            CONSTRAINT [CK_UserMfaSecurity_LockState]
                CHECK (
                    [LockedUntilUtc] IS NULL
                    OR [FailedAttempts] >= 1
                )
        );

        PRINT 'Created identity.UserMfaSecurity successfully.';
    END
    ELSE
    BEGIN
        PRINT 'identity.UserMfaSecurity already exists. No changes made.';
    END;

    COMMIT TRANSACTION;

    PRINT 'Migration 004 completed successfully.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0
        ROLLBACK TRANSACTION;

    THROW;
END CATCH;
