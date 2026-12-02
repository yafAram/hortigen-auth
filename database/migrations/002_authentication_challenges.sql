
/*
    HORTIGEN AUTH
    Migration: 002_authentication_challenges
    Description: Temporary authentication challenges.

    Security properties:
    - Only SHA-256 token hashes are persisted.
    - Challenges expire.
    - Challenges can be consumed only once.
    - Failed attempts are bounded.
    - RowVersion supports optimistic concurrency.
*/

USE [HORTIGEN];
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

BEGIN TRY
    BEGIN TRANSACTION;

    /*
        Validate required database objects.
    */
    IF OBJECT_ID(N'[identity].[Users]', N'U') IS NULL
    BEGIN
        THROW 51001,
            'Required table identity.Users does not exist.',
            1;
    END;

    IF OBJECT_ID(N'[infra].[SchemaMigrations]', N'U') IS NULL
    BEGIN
        THROW 51002,
            'Required table infra.SchemaMigrations does not exist.',
            1;
    END;

    /*
        Prevent accidental duplicate migration execution.
    */
    IF EXISTS (
        SELECT 1
        FROM [infra].[SchemaMigrations]
        WHERE [MigrationId] = '002_authentication_challenges'
    )
    BEGIN
        COMMIT TRANSACTION;
        RETURN;
    END;

    /*
        Authentication challenges.
    */
    IF OBJECT_ID(N'[identity].[AuthChallenges]', N'U') IS NULL
    BEGIN
        CREATE TABLE [identity].[AuthChallenges]
        (
            [ChallengeId] uniqueidentifier NOT NULL
                CONSTRAINT [DF_AuthChallenges_Id]
                DEFAULT NEWSEQUENTIALID(),

            [UserId] uniqueidentifier NOT NULL,

            [ChallengeType] varchar(30) NOT NULL,

            [TokenHash] binary(32) NOT NULL,

            [CreatedAtUtc] datetime2(3) NOT NULL
                CONSTRAINT [DF_AuthChallenges_CreatedAtUtc]
                DEFAULT SYSUTCDATETIME(),

            [ExpiresAtUtc] datetime2(3) NOT NULL,

            [ConsumedAtUtc] datetime2(3) NULL,

            [FailedAttempts] tinyint NOT NULL
                CONSTRAINT [DF_AuthChallenges_FailedAttempts]
                DEFAULT (0),

            [MaxAttempts] tinyint NOT NULL
                CONSTRAINT [DF_AuthChallenges_MaxAttempts]
                DEFAULT (5),

            [RowVersion] rowversion NOT NULL,

            CONSTRAINT [PK_AuthChallenges]
                PRIMARY KEY CLUSTERED ([ChallengeId]),

            CONSTRAINT [FK_AuthChallenges_User]
                FOREIGN KEY ([UserId])
                REFERENCES [identity].[Users]([UserId]),

            CONSTRAINT [CK_AuthChallenges_Type]
                CHECK (
                    [ChallengeType] IN (
                        'PASSWORD_CHANGE',
                        'MFA_ENROLLMENT',
                        'LOGIN_MFA'
                    )
                ),

            CONSTRAINT [CK_AuthChallenges_Expiry]
                CHECK ([ExpiresAtUtc] > [CreatedAtUtc]),

            CONSTRAINT [CK_AuthChallenges_Attempts]
                CHECK (
                    [MaxAttempts] BETWEEN 1 AND 10
                    AND [FailedAttempts] <= [MaxAttempts]
                ),

            CONSTRAINT [CK_AuthChallenges_Consumption]
                CHECK (
                    [ConsumedAtUtc] IS NULL
                    OR [ConsumedAtUtc] >= [CreatedAtUtc]
                )
        );
    END;

    /*
        Token hashes must be unique.
        A token can never identify multiple challenges.
    */
    IF NOT EXISTS (
        SELECT 1
        FROM sys.indexes
        WHERE object_id = OBJECT_ID(N'[identity].[AuthChallenges]')
          AND name = N'UX_AuthChallenges_TokenHash'
    )
    BEGIN
        CREATE UNIQUE NONCLUSTERED INDEX
            [UX_AuthChallenges_TokenHash]
        ON [identity].[AuthChallenges]([TokenHash]);
    END;

    /*
        Active challenges by user and type.
        Supports login and challenge validation.
    */
    IF NOT EXISTS (
        SELECT 1
        FROM sys.indexes
        WHERE object_id = OBJECT_ID(N'[identity].[AuthChallenges]')
          AND name = N'IX_AuthChallenges_User_Active'
    )
    BEGIN
        CREATE NONCLUSTERED INDEX
            [IX_AuthChallenges_User_Active]
        ON [identity].[AuthChallenges]
        (
            [UserId],
            [ChallengeType],
            [ExpiresAtUtc]
        )
        INCLUDE
        (
            [ChallengeId],
            [FailedAttempts],
            [MaxAttempts],
            [CreatedAtUtc]
        )
        WHERE [ConsumedAtUtc] IS NULL;
    END;

    /*
        Expiration and maintenance queries.
    */
    IF NOT EXISTS (
        SELECT 1
        FROM sys.indexes
        WHERE object_id = OBJECT_ID(N'[identity].[AuthChallenges]')
          AND name = N'IX_AuthChallenges_Expiry'
    )
    BEGIN
        CREATE NONCLUSTERED INDEX
            [IX_AuthChallenges_Expiry]
        ON [identity].[AuthChallenges]
        (
            [ExpiresAtUtc]
        )
        INCLUDE
        (
            [UserId],
            [ChallengeType],
            [ConsumedAtUtc]
        );
    END;

    /*
        Register migration.
    */
    INSERT INTO [infra].[SchemaMigrations]
    (
        [MigrationId],
        [Description],
        [Checksum]
    )
    VALUES
    (
        '002_authentication_challenges',
        N'Creates temporary authentication challenges with hashed tokens, expiration and attempt limits.',
        NULL
    );

    COMMIT TRANSACTION;
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0
        ROLLBACK TRANSACTION;

    THROW;
END CATCH;



