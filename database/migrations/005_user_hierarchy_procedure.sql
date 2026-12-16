
/*
 * ============================================================
 * HORTIGEN AUTH
 * Migration: 005_user_hierarchy_procedure.sql
 * Description: Controlled writes for user hierarchy.
 * Database: Microsoft SQL Server 2022
 * ============================================================
 *
 * Security:
 * - No direct INSERT/UPDATE/DELETE permissions are granted.
 * - Runtime receives EXECUTE on one stored procedure only.
 * - The procedure requires an existing transaction.
 * - All operations remain part of the caller transaction.
 */

USE [HORTIGEN];
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;
GO

/*
 * Validate required database objects.
 */
IF OBJECT_ID(N'[identity].[Users]', N'U') IS NULL
    THROW 51020, 'Required table identity.Users does not exist.', 1;

IF OBJECT_ID(N'[access].[UserHierarchy]', N'U') IS NULL
    THROW 51021, 'Required table access.UserHierarchy does not exist.', 1;

IF DATABASE_PRINCIPAL_ID(N'hortigen_runtime') IS NULL
    THROW 51022, 'Database role hortigen_runtime does not exist.', 1;
GO

/*
 * Create or update the controlled hierarchy operation.
 */
CREATE OR ALTER PROCEDURE [access].[AddUserUnderManager]
    @ManagerUserId UNIQUEIDENTIFIER,
    @UserId UNIQUEIDENTIFIER
AS
BEGIN
    SET NOCOUNT ON;
    SET XACT_ABORT ON;

    /*
     * The application UnitOfWork owns the transaction.
     * Do not execute this procedure outside that transaction.
     */
    IF @@TRANCOUNT = 0 OR XACT_STATE() <> 1
    BEGIN
        THROW 51023,
            'A valid active transaction is required.',
            1;
    END;

    IF @ManagerUserId IS NULL OR @UserId IS NULL
    BEGIN
        THROW 51024,
            'ManagerUserId and UserId are required.',
            1;
    END;

    IF @ManagerUserId = @UserId
    BEGIN
        THROW 51025,
            'A user cannot be their own manager.',
            1;
    END;

    /*
     * Validate the direct relationship persisted in Users.
     * UPDLOCK + HOLDLOCK protects the row until transaction end.
     */
    IF NOT EXISTS
    (
        SELECT 1
        FROM [identity].[Users] WITH (UPDLOCK, HOLDLOCK)
        WHERE [UserId] = @UserId
          AND [ManagerUserId] = @ManagerUserId
    )
    BEGIN
        THROW 51026,
            'The user-manager relationship is invalid.',
            1;
    END;

    /*
     * Ensure that the manager has a reflexive hierarchy entry.
     */
    IF NOT EXISTS
    (
        SELECT 1
        FROM [access].[UserHierarchy] WITH (UPDLOCK, HOLDLOCK)
        WHERE [AncestorUserId] = @ManagerUserId
          AND [DescendantUserId] = @ManagerUserId
          AND [Depth] = 0
    )
    BEGIN
        THROW 51027,
            'The manager hierarchy has not been initialized.',
            1;
    END;

    /*
     * Defensive cycle validation.
     */
    IF EXISTS
    (
        SELECT 1
        FROM [access].[UserHierarchy]
        WHERE [AncestorUserId] = @UserId
          AND [DescendantUserId] = @ManagerUserId
    )
    BEGIN
        THROW 51028,
            'The relationship would create a hierarchy cycle.',
            1;
    END;

    /*
     * Prevent duplicate hierarchy construction.
     */
    IF EXISTS
    (
        SELECT 1
        FROM [access].[UserHierarchy] WITH (UPDLOCK, HOLDLOCK)
        WHERE [DescendantUserId] = @UserId
    )
    BEGIN
        THROW 51029,
            'The user already has hierarchy entries.',
            1;
    END;

    /*
     * Copy all ancestors of the manager.
     * Their depth increases by one for the new descendant.
     */
    INSERT INTO [access].[UserHierarchy]
    (
        [AncestorUserId],
        [DescendantUserId],
        [Depth]
    )
    SELECT
        [AncestorUserId],
        @UserId,
        [Depth] + 1
    FROM [access].[UserHierarchy] WITH (UPDLOCK, HOLDLOCK)
    WHERE [DescendantUserId] = @ManagerUserId;

    /*
     * Add the reflexive relationship.
     */
    INSERT INTO [access].[UserHierarchy]
    (
        [AncestorUserId],
        [DescendantUserId],
        [Depth]
    )
    VALUES
    (
        @UserId,
        @UserId,
        0
    );
END;
GO

/*
 * Grant only execution of the controlled procedure.
 */
GRANT EXECUTE
ON OBJECT::[access].[AddUserUnderManager]
TO [hortigen_runtime];
GO

/*
 * Verify effective permissions.
 */
EXECUTE AS USER = N'hortigen_app';

SELECT
    USER_NAME() AS EffectiveUser,

    HAS_PERMS_BY_NAME(
        N'access.AddUserUnderManager',
        N'OBJECT',
        N'EXECUTE'
    ) AS CanExecuteHierarchyProcedure,

    HAS_PERMS_BY_NAME(
        N'access.UserHierarchy',
        N'OBJECT',
        N'SELECT'
    ) AS CanSelectHierarchy,

    HAS_PERMS_BY_NAME(
        N'access.UserHierarchy',
        N'OBJECT',
        N'INSERT'
    ) AS CanInsertDirectly,

    HAS_PERMS_BY_NAME(
        N'access.UserHierarchy',
        N'OBJECT',
        N'UPDATE'
    ) AS CanUpdateDirectly,

    HAS_PERMS_BY_NAME(
        N'access.UserHierarchy',
        N'OBJECT',
        N'DELETE'
    ) AS CanDeleteDirectly;

REVERT;
GO
