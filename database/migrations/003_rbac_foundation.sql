/*
    HORTIGEN AUTH
    Migration: 003_rbac_foundation
    SQL Server: 2022+

    Purpose:
    - Introduce a normalized Areas catalog.
    - Associate each permission with exactly one area.
    - Give each role one primary area for administrative classification.
    - Preserve cross-area roles through access.RolePermissions.
    - Add administrative provenance and optimistic concurrency metadata.
    - Restrict the runtime database role to read-only access on schema access.

    Important:
    - Run after database/database.sql and migration 002.
    - Back up the database before applying.
    - Run with a deployment principal, never with hortigen_runtime.
    - Do not edit this migration after it has been applied.
*/

USE [HORTIGEN];
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;
GO

BEGIN TRY
    BEGIN TRANSACTION;

    IF OBJECT_ID(N'[infra].[SchemaMigrations]', N'U') IS NULL
        THROW 51300, 'Required table infra.SchemaMigrations does not exist.', 1;

    IF OBJECT_ID(N'[identity].[Users]', N'U') IS NULL
        THROW 51301, 'Required table identity.Users does not exist.', 1;

    IF OBJECT_ID(N'[access].[Roles]', N'U') IS NULL
       OR OBJECT_ID(N'[access].[Permissions]', N'U') IS NULL
       OR OBJECT_ID(N'[access].[RolePermissions]', N'U') IS NULL
       OR OBJECT_ID(N'[access].[RoleGrantRules]', N'U') IS NULL
    BEGIN
        THROW 51302, 'Required access tables do not exist. Run database/database.sql first.', 1;
    END;

    IF EXISTS (
        SELECT 1
        FROM [infra].[SchemaMigrations]
        WHERE [MigrationId] = '003_rbac_foundation'
    )
    BEGIN
        COMMIT TRANSACTION;
        PRINT 'Migration 003_rbac_foundation is already registered. No changes applied.';
        RETURN;
    END;

    /* 1. Areas catalog */
    IF OBJECT_ID(N'[access].[Areas]', N'U') IS NULL
    BEGIN
        CREATE TABLE [access].[Areas]
        (
            [AreaId] int IDENTITY(1,1) NOT NULL,
            [Code] varchar(50) NOT NULL,
            [Name] nvarchar(100) NOT NULL,
            [Description] nvarchar(300) NOT NULL,
            [IsSystem] bit NOT NULL
                CONSTRAINT [DF_Areas_IsSystem] DEFAULT (0),
            [IsActive] bit NOT NULL
                CONSTRAINT [DF_Areas_IsActive] DEFAULT (1),
            [CreatedByUserId] uniqueidentifier NULL,
            [CreatedAtUtc] datetime2(3) NOT NULL
                CONSTRAINT [DF_Areas_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
            [UpdatedByUserId] uniqueidentifier NULL,
            [UpdatedAtUtc] datetime2(3) NOT NULL
                CONSTRAINT [DF_Areas_UpdatedAtUtc] DEFAULT SYSUTCDATETIME(),
            [RowVersion] rowversion NOT NULL,

            CONSTRAINT [PK_Areas]
                PRIMARY KEY CLUSTERED ([AreaId]),

            CONSTRAINT [UQ_Areas_Code]
                UNIQUE NONCLUSTERED ([Code]),

            CONSTRAINT [FK_Areas_CreatedBy]
                FOREIGN KEY ([CreatedByUserId])
                REFERENCES [identity].[Users]([UserId]),

            CONSTRAINT [FK_Areas_UpdatedBy]
                FOREIGN KEY ([UpdatedByUserId])
                REFERENCES [identity].[Users]([UserId]),

            CONSTRAINT [CK_Areas_Code]
                CHECK (
                    LEN(LTRIM(RTRIM([Code]))) BETWEEN 2 AND 50
                    AND [Code] NOT LIKE '%[^a-z0-9._-]%'
                ),

            CONSTRAINT [CK_Areas_Name]
                CHECK (LEN(LTRIM(RTRIM([Name]))) BETWEEN 2 AND 100),

            CONSTRAINT [CK_Areas_Description]
                CHECK (LEN(LTRIM(RTRIM([Description]))) BETWEEN 1 AND 300),

            CONSTRAINT [CK_Areas_CustomCreator]
                CHECK ([IsSystem] = 1 OR [CreatedByUserId] IS NOT NULL)
        );
    END;

    /* 2. Add primary-area and administrative metadata to Roles */
    IF COL_LENGTH(N'access.Roles', N'PrimaryAreaId') IS NULL
        ALTER TABLE [access].[Roles] ADD [PrimaryAreaId] int NULL;

    IF COL_LENGTH(N'access.Roles', N'CreatedByUserId') IS NULL
        ALTER TABLE [access].[Roles] ADD [CreatedByUserId] uniqueidentifier NULL;

    IF COL_LENGTH(N'access.Roles', N'UpdatedByUserId') IS NULL
        ALTER TABLE [access].[Roles] ADD [UpdatedByUserId] uniqueidentifier NULL;

    IF COL_LENGTH(N'access.Roles', N'UpdatedAtUtc') IS NULL
        ALTER TABLE [access].[Roles]
        ADD [UpdatedAtUtc] datetime2(3) NOT NULL
            CONSTRAINT [DF_Roles_UpdatedAtUtc] DEFAULT SYSUTCDATETIME();

    IF COL_LENGTH(N'access.Roles', N'RowVersion') IS NULL
        ALTER TABLE [access].[Roles] ADD [RowVersion] rowversion NOT NULL;

    /* Custom roles must be attributable, described and classified. */
    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_Roles_PrimaryArea'
          AND [parent_object_id] = OBJECT_ID(N'[access].[Roles]')
    )
    BEGIN
        EXEC sys.sp_executesql N'
            ALTER TABLE [access].[Roles] WITH CHECK
            ADD CONSTRAINT [FK_Roles_PrimaryArea]
                FOREIGN KEY ([PrimaryAreaId])
                REFERENCES [access].[Areas]([AreaId]);
        ';
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_Roles_CreatedBy'
          AND [parent_object_id] = OBJECT_ID(N'[access].[Roles]')
    )
    BEGIN
        EXEC sys.sp_executesql N'
            ALTER TABLE [access].[Roles] WITH CHECK
            ADD CONSTRAINT [FK_Roles_CreatedBy]
                FOREIGN KEY ([CreatedByUserId])
                REFERENCES [identity].[Users]([UserId]);
        ';
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_Roles_UpdatedBy'
          AND [parent_object_id] = OBJECT_ID(N'[access].[Roles]')
    )
    BEGIN
        ALTER TABLE [access].[Roles] WITH CHECK
        ADD CONSTRAINT [FK_Roles_UpdatedBy]
            FOREIGN KEY ([UpdatedByUserId])
            REFERENCES [identity].[Users]([UserId]);
    END;

    EXEC sys.sp_executesql N'
        IF EXISTS
        (
            SELECT 1
            FROM [access].[Roles]
            WHERE [IsSystem] = 0
              AND (
                  [PrimaryAreaId] IS NULL
                  OR [CreatedByUserId] IS NULL
                  OR NULLIF(LTRIM(RTRIM([Description])), N'''') IS NULL
              )
        )
        BEGIN
            THROW 51305, ''Existing custom roles need PrimaryAreaId, CreatedByUserId and a non-empty Description before this migration can continue.'', 1;
        END;
    ';

    IF NOT EXISTS (
        SELECT 1 FROM sys.check_constraints
        WHERE [name] = N'CK_Roles_CustomMetadata'
          AND [parent_object_id] = OBJECT_ID(N'[access].[Roles]')
    )
    BEGIN
        EXEC sys.sp_executesql N'
            ALTER TABLE [access].[Roles] WITH CHECK
            ADD CONSTRAINT [CK_Roles_CustomMetadata]
            CHECK (
                [IsSystem] = 1
                OR (
                    [PrimaryAreaId] IS NOT NULL
                    AND [CreatedByUserId] IS NOT NULL
                    AND NULLIF(LTRIM(RTRIM([Description])), N'''') IS NOT NULL
                )
            );
        ';
    END;

    /*
       The original schema defaulted IsSystem to 1.
       Change only the DEFAULT for future rows; existing seeded system roles
       retain their current IsSystem=1 value.
    */
    DECLARE @RolesIsSystemDefault sysname;
    DECLARE @DropDefaultSql nvarchar(max);

    SELECT @RolesIsSystemDefault = dc.[name]
    FROM sys.default_constraints AS dc
    INNER JOIN sys.columns AS c
        ON c.[object_id] = dc.[parent_object_id]
       AND c.[column_id] = dc.[parent_column_id]
    WHERE dc.[parent_object_id] = OBJECT_ID(N'[access].[Roles]')
      AND c.[name] = N'IsSystem';

    IF @RolesIsSystemDefault IS NOT NULL
    BEGIN
        SET @DropDefaultSql =
            N'ALTER TABLE [access].[Roles] DROP CONSTRAINT '
            + QUOTENAME(@RolesIsSystemDefault)
            + N';';

        EXEC sys.sp_executesql @DropDefaultSql;
    END;

    IF NOT EXISTS (
        SELECT 1
        FROM sys.default_constraints dc
        INNER JOIN sys.columns c
            ON c.[object_id] = dc.[parent_object_id]
           AND c.[column_id] = dc.[parent_column_id]
        WHERE dc.[parent_object_id] = OBJECT_ID(N'[access].[Roles]')
          AND c.[name] = N'IsSystem'
    )
    BEGIN
        ALTER TABLE [access].[Roles]
        ADD CONSTRAINT [DF_Roles_IsSystem] DEFAULT (0) FOR [IsSystem];
    END;

    /* 3. Add AreaId to Permissions and retain ModuleCode for compatibility */
    IF COL_LENGTH(N'access.Permissions', N'AreaId') IS NULL
        ALTER TABLE [access].[Permissions] ADD [AreaId] int NULL;

    /* Seed only the areas already represented by the current permission catalog. */
    DECLARE @AreaSeed TABLE
    (
        [Code] varchar(50) NOT NULL,
        [Name] nvarchar(100) NOT NULL,
        [Description] nvarchar(300) NOT NULL
    );

    INSERT INTO @AreaSeed ([Code], [Name], [Description])
    VALUES
        ('identity', N'Identidad', N'Usuarios, credenciales, autenticación y sesiones.'),
        ('access', N'Control de acceso', N'Roles, permisos, asignaciones y delegación.'),
        ('audit', N'Auditoría', N'Consulta y seguimiento de eventos de seguridad.'),
        ('security', N'Seguridad', N'Configuración y controles de seguridad de la plataforma.');

    INSERT INTO [access].[Areas]
    (
        [Code],
        [Name],
        [Description],
        [IsSystem],
        [IsActive]
    )
    SELECT
        s.[Code],
        s.[Name],
        s.[Description],
        1,
        1
    FROM @AreaSeed s
    WHERE NOT EXISTS
    (
        SELECT 1
        FROM [access].[Areas] a
        WHERE a.[Code] = s.[Code]
    );

    /* Fail safely if the current permission catalog contains an unmapped module. */
    IF EXISTS
    (
        SELECT 1
        FROM [access].[Permissions] p
        LEFT JOIN [access].[Areas] a
            ON a.[Code] = p.[ModuleCode]
        WHERE a.[AreaId] IS NULL
    )
    BEGIN
        THROW 51303, 'A permission ModuleCode has no matching access.Areas.Code. Map it before applying this migration.', 1;
    END;

    EXEC sys.sp_executesql N'
        UPDATE p
        SET p.[AreaId] = a.[AreaId]
        FROM [access].[Permissions] p
        INNER JOIN [access].[Areas] a
            ON a.[Code] = p.[ModuleCode]
        WHERE p.[AreaId] IS NULL
           OR p.[AreaId] <> a.[AreaId];

        IF EXISTS (
            SELECT 1
            FROM [access].[Permissions]
            WHERE [AreaId] IS NULL
        )
        BEGIN
            THROW 51304, ''Could not assign an area to every permission.'', 1;
        END;

        ALTER TABLE [access].[Permissions]
            ALTER COLUMN [AreaId] int NOT NULL;
    ';

    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_Permissions_Area'
          AND [parent_object_id] = OBJECT_ID(N'[access].[Permissions]')
    )
    BEGIN
        EXEC sys.sp_executesql N'
            ALTER TABLE [access].[Permissions] WITH CHECK
            ADD CONSTRAINT [FK_Permissions_Area]
                FOREIGN KEY ([AreaId])
                REFERENCES [access].[Areas]([AreaId]);
        ';
    END;

    /* 4. Record the actor who grants permissions and configures delegation. */
    IF COL_LENGTH(N'access.RolePermissions', N'GrantedByUserId') IS NULL
        ALTER TABLE [access].[RolePermissions] ADD [GrantedByUserId] uniqueidentifier NULL;

    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_RolePermissions_GrantedBy'
          AND [parent_object_id] = OBJECT_ID(N'[access].[RolePermissions]')
    )
    BEGIN
        ALTER TABLE [access].[RolePermissions] WITH CHECK
        ADD CONSTRAINT [FK_RolePermissions_GrantedBy]
            FOREIGN KEY ([GrantedByUserId])
            REFERENCES [identity].[Users]([UserId]);
    END;

    IF COL_LENGTH(N'access.RoleGrantRules', N'CreatedByUserId') IS NULL
        ALTER TABLE [access].[RoleGrantRules] ADD [CreatedByUserId] uniqueidentifier NULL;

    IF NOT EXISTS (
        SELECT 1 FROM sys.foreign_keys
        WHERE [name] = N'FK_RoleGrantRules_CreatedBy'
          AND [parent_object_id] = OBJECT_ID(N'[access].[RoleGrantRules]')
    )
    BEGIN
        ALTER TABLE [access].[RoleGrantRules] WITH CHECK
        ADD CONSTRAINT [FK_RoleGrantRules_CreatedBy]
            FOREIGN KEY ([CreatedByUserId])
            REFERENCES [identity].[Users]([UserId]);
    END;

    /* 5. Query indexes */
    IF NOT EXISTS (
        SELECT 1 FROM sys.indexes
        WHERE [object_id] = OBJECT_ID(N'[access].[Areas]')
          AND [name] = N'IX_Areas_Active'
    )
    BEGIN
        CREATE NONCLUSTERED INDEX [IX_Areas_Active]
        ON [access].[Areas] ([IsActive], [Name])
        INCLUDE ([Code], [Description], [IsSystem]);
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.indexes
        WHERE [object_id] = OBJECT_ID(N'[access].[Roles]')
          AND [name] = N'IX_Roles_PrimaryArea_Active'
    )
    BEGIN
        EXEC sys.sp_executesql N'
            CREATE NONCLUSTERED INDEX [IX_Roles_PrimaryArea_Active]
            ON [access].[Roles] ([PrimaryAreaId], [IsActive])
            INCLUDE ([Code], [Name], [IsSystem]);
        ';
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.indexes
        WHERE [object_id] = OBJECT_ID(N'[access].[Permissions]')
          AND [name] = N'IX_Permissions_Area_Active'
    )
    BEGIN
        EXEC sys.sp_executesql N'
            CREATE NONCLUSTERED INDEX [IX_Permissions_Area_Active]
            ON [access].[Permissions] ([AreaId], [IsActive])
            INCLUDE ([Code], [ModuleCode], [Description]);
        ';
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.indexes
        WHERE [object_id] = OBJECT_ID(N'[access].[RolePermissions]')
          AND [name] = N'IX_RolePermissions_Permission'
    )
    BEGIN
        CREATE NONCLUSTERED INDEX [IX_RolePermissions_Permission]
        ON [access].[RolePermissions] ([PermissionId], [RoleId]);
    END;

    IF NOT EXISTS (
        SELECT 1 FROM sys.indexes
        WHERE [object_id] = OBJECT_ID(N'[access].[RoleGrantRules]')
          AND [name] = N'IX_RoleGrantRules_Grantee'
    )
    BEGIN
        CREATE NONCLUSTERED INDEX [IX_RoleGrantRules_Grantee]
        ON [access].[RoleGrantRules] ([GranteeRoleId], [GrantorRoleId]);
    END;

    /*
       6. Least privilege:
       remove the broad schema-level write grant given by the original
       database/database.sql script. The runtime role remains read-only on
       access until narrowly scoped stored procedures are introduced.
    */
    IF DATABASE_PRINCIPAL_ID(N'hortigen_runtime') IS NOT NULL
    BEGIN
        REVOKE INSERT, UPDATE, DELETE
            ON SCHEMA::[access]
            FROM [hortigen_runtime];

        GRANT SELECT
            ON SCHEMA::[access]
            TO [hortigen_runtime];
    END;

    /* 7. Register migration. Existing migrations also use NULL checksums. */
    INSERT INTO [infra].[SchemaMigrations]
    (
        [MigrationId],
        [Description],
        [Checksum]
    )
    VALUES
    (
        '003_rbac_foundation',
        N'Introduces areas, cross-area role metadata, permission-area relationships and least-privilege access grants.',
        NULL
    );

    COMMIT TRANSACTION;

    PRINT 'Migration 003_rbac_foundation applied successfully.';
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0
        ROLLBACK TRANSACTION;

    THROW;
END CATCH;
GO

/* Post-migration verification */
SELECT
    a.[AreaId],
    a.[Code],
    a.[Name],
    a.[IsSystem],
    a.[IsActive]
FROM [access].[Areas] a
ORDER BY a.[Name];

EXEC sys.sp_executesql N'
    SELECT
        r.[RoleId],
        r.[Code],
        r.[Name],
        r.[IsSystem],
        r.[PrimaryAreaId],
        a.[Name] AS [PrimaryAreaName],
        r.[IsActive]
    FROM [access].[Roles] r
    LEFT JOIN [access].[Areas] a
        ON a.[AreaId] = r.[PrimaryAreaId]
    ORDER BY r.[RoleId];
';

EXEC sys.sp_executesql N'
    SELECT
        p.[Code] AS [PermissionCode],
        p.[ModuleCode],
        a.[Code] AS [AreaCode],
        a.[Name] AS [AreaName],
        p.[IsActive]
    FROM [access].[Permissions] p
    INNER JOIN [access].[Areas] a
        ON a.[AreaId] = p.[AreaId]
    ORDER BY a.[Code], p.[Code];
';

SELECT
    [MigrationId],
    [AppliedAtUtc],
    [Description],
    [Checksum]
FROM [infra].[SchemaMigrations]
WHERE [MigrationId] = '003_rbac_foundation';

SELECT
    grantee.[name] AS [DatabasePrincipal],
    dp.[state_desc] AS [PermissionState],
    dp.[permission_name] AS [Permission],
    dp.[class_desc] AS [PermissionScope],
    CASE
        WHEN dp.[class_desc] = 'SCHEMA'
            THEN SCHEMA_NAME(dp.[major_id])
        ELSE OBJECT_SCHEMA_NAME(dp.[major_id]) + N'.' + OBJECT_NAME(dp.[major_id])
    END AS [Securable]
FROM sys.database_permissions dp
INNER JOIN sys.database_principals grantee
    ON grantee.[principal_id] = dp.[grantee_principal_id]
WHERE grantee.[name] = N'hortigen_runtime'
  AND (
      dp.[class_desc] = 'SCHEMA'
      AND dp.[major_id] = SCHEMA_ID(N'access')
  )
ORDER BY dp.[permission_name];
GO