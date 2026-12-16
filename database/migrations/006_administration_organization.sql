/*
 * HORTIGEN AUTH - 006_administration_organization
 * Ejecutar con una cuenta de despliegue (NO con hortigen_app), después de 001-005.
 * Idempotente. Haz un respaldo antes.
 */
USE [HORTIGEN];
GO
SET NOCOUNT ON;
SET XACT_ABORT ON;
SET ANSI_NULLS ON;
SET QUOTED_IDENTIFIER ON;
GO
IF SCHEMA_ID(N'organization') IS NULL EXEC(N'CREATE SCHEMA [organization] AUTHORIZATION [dbo];');
GO
BEGIN TRY
  BEGIN TRANSACTION;

  IF OBJECT_ID(N'[access].[Areas]', N'U') IS NULL
    THROW 51600, 'Falta la migración 003_rbac_foundation.', 1;

  IF OBJECT_ID(N'[organization].[Areas]', N'U') IS NULL
  CREATE TABLE [organization].[Areas](
    [AreaId] uniqueidentifier NOT NULL CONSTRAINT [PK_OrgAreas] PRIMARY KEY,
    [Code] varchar(50) NOT NULL CONSTRAINT [UQ_OrgAreas_Code] UNIQUE,
    [Name] nvarchar(100) NOT NULL,
    [Description] nvarchar(300) NULL,
    [IsActive] bit NOT NULL CONSTRAINT [DF_OrgAreas_Active] DEFAULT (1),
    [CreatedByUserId] uniqueidentifier NOT NULL REFERENCES [identity].[Users]([UserId]),
    [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OrgAreas_Created] DEFAULT SYSUTCDATETIME(),
    [UpdatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OrgAreas_Updated] DEFAULT SYSUTCDATETIME());

  IF OBJECT_ID(N'[organization].[Sections]', N'U') IS NULL
  CREATE TABLE [organization].[Sections](
    [SectionId] uniqueidentifier NOT NULL CONSTRAINT [PK_OrgSections] PRIMARY KEY,
    [AreaId] uniqueidentifier NOT NULL REFERENCES [organization].[Areas]([AreaId]),
    [Code] varchar(50) NOT NULL,
    [Name] nvarchar(100) NOT NULL,
    [Description] nvarchar(300) NULL,
    [IsActive] bit NOT NULL CONSTRAINT [DF_OrgSections_Active] DEFAULT (1),
    [CreatedByUserId] uniqueidentifier NOT NULL REFERENCES [identity].[Users]([UserId]),
    [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OrgSections_Created] DEFAULT SYSUTCDATETIME(),
    [UpdatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OrgSections_Updated] DEFAULT SYSUTCDATETIME(),
    CONSTRAINT [UQ_OrgSections_AreaCode] UNIQUE ([AreaId],[Code]),
    CONSTRAINT [UQ_OrgSections_AreaSection] UNIQUE ([AreaId],[SectionId]));

  IF OBJECT_ID(N'[organization].[UserAssignments]', N'U') IS NULL
  BEGIN
    CREATE TABLE [organization].[UserAssignments](
      [AssignmentId] uniqueidentifier NOT NULL CONSTRAINT [PK_OrgAssignments] PRIMARY KEY,
      [UserId] uniqueidentifier NOT NULL REFERENCES [identity].[Users]([UserId]),
      [AreaId] uniqueidentifier NOT NULL REFERENCES [organization].[Areas]([AreaId]),
      [SectionId] uniqueidentifier NULL,
      [Position] varchar(20) NOT NULL,
      [AssignedByUserId] uniqueidentifier NOT NULL REFERENCES [identity].[Users]([UserId]),
      [AssignedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OrgAssignments_At] DEFAULT SYSUTCDATETIME(),
      [EndedAtUtc] datetime2(3) NULL,
      [EndedByUserId] uniqueidentifier NULL REFERENCES [identity].[Users]([UserId]),
      CONSTRAINT [FK_OrgAssignments_Section] FOREIGN KEY ([AreaId],[SectionId])
        REFERENCES [organization].[Sections]([AreaId],[SectionId]),
      CONSTRAINT [CK_OrgAssignments_Position] CHECK (
        ([Position] = 'AREA_MANAGER' AND [SectionId] IS NULL) OR
        ([Position] IN ('SECTION_MANAGER','EMPLOYEE') AND [SectionId] IS NOT NULL)));
    CREATE UNIQUE INDEX [UX_OrgAssignments_User] ON [organization].[UserAssignments]([UserId]) WHERE [EndedAtUtc] IS NULL;
    CREATE UNIQUE INDEX [UX_OrgAssignments_AreaManager] ON [organization].[UserAssignments]([AreaId])
      WHERE [EndedAtUtc] IS NULL AND [Position] = 'AREA_MANAGER';
    CREATE UNIQUE INDEX [UX_OrgAssignments_SectionManager] ON [organization].[UserAssignments]([SectionId])
      WHERE [EndedAtUtc] IS NULL AND [Position] = 'SECTION_MANAGER';
  END;

  /* Permisos nuevos */
  IF NOT EXISTS (SELECT 1 FROM [access].[Areas] WHERE [Code] = 'organization')
    INSERT INTO [access].[Areas]([Code],[Name],[Description],[IsSystem])
    VALUES ('organization', N'Organización', N'Áreas, secciones y posiciones de la empresa.', 1);

  INSERT INTO [access].[Permissions]([Code],[ModuleCode],[Description],[AreaId])
  SELECT s.[Code], s.[ModuleCode], s.[Description], a.[AreaId]
  FROM (VALUES
    ('roles.create','access',N'Crear roles personalizados.'),
    ('organization.read','organization',N'Consultar la estructura organizacional.'),
    ('organization.manage','organization',N'Administrar áreas y secciones.'),
    ('organization.assign','organization',N'Asignar usuarios a áreas y secciones.')
  ) s([Code],[ModuleCode],[Description])
  JOIN [access].[Areas] a ON a.[Code] = s.[ModuleCode]
  WHERE NOT EXISTS (SELECT 1 FROM [access].[Permissions] p WHERE p.[Code] = s.[Code]);

  INSERT INTO [access].[RolePermissions]([RoleId],[PermissionId])
  SELECT r.[RoleId], p.[PermissionId]
  FROM (VALUES
    ('ROOT_ADMIN','roles.create'),
    ('ROOT_ADMIN','organization.read'),('ROOT_ADMIN','organization.manage'),('ROOT_ADMIN','organization.assign'),
    ('ADMINISTRATOR','organization.read'),('ADMINISTRATOR','organization.manage'),('ADMINISTRATOR','organization.assign'),
    ('MANAGER','organization.read'),('MANAGER','organization.assign'),
    ('OPERATOR','organization.read'),('VIEWER','organization.read')
  ) s([RoleCode],[PermissionCode])
  JOIN [access].[Roles] r ON r.[Code] = s.[RoleCode]
  JOIN [access].[Permissions] p ON p.[Code] = s.[PermissionCode]
  WHERE NOT EXISTS (SELECT 1 FROM [access].[RolePermissions] x
                    WHERE x.[RoleId] = r.[RoleId] AND x.[PermissionId] = p.[PermissionId]);

  /* Privilegios mínimos de ejecución (sin DELETE) */
  GRANT SELECT, INSERT, UPDATE ON SCHEMA::[organization] TO [hortigen_runtime];
  GRANT INSERT, UPDATE ON OBJECT::[access].[RoleAssignments] TO [hortigen_runtime];
  GRANT INSERT ON OBJECT::[access].[Roles] TO [hortigen_runtime];
  GRANT INSERT ON OBJECT::[access].[RolePermissions] TO [hortigen_runtime];
  GRANT INSERT ON OBJECT::[access].[RoleGrantRules] TO [hortigen_runtime];

  IF NOT EXISTS (SELECT 1 FROM [infra].[SchemaMigrations] WHERE [MigrationId] = '006_administration_organization')
    INSERT INTO [infra].[SchemaMigrations]([MigrationId],[Description])
    VALUES ('006_administration_organization', N'Estructura organizacional, permisos y grants de administración.');

  COMMIT TRANSACTION;
END TRY
BEGIN CATCH
  IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
  THROW;
END CATCH;
GO
