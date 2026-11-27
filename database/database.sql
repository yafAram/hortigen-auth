/*
 HORTIGEN AUTH - Initial Database Foundation
 Target: Microsoft SQL Server 2022 | Database: HORTIGEN_AUTH | Migration: 001
 Execute using a controlled deployment/admin account in SSMS.
 No default ROOT_ADMIN, password, SQL login or secret is created by this script.
 Password hashing, MFA encryption, token generation and authorization decisions
 belong to the application layer, not to SQL Server.
*/
CREATE DATABASE HORTIGEN
USE HORTIGEN;
GO
SET NOCOUNT ON;
SET XACT_ABORT ON;
GO

/* Schemas */
IF SCHEMA_ID(N'identity') IS NULL EXEC(N'CREATE SCHEMA [identity] AUTHORIZATION [dbo];');
GO
IF SCHEMA_ID(N'access') IS NULL EXEC(N'CREATE SCHEMA [access] AUTHORIZATION [dbo];');
GO
IF SCHEMA_ID(N'integration') IS NULL EXEC(N'CREATE SCHEMA [integration] AUTHORIZATION [dbo];');
GO
IF SCHEMA_ID(N'audit') IS NULL EXEC(N'CREATE SCHEMA [audit] AUTHORIZATION [dbo];');
GO
IF SCHEMA_ID(N'infra') IS NULL EXEC(N'CREATE SCHEMA [infra] AUTHORIZATION [dbo];');
GO

BEGIN TRY
 BEGIN TRANSACTION;

 /* Migration tracking */
 IF OBJECT_ID(N'[infra].[SchemaMigrations]', N'U') IS NULL
 CREATE TABLE [infra].[SchemaMigrations](
  [MigrationId] varchar(150) NOT NULL,
  [AppliedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_SchemaMigrations_AppliedAtUtc] DEFAULT SYSUTCDATETIME(),
  [Description] nvarchar(500) NOT NULL,
  [Checksum] varchar(128) NULL,
  CONSTRAINT [PK_SchemaMigrations] PRIMARY KEY CLUSTERED ([MigrationId]));

 /* Identity */
 IF OBJECT_ID(N'[identity].[Users]', N'U') IS NULL
 CREATE TABLE [identity].[Users](
  [UserId] uniqueidentifier NOT NULL CONSTRAINT [DF_Users_UserId] DEFAULT NEWSEQUENTIALID(),
  [Email] nvarchar(320) NOT NULL,
  [NormalizedEmail] nvarchar(320) NOT NULL,
  [DisplayName] nvarchar(160) NOT NULL,
  [Status] varchar(40) NOT NULL CONSTRAINT [DF_Users_Status] DEFAULT ('PENDING'),
  [EmailVerifiedAtUtc] datetime2(3) NULL,
  [ManagerUserId] uniqueidentifier NULL,
  [FailedLoginCount] smallint NOT NULL CONSTRAINT [DF_Users_FailedLoginCount] DEFAULT (0),
  [LockoutEndAtUtc] datetime2(3) NULL,
  [LastLoginAtUtc] datetime2(3) NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_Users_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [UpdatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_Users_UpdatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [DeactivatedAtUtc] datetime2(3) NULL,
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_Users] PRIMARY KEY CLUSTERED ([UserId]),
  CONSTRAINT [UQ_Users_NormalizedEmail] UNIQUE NONCLUSTERED ([NormalizedEmail]),
  CONSTRAINT [FK_Users_Manager] FOREIGN KEY ([ManagerUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_Users_Status] CHECK ([Status] IN ('PENDING','PASSWORD_CONFIGURED','MFA_ENROLLMENT_REQUIRED','MFA_VERIFIED','ACTIVE','SUSPENDED','DISABLED')),
  CONSTRAINT [CK_Users_FailedLoginCount] CHECK ([FailedLoginCount] >= 0),
  CONSTRAINT [CK_Users_ManagerNotSelf] CHECK ([ManagerUserId] IS NULL OR [ManagerUserId] <> [UserId]));

 IF OBJECT_ID(N'[identity].[UserCredentials]', N'U') IS NULL
 CREATE TABLE [identity].[UserCredentials](
  [UserId] uniqueidentifier NOT NULL,
  [PasswordHash] nvarchar(512) NOT NULL,
  [PasswordAlgorithm] varchar(30) NOT NULL CONSTRAINT [DF_UserCredentials_Algorithm] DEFAULT ('ARGON2ID'),
  [PasswordChangedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_UserCredentials_ChangedAtUtc] DEFAULT SYSUTCDATETIME(),
  [MustChangePassword] bit NOT NULL CONSTRAINT [DF_UserCredentials_MustChange] DEFAULT (0),
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_UserCredentials_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_UserCredentials] PRIMARY KEY CLUSTERED ([UserId]),
  CONSTRAINT [FK_UserCredentials_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_UserCredentials_Algorithm] CHECK ([PasswordAlgorithm] IN ('ARGON2ID','PBKDF2','BCRYPT')));

 IF OBJECT_ID(N'[identity].[MfaMethods]', N'U') IS NULL
 CREATE TABLE [identity].[MfaMethods](
  [MfaMethodId] uniqueidentifier NOT NULL CONSTRAINT [DF_MfaMethods_Id] DEFAULT NEWSEQUENTIALID(),
  [UserId] uniqueidentifier NOT NULL,
  [MethodType] varchar(20) NOT NULL,
  [FriendlyName] nvarchar(100) NULL,
  [SecretCiphertext] varbinary(max) NULL,
  [EncryptionKeyVersion] varchar(100) NULL,
  [LastAcceptedTotpStep] bigint NULL,
  [WebAuthnCredentialId] varbinary(1024) NULL,
  [WebAuthnPublicKey] varbinary(max) NULL,
  [WebAuthnSignCount] bigint NULL,
  [IsPrimary] bit NOT NULL CONSTRAINT [DF_MfaMethods_IsPrimary] DEFAULT (0),
  [VerifiedAtUtc] datetime2(3) NULL,
  [LastUsedAtUtc] datetime2(3) NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_MfaMethods_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [RevokedAtUtc] datetime2(3) NULL,
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_MfaMethods] PRIMARY KEY CLUSTERED ([MfaMethodId]),
  CONSTRAINT [FK_MfaMethods_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_MfaMethods_Type] CHECK ([MethodType] IN ('TOTP','WEBAUTHN')),
  CONSTRAINT [CK_MfaMethods_Data] CHECK (
   ([MethodType]='TOTP' AND [SecretCiphertext] IS NOT NULL AND [EncryptionKeyVersion] IS NOT NULL AND [WebAuthnCredentialId] IS NULL AND [WebAuthnPublicKey] IS NULL)
   OR ([MethodType]='WEBAUTHN' AND [WebAuthnCredentialId] IS NOT NULL AND [WebAuthnPublicKey] IS NOT NULL AND [SecretCiphertext] IS NULL)),
  CONSTRAINT [CK_MfaMethods_SignCount] CHECK ([WebAuthnSignCount] IS NULL OR [WebAuthnSignCount] >= 0));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[MfaMethods]') AND name = N'UX_MfaMethods_WebAuthnCredential')
     CREATE UNIQUE NONCLUSTERED INDEX [UX_MfaMethods_WebAuthnCredential] ON [identity].[MfaMethods]([WebAuthnCredentialId]) WHERE [WebAuthnCredentialId] IS NOT NULL AND [RevokedAtUtc] IS NULL;
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[MfaMethods]') AND name = N'IX_MfaMethods_User_Active')
     CREATE NONCLUSTERED INDEX [IX_MfaMethods_User_Active] ON [identity].[MfaMethods]([UserId],[MethodType]) INCLUDE ([IsPrimary],[VerifiedAtUtc]) WHERE [RevokedAtUtc] IS NULL;
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[MfaMethods]') AND name = N'UX_MfaMethods_OnePrimaryPerUser')
     CREATE UNIQUE NONCLUSTERED INDEX [UX_MfaMethods_OnePrimaryPerUser] ON [identity].[MfaMethods]([UserId]) WHERE [IsPrimary] = 1 AND [RevokedAtUtc] IS NULL;

 IF OBJECT_ID(N'[identity].[MfaRecoveryCodes]', N'U') IS NULL
 CREATE TABLE [identity].[MfaRecoveryCodes](
  [RecoveryCodeId] uniqueidentifier NOT NULL CONSTRAINT [DF_MfaRecoveryCodes_Id] DEFAULT NEWSEQUENTIALID(),
  [UserId] uniqueidentifier NOT NULL,
  [CodeHash] binary(32) NOT NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_MfaRecoveryCodes_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [UsedAtUtc] datetime2(3) NULL,
  CONSTRAINT [PK_MfaRecoveryCodes] PRIMARY KEY CLUSTERED ([RecoveryCodeId]),
  CONSTRAINT [FK_MfaRecoveryCodes_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [UQ_MfaRecoveryCodes_CodeHash] UNIQUE NONCLUSTERED ([CodeHash]));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[MfaRecoveryCodes]') AND name = N'IX_MfaRecoveryCodes_User_Unused')
     CREATE NONCLUSTERED INDEX [IX_MfaRecoveryCodes_User_Unused] ON [identity].[MfaRecoveryCodes]([UserId],[CreatedAtUtc]) WHERE [UsedAtUtc] IS NULL;

 IF OBJECT_ID(N'[identity].[UserSessions]', N'U') IS NULL
 CREATE TABLE [identity].[UserSessions](
  [SessionId] uniqueidentifier NOT NULL CONSTRAINT [DF_UserSessions_Id] DEFAULT NEWSEQUENTIALID(),
  [UserId] uniqueidentifier NOT NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_UserSessions_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [ExpiresAtUtc] datetime2(3) NOT NULL,
  [LastSeenAtUtc] datetime2(3) NULL,
  [RevokedAtUtc] datetime2(3) NULL,
  [RevokeReason] varchar(40) NULL,
  [IpAddress] varbinary(16) NULL,
  [UserAgent] nvarchar(512) NULL,
  [DeviceLabel] nvarchar(120) NULL,
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_UserSessions] PRIMARY KEY CLUSTERED ([SessionId]),
  CONSTRAINT [FK_UserSessions_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_UserSessions_Expiry] CHECK ([ExpiresAtUtc] > [CreatedAtUtc]),
  CONSTRAINT [CK_UserSessions_RevokeReason] CHECK ([RevokeReason] IS NULL OR [RevokeReason] IN ('LOGOUT','PASSWORD_CHANGE','ADMIN_ACTION','SECURITY_EVENT','EXPIRED','REFRESH_REUSE','MFA_RESET')));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[UserSessions]') AND name = N'IX_UserSessions_User_Active')
     CREATE NONCLUSTERED INDEX [IX_UserSessions_User_Active] ON [identity].[UserSessions]([UserId],[ExpiresAtUtc]) INCLUDE ([CreatedAtUtc],[LastSeenAtUtc]) WHERE [RevokedAtUtc] IS NULL;

 IF OBJECT_ID(N'[identity].[RefreshTokens]', N'U') IS NULL
 CREATE TABLE [identity].[RefreshTokens](
  [RefreshTokenId] uniqueidentifier NOT NULL CONSTRAINT [DF_RefreshTokens_Id] DEFAULT NEWSEQUENTIALID(),
  [SessionId] uniqueidentifier NOT NULL,
  [FamilyId] uniqueidentifier NOT NULL,
  [TokenHash] binary(32) NOT NULL,
  [IssuedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_RefreshTokens_IssuedAtUtc] DEFAULT SYSUTCDATETIME(),
  [ExpiresAtUtc] datetime2(3) NOT NULL,
  [ConsumedAtUtc] datetime2(3) NULL,
  [RevokedAtUtc] datetime2(3) NULL,
  [ReplacedByRefreshTokenId] uniqueidentifier NULL,
  CONSTRAINT [PK_RefreshTokens] PRIMARY KEY CLUSTERED ([RefreshTokenId]),
  CONSTRAINT [UQ_RefreshTokens_TokenHash] UNIQUE NONCLUSTERED ([TokenHash]),
  CONSTRAINT [FK_RefreshTokens_Session] FOREIGN KEY ([SessionId]) REFERENCES [identity].[UserSessions]([SessionId]),
  CONSTRAINT [FK_RefreshTokens_Replacement] FOREIGN KEY ([ReplacedByRefreshTokenId]) REFERENCES [identity].[RefreshTokens]([RefreshTokenId]),
  CONSTRAINT [CK_RefreshTokens_Expiry] CHECK ([ExpiresAtUtc] > [IssuedAtUtc]),
  CONSTRAINT [CK_RefreshTokens_ConsumedReplacement] CHECK ([ReplacedByRefreshTokenId] IS NULL OR [ConsumedAtUtc] IS NOT NULL));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[RefreshTokens]') AND name = N'IX_RefreshTokens_Family')
     CREATE NONCLUSTERED INDEX [IX_RefreshTokens_Family] ON [identity].[RefreshTokens]([FamilyId],[IssuedAtUtc]) INCLUDE ([SessionId],[ConsumedAtUtc],[RevokedAtUtc],[ExpiresAtUtc]);
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[identity].[RefreshTokens]') AND name = N'IX_RefreshTokens_Session')
     CREATE NONCLUSTERED INDEX [IX_RefreshTokens_Session] ON [identity].[RefreshTokens]([SessionId],[ExpiresAtUtc]);

 /* Access control */
 IF OBJECT_ID(N'[access].[Roles]', N'U') IS NULL
 CREATE TABLE [access].[Roles](
  [RoleId] int IDENTITY(1,1) NOT NULL,
  [Code] varchar(50) NOT NULL,
  [Name] nvarchar(100) NOT NULL,
  [Description] nvarchar(300) NULL,
  [IsSystem] bit NOT NULL CONSTRAINT [DF_Roles_IsSystem] DEFAULT (1),
  [IsActive] bit NOT NULL CONSTRAINT [DF_Roles_IsActive] DEFAULT (1),
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_Roles_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_Roles] PRIMARY KEY CLUSTERED ([RoleId]),
  CONSTRAINT [UQ_Roles_Code] UNIQUE NONCLUSTERED ([Code]));

 IF OBJECT_ID(N'[access].[Permissions]', N'U') IS NULL
 CREATE TABLE [access].[Permissions](
  [PermissionId] int IDENTITY(1,1) NOT NULL,
  [Code] varchar(120) NOT NULL,
  [ModuleCode] varchar(50) NOT NULL,
  [Description] nvarchar(300) NOT NULL,
  [IsActive] bit NOT NULL CONSTRAINT [DF_Permissions_IsActive] DEFAULT (1),
  CONSTRAINT [PK_Permissions] PRIMARY KEY CLUSTERED ([PermissionId]),
  CONSTRAINT [UQ_Permissions_Code] UNIQUE NONCLUSTERED ([Code]));

 IF OBJECT_ID(N'[access].[RolePermissions]', N'U') IS NULL
 CREATE TABLE [access].[RolePermissions](
  [RoleId] int NOT NULL,
  [PermissionId] int NOT NULL,
  [GrantedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_RolePermissions_GrantedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_RolePermissions] PRIMARY KEY CLUSTERED ([RoleId],[PermissionId]),
  CONSTRAINT [FK_RolePermissions_Role] FOREIGN KEY ([RoleId]) REFERENCES [access].[Roles]([RoleId]),
  CONSTRAINT [FK_RolePermissions_Permission] FOREIGN KEY ([PermissionId]) REFERENCES [access].[Permissions]([PermissionId]));

 IF OBJECT_ID(N'[access].[RoleGrantRules]', N'U') IS NULL
 CREATE TABLE [access].[RoleGrantRules](
  [GrantorRoleId] int NOT NULL,
  [GranteeRoleId] int NOT NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_RoleGrantRules_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_RoleGrantRules] PRIMARY KEY CLUSTERED ([GrantorRoleId],[GranteeRoleId]),
  CONSTRAINT [FK_RoleGrantRules_Grantor] FOREIGN KEY ([GrantorRoleId]) REFERENCES [access].[Roles]([RoleId]),
  CONSTRAINT [FK_RoleGrantRules_Grantee] FOREIGN KEY ([GranteeRoleId]) REFERENCES [access].[Roles]([RoleId]),
  CONSTRAINT [CK_RoleGrantRules_NoSelfGrant] CHECK ([GrantorRoleId] <> [GranteeRoleId]));

 IF OBJECT_ID(N'[access].[RoleAssignments]', N'U') IS NULL
 CREATE TABLE [access].[RoleAssignments](
  [AssignmentId] uniqueidentifier NOT NULL CONSTRAINT [DF_RoleAssignments_Id] DEFAULT NEWSEQUENTIALID(),
  [UserId] uniqueidentifier NOT NULL,
  [RoleId] int NOT NULL,
  [AssignedByUserId] uniqueidentifier NULL,
  [ScopeRootUserId] uniqueidentifier NULL,
  [AssignedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_RoleAssignments_AssignedAtUtc] DEFAULT SYSUTCDATETIME(),
  [ExpiresAtUtc] datetime2(3) NULL,
  [RevokedAtUtc] datetime2(3) NULL,
  [RevokedByUserId] uniqueidentifier NULL,
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_RoleAssignments] PRIMARY KEY CLUSTERED ([AssignmentId]),
  CONSTRAINT [FK_RoleAssignments_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [FK_RoleAssignments_Role] FOREIGN KEY ([RoleId]) REFERENCES [access].[Roles]([RoleId]),
  CONSTRAINT [FK_RoleAssignments_AssignedBy] FOREIGN KEY ([AssignedByUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [FK_RoleAssignments_RevokedBy] FOREIGN KEY ([RevokedByUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [FK_RoleAssignments_ScopeRoot] FOREIGN KEY ([ScopeRootUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_RoleAssignments_Expiry] CHECK ([ExpiresAtUtc] IS NULL OR [ExpiresAtUtc] > [AssignedAtUtc]));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[access].[RoleAssignments]') AND name = N'UX_RoleAssignments_Active')
     CREATE UNIQUE NONCLUSTERED INDEX [UX_RoleAssignments_Active] ON [access].[RoleAssignments]([UserId],[RoleId],[ScopeRootUserId]) WHERE [RevokedAtUtc] IS NULL;
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[access].[RoleAssignments]') AND name = N'IX_RoleAssignments_User')
     CREATE NONCLUSTERED INDEX [IX_RoleAssignments_User] ON [access].[RoleAssignments]([UserId],[RevokedAtUtc],[ExpiresAtUtc]) INCLUDE ([RoleId],[ScopeRootUserId]);

 IF OBJECT_ID(N'[access].[UserHierarchy]', N'U') IS NULL
 CREATE TABLE [access].[UserHierarchy](
  [AncestorUserId] uniqueidentifier NOT NULL,
  [DescendantUserId] uniqueidentifier NOT NULL,
  [Depth] int NOT NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_UserHierarchy_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_UserHierarchy] PRIMARY KEY CLUSTERED ([AncestorUserId],[DescendantUserId]),
  CONSTRAINT [FK_UserHierarchy_Ancestor] FOREIGN KEY ([AncestorUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [FK_UserHierarchy_Descendant] FOREIGN KEY ([DescendantUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_UserHierarchy_Depth] CHECK ([Depth] >= 0),
  CONSTRAINT [CK_UserHierarchy_Reflexive] CHECK (([AncestorUserId]=[DescendantUserId] AND [Depth]=0) OR ([AncestorUserId]<>[DescendantUserId] AND [Depth]>0)));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[access].[UserHierarchy]') AND name = N'IX_UserHierarchy_Descendant')
     CREATE NONCLUSTERED INDEX [IX_UserHierarchy_Descendant] ON [access].[UserHierarchy]([DescendantUserId],[AncestorUserId]) INCLUDE ([Depth]);

 /* OAuth integrations */
 IF OBJECT_ID(N'[integration].[OAuthClients]', N'U') IS NULL
 CREATE TABLE [integration].[OAuthClients](
  [OAuthClientId] uniqueidentifier NOT NULL CONSTRAINT [DF_OAuthClients_Id] DEFAULT NEWSEQUENTIALID(),
  [ClientKey] nvarchar(128) NOT NULL,
  [Name] nvarchar(160) NOT NULL,
  [ClientType] varchar(20) NOT NULL,
  [ClientSecretHash] binary(32) NULL,
  [TokenEndpointAuthMethod] varchar(40) NOT NULL,
  [IsActive] bit NOT NULL CONSTRAINT [DF_OAuthClients_IsActive] DEFAULT (1),
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OAuthClients_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [UpdatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OAuthClients_UpdatedAtUtc] DEFAULT SYSUTCDATETIME(),
  [RevokedAtUtc] datetime2(3) NULL,
  [RowVersion] rowversion NOT NULL,
  CONSTRAINT [PK_OAuthClients] PRIMARY KEY CLUSTERED ([OAuthClientId]),
  CONSTRAINT [UQ_OAuthClients_ClientKey] UNIQUE NONCLUSTERED ([ClientKey]),
  CONSTRAINT [CK_OAuthClients_ClientType] CHECK ([ClientType] IN ('PUBLIC','CONFIDENTIAL')),
  CONSTRAINT [CK_OAuthClients_AuthMethod] CHECK ([TokenEndpointAuthMethod] IN ('NONE','CLIENT_SECRET_BASIC','CLIENT_SECRET_POST','PRIVATE_KEY_JWT','MTLS')),
  CONSTRAINT [CK_OAuthClients_SecretPolicy] CHECK (([ClientType]='PUBLIC' AND [ClientSecretHash] IS NULL AND [TokenEndpointAuthMethod]='NONE') OR ([ClientType]='CONFIDENTIAL' AND [ClientSecretHash] IS NOT NULL AND [TokenEndpointAuthMethod]<>'NONE')));

 IF OBJECT_ID(N'[integration].[OAuthClientRedirectUris]', N'U') IS NULL
 CREATE TABLE [integration].[OAuthClientRedirectUris](
  [OAuthClientId] uniqueidentifier NOT NULL,
  [RedirectUriHash] binary(32) NOT NULL,
  [RedirectUri] nvarchar(2048) NOT NULL,
  [CreatedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OAuthRedirectUris_CreatedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_OAuthClientRedirectUris] PRIMARY KEY CLUSTERED ([OAuthClientId],[RedirectUriHash]),
  CONSTRAINT [FK_OAuthRedirectUris_Client] FOREIGN KEY ([OAuthClientId]) REFERENCES [integration].[OAuthClients]([OAuthClientId]));

 IF OBJECT_ID(N'[integration].[OAuthClientGrantTypes]', N'U') IS NULL
 CREATE TABLE [integration].[OAuthClientGrantTypes](
  [OAuthClientId] uniqueidentifier NOT NULL,
  [GrantType] varchar(60) NOT NULL,
  CONSTRAINT [PK_OAuthClientGrantTypes] PRIMARY KEY CLUSTERED ([OAuthClientId],[GrantType]),
  CONSTRAINT [FK_OAuthGrantTypes_Client] FOREIGN KEY ([OAuthClientId]) REFERENCES [integration].[OAuthClients]([OAuthClientId]),
  CONSTRAINT [CK_OAuthGrantTypes_Allowed] CHECK ([GrantType] IN ('authorization_code','client_credentials','refresh_token')));

 IF OBJECT_ID(N'[integration].[OAuthClientPermissions]', N'U') IS NULL
 CREATE TABLE [integration].[OAuthClientPermissions](
  [OAuthClientId] uniqueidentifier NOT NULL,
  [PermissionId] int NOT NULL,
  [GrantedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OAuthClientPermissions_GrantedAtUtc] DEFAULT SYSUTCDATETIME(),
  CONSTRAINT [PK_OAuthClientPermissions] PRIMARY KEY CLUSTERED ([OAuthClientId],[PermissionId]),
  CONSTRAINT [FK_OAuthClientPermissions_Client] FOREIGN KEY ([OAuthClientId]) REFERENCES [integration].[OAuthClients]([OAuthClientId]),
  CONSTRAINT [FK_OAuthClientPermissions_Permission] FOREIGN KEY ([PermissionId]) REFERENCES [access].[Permissions]([PermissionId]));

 IF OBJECT_ID(N'[integration].[OAuthAuthorizationCodes]', N'U') IS NULL
 CREATE TABLE [integration].[OAuthAuthorizationCodes](
  [AuthorizationCodeId] uniqueidentifier NOT NULL CONSTRAINT [DF_OAuthAuthorizationCodes_Id] DEFAULT NEWSEQUENTIALID(),
  [CodeHash] binary(32) NOT NULL,
  [OAuthClientId] uniqueidentifier NOT NULL,
  [UserId] uniqueidentifier NOT NULL,
  [RedirectUri] nvarchar(2048) NOT NULL,
  [PkceChallenge] varchar(128) NOT NULL,
  [PkceMethod] varchar(10) NOT NULL,
  [ScopeJson] nvarchar(max) NOT NULL,
  [Nonce] nvarchar(255) NULL,
  [IssuedAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_OAuthAuthorizationCodes_IssuedAtUtc] DEFAULT SYSUTCDATETIME(),
  [ExpiresAtUtc] datetime2(3) NOT NULL,
  [ConsumedAtUtc] datetime2(3) NULL,
  [RevokedAtUtc] datetime2(3) NULL,
  CONSTRAINT [PK_OAuthAuthorizationCodes] PRIMARY KEY CLUSTERED ([AuthorizationCodeId]),
  CONSTRAINT [UQ_OAuthAuthorizationCodes_CodeHash] UNIQUE NONCLUSTERED ([CodeHash]),
  CONSTRAINT [FK_OAuthAuthorizationCodes_Client] FOREIGN KEY ([OAuthClientId]) REFERENCES [integration].[OAuthClients]([OAuthClientId]),
  CONSTRAINT [FK_OAuthAuthorizationCodes_User] FOREIGN KEY ([UserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [CK_OAuthAuthorizationCodes_PkceMethod] CHECK ([PkceMethod]='S256'),
  CONSTRAINT [CK_OAuthAuthorizationCodes_ScopeJson] CHECK (ISJSON([ScopeJson])=1),
  CONSTRAINT [CK_OAuthAuthorizationCodes_Expiry] CHECK ([ExpiresAtUtc]>[IssuedAtUtc]));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[integration].[OAuthAuthorizationCodes]') AND name = N'IX_OAuthAuthorizationCodes_Expiry')
     CREATE NONCLUSTERED INDEX [IX_OAuthAuthorizationCodes_Expiry] ON [integration].[OAuthAuthorizationCodes]([ExpiresAtUtc],[ConsumedAtUtc]);

 /* Audit */
 IF OBJECT_ID(N'[audit].[SecurityEvents]', N'U') IS NULL
 CREATE TABLE [audit].[SecurityEvents](
  [SecurityEventId] bigint IDENTITY(1,1) NOT NULL,
  [OccurredAtUtc] datetime2(3) NOT NULL CONSTRAINT [DF_SecurityEvents_OccurredAtUtc] DEFAULT SYSUTCDATETIME(),
  [ActorUserId] uniqueidentifier NULL,
  [OAuthClientId] uniqueidentifier NULL,
  [EventType] varchar(120) NOT NULL,
  [ResourceType] varchar(80) NULL,
  [ResourceId] nvarchar(160) NULL,
  [Result] varchar(20) NOT NULL,
  [CorrelationId] uniqueidentifier NOT NULL,
  [IpAddress] varbinary(16) NULL,
  [UserAgent] nvarchar(512) NULL,
  [MetadataJson] nvarchar(max) NULL,
  CONSTRAINT [PK_SecurityEvents] PRIMARY KEY CLUSTERED ([SecurityEventId]),
  CONSTRAINT [FK_SecurityEvents_ActorUser] FOREIGN KEY ([ActorUserId]) REFERENCES [identity].[Users]([UserId]),
  CONSTRAINT [FK_SecurityEvents_OAuthClient] FOREIGN KEY ([OAuthClientId]) REFERENCES [integration].[OAuthClients]([OAuthClientId]),
  CONSTRAINT [CK_SecurityEvents_Result] CHECK ([Result] IN ('SUCCESS','FAILURE','DENIED')),
  CONSTRAINT [CK_SecurityEvents_Actor] CHECK ([ActorUserId] IS NOT NULL OR [OAuthClientId] IS NOT NULL OR [EventType] LIKE 'SYSTEM.%'),
  CONSTRAINT [CK_SecurityEvents_MetadataJson] CHECK ([MetadataJson] IS NULL OR ISJSON([MetadataJson])=1));
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[audit].[SecurityEvents]') AND name = N'IX_SecurityEvents_OccurredAt')
     CREATE NONCLUSTERED INDEX [IX_SecurityEvents_OccurredAt] ON [audit].[SecurityEvents]([OccurredAtUtc] DESC) INCLUDE ([EventType],[Result],[CorrelationId]);
 IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'[audit].[SecurityEvents]') AND name = N'IX_SecurityEvents_ActorUser')
     CREATE NONCLUSTERED INDEX [IX_SecurityEvents_ActorUser] ON [audit].[SecurityEvents]([ActorUserId],[OccurredAtUtc] DESC) WHERE [ActorUserId] IS NOT NULL;

 /* Initial role catalog - no user account is seeded */
 DECLARE @RoleSeed TABLE([Code] varchar(50),[Name] nvarchar(100),[Description] nvarchar(300));
 INSERT INTO @RoleSeed VALUES
 ('ROOT_ADMIN',N'Root Administrator',N'Administración global de la plataforma.'),
 ('ADMINISTRATOR',N'Administrator',N'Administración de una rama de la jerarquía.'),
 ('MANAGER',N'Manager',N'Gestión operativa dentro de su alcance.'),
 ('OPERATOR',N'Operator',N'Operación con permisos limitados.'),
 ('VIEWER',N'Viewer',N'Acceso de consulta.');
 INSERT INTO [access].[Roles]([Code],[Name],[Description],[IsSystem],[IsActive])
 SELECT s.[Code],s.[Name],s.[Description],1,1 FROM @RoleSeed s
 WHERE NOT EXISTS(SELECT 1 FROM [access].[Roles] r WHERE r.[Code]=s.[Code]);

 DECLARE @PermissionSeed TABLE([Code] varchar(120),[ModuleCode] varchar(50),[Description] nvarchar(300));
 INSERT INTO @PermissionSeed VALUES
 ('users.read','identity',N'Consultar usuarios dentro del alcance autorizado.'),
 ('users.create','identity',N'Crear usuarios dentro del alcance autorizado.'),
 ('users.update','identity',N'Actualizar usuarios dentro del alcance autorizado.'),
 ('users.suspend','identity',N'Suspender usuarios dentro del alcance autorizado.'),
 ('roles.read','access',N'Consultar catálogo de roles.'),
 ('roles.assign','access',N'Asignar roles permitidos dentro del alcance.'),
 ('roles.revoke','access',N'Revocar asignaciones dentro del alcance.'),
 ('permissions.read','access',N'Consultar catálogo de permisos.'),
 ('sessions.read','identity',N'Consultar sesiones dentro del alcance.'),
 ('sessions.revoke','identity',N'Revocar sesiones dentro del alcance.'),
 ('audit.read','audit',N'Consultar eventos de auditoría.'),
 ('security.settings.read','security',N'Consultar configuración de seguridad.'),
 ('security.settings.update','security',N'Modificar configuración de seguridad.');
 INSERT INTO [access].[Permissions]([Code],[ModuleCode],[Description],[IsActive])
 SELECT s.[Code],s.[ModuleCode],s.[Description],1 FROM @PermissionSeed s
 WHERE NOT EXISTS(SELECT 1 FROM [access].[Permissions] p WHERE p.[Code]=s.[Code]);

 DECLARE @RolePermissionSeed TABLE([RoleCode] varchar(50),[PermissionCode] varchar(120));
 INSERT INTO @RolePermissionSeed VALUES
 ('ROOT_ADMIN','users.read'),('ROOT_ADMIN','users.create'),('ROOT_ADMIN','users.update'),('ROOT_ADMIN','users.suspend'),('ROOT_ADMIN','roles.read'),('ROOT_ADMIN','roles.assign'),('ROOT_ADMIN','roles.revoke'),('ROOT_ADMIN','permissions.read'),('ROOT_ADMIN','sessions.read'),('ROOT_ADMIN','sessions.revoke'),('ROOT_ADMIN','audit.read'),('ROOT_ADMIN','security.settings.read'),('ROOT_ADMIN','security.settings.update'),
 ('ADMINISTRATOR','users.read'),('ADMINISTRATOR','users.create'),('ADMINISTRATOR','users.update'),('ADMINISTRATOR','users.suspend'),('ADMINISTRATOR','roles.read'),('ADMINISTRATOR','roles.assign'),('ADMINISTRATOR','roles.revoke'),('ADMINISTRATOR','permissions.read'),('ADMINISTRATOR','sessions.read'),('ADMINISTRATOR','sessions.revoke'),('ADMINISTRATOR','audit.read'),('ADMINISTRATOR','security.settings.read'),
 ('MANAGER','users.read'),('MANAGER','users.create'),('MANAGER','users.update'),('MANAGER','roles.read'),('MANAGER','permissions.read'),('MANAGER','sessions.read'),('MANAGER','sessions.revoke'),
 ('OPERATOR','users.read'),('OPERATOR','roles.read'),('OPERATOR','permissions.read'),('OPERATOR','sessions.read'),
 ('VIEWER','users.read'),('VIEWER','roles.read'),('VIEWER','permissions.read');
 INSERT INTO [access].[RolePermissions]([RoleId],[PermissionId])
 SELECT r.[RoleId],p.[PermissionId] FROM @RolePermissionSeed s
 JOIN [access].[Roles] r ON r.[Code]=s.[RoleCode]
 JOIN [access].[Permissions] p ON p.[Code]=s.[PermissionCode]
 WHERE NOT EXISTS(SELECT 1 FROM [access].[RolePermissions] x WHERE x.[RoleId]=r.[RoleId] AND x.[PermissionId]=p.[PermissionId]);

 DECLARE @GrantRuleSeed TABLE([GrantorCode] varchar(50),[GranteeCode] varchar(50));
 INSERT INTO @GrantRuleSeed VALUES
 ('ROOT_ADMIN','ADMINISTRATOR'),('ROOT_ADMIN','MANAGER'),('ROOT_ADMIN','OPERATOR'),('ROOT_ADMIN','VIEWER'),
 ('ADMINISTRATOR','MANAGER'),('ADMINISTRATOR','OPERATOR'),('ADMINISTRATOR','VIEWER'),
 ('MANAGER','OPERATOR'),('MANAGER','VIEWER');
 INSERT INTO [access].[RoleGrantRules]([GrantorRoleId],[GranteeRoleId])
 SELECT a.[RoleId],b.[RoleId] FROM @GrantRuleSeed s
 JOIN [access].[Roles] a ON a.[Code]=s.[GrantorCode]
 JOIN [access].[Roles] b ON b.[Code]=s.[GranteeCode]
 WHERE NOT EXISTS(SELECT 1 FROM [access].[RoleGrantRules] x WHERE x.[GrantorRoleId]=a.[RoleId] AND x.[GranteeRoleId]=b.[RoleId]);

 /* Database roles: runtime is not db_owner and has no DELETE/DDL rights */
 IF DATABASE_PRINCIPAL_ID(N'hortigen_runtime') IS NULL CREATE ROLE [hortigen_runtime] AUTHORIZATION [dbo];
 IF DATABASE_PRINCIPAL_ID(N'hortigen_audit_reader') IS NULL CREATE ROLE [hortigen_audit_reader] AUTHORIZATION [dbo];
 GRANT SELECT,INSERT,UPDATE ON SCHEMA::[identity] TO [hortigen_runtime];
 GRANT SELECT,INSERT,UPDATE ON SCHEMA::[access] TO [hortigen_runtime];
 GRANT SELECT,INSERT,UPDATE ON SCHEMA::[integration] TO [hortigen_runtime];
 GRANT INSERT ON OBJECT::[audit].[SecurityEvents] TO [hortigen_runtime];
 DENY UPDATE,DELETE ON OBJECT::[audit].[SecurityEvents] TO [hortigen_runtime];
 GRANT SELECT ON OBJECT::[audit].[SecurityEvents] TO [hortigen_audit_reader];

 IF NOT EXISTS(SELECT 1 FROM [infra].[SchemaMigrations] WHERE [MigrationId]='001_initial_identity_access')
 INSERT INTO [infra].[SchemaMigrations]([MigrationId],[Description],[Checksum])
 VALUES('001_initial_identity_access',N'Initial HORTIGEN Auth database foundation and seed catalogs.',NULL);

 COMMIT TRANSACTION;
END TRY
BEGIN CATCH
 IF @@TRANCOUNT>0 ROLLBACK TRANSACTION;
 THROW;
END CATCH;
GO

/* Verification */
SELECT s.[name] AS [SchemaName] FROM sys.schemas s
WHERE s.[name] IN ('identity','access','integration','audit','infra') ORDER BY s.[name];
SELECT sc.[name] AS [SchemaName],t.[name] AS [TableName]
FROM sys.tables t JOIN sys.schemas sc ON sc.schema_id=t.schema_id
WHERE sc.[name] IN ('identity','access','integration','audit','infra')
ORDER BY sc.[name],t.[name];
SELECT [Code],[Name],[IsActive] FROM [access].[Roles] ORDER BY [RoleId];
SELECT [Code],[ModuleCode],[IsActive] FROM [access].[Permissions] ORDER BY [ModuleCode],[Code];
SELECT [MigrationId],[AppliedAtUtc],[Description] FROM [infra].[SchemaMigrations] ORDER BY [AppliedAtUtc] DESC;
GO

/*
POST-DEPLOYMENT SECURITY CHECKLIST
1. Create a dedicated SQL Server LOGIN and database USER for the Node.js app;
   add it to [hortigen_runtime]. Do not use 'sa' from the application.
2. Never add the runtime login to db_owner, db_datareader or db_datawriter.
   Runtime has no DELETE or DDL permission. Use a separate deployment identity
   for migrations and schema changes.
3. Store Argon2id PHC hashes in PasswordHash. OWASP baseline: m=19 MiB, t=2,
   p=1; benchmark on production hardware and consider stronger settings.
4. Encrypt TOTP secrets in the application/KMS. Keep encryption keys outside DB.
   Store recovery-code HMAC-SHA-256 values (high-entropy codes), not plaintext.
5. Store SHA-256 hashes of cryptographically random opaque refresh tokens;
   rotate atomically. Reuse of a consumed token must revoke its token family.
6. OAuth authorization codes must be short-lived, one-time, bound to the client
   and exact redirect URI, and verified using PKCE S256. For redirect URI registry,
   RedirectUriHash is SHA-256 of the exact UTF-8 URI; compare the full URI as well.
7. Insert reflexive UserHierarchy rows (user = ancestor = descendant, Depth=0)
   for every user. Update closure rows and ManagerUserId atomically; reject cycles.
   A NULL AssignedByUserId in RoleAssignments is reserved for the one-time
   system bootstrap flow; normal role assignments must always record an actor.
8. Before reassigning a role, revoke expired/non-current assignments in the same
   transaction. The filtered unique index is based on RevokedAtUtc, not expiry.
9. Role/permission seed mappings are an initial policy proposal. Application
   services must enforce hierarchy scope and delegation; a permission code alone
   does not grant global access.
10. Runtime can INSERT audit events but cannot UPDATE/DELETE them. A sysadmin can
    still alter data; use protected backups/external immutable storage for stronger
    tamper evidence. Never log passwords, tokens, MFA secrets or recovery codes.
11. Restrict network exposure and use trusted TLS certificates in production.
*/
