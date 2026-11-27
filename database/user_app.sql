
USE [master];
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

DECLARE @LoginName sysname = N'hortigen_app';

-- Introducir una contraseña NUEVA y privada.
DECLARE @Password nvarchar(128) =
    N'jpzu#1g4MX.gPtyu1HzHP';

-- Validar que se haya sustituido el marcador.
IF @Password = N'REEMPLAZAR_POR_UNA_CONTRASENA_NUEVA'
BEGIN
    THROW 50001,
        'Debes configurar una contraseña nueva.',
        1;
END;

-- Validar longitud.
IF LEN(@Password) < 20
BEGIN
    THROW 50004,
        'La contraseña debe tener al menos 20 caracteres.',
        1;
END;

-- Crear login si no existe.
IF SUSER_ID(@LoginName) IS NULL
BEGIN
    DECLARE @Sql nvarchar(max);

    SET @Sql =
        N'CREATE LOGIN ' + QUOTENAME(@LoginName) +
        N' WITH PASSWORD = ' + QUOTENAME(@Password, '''') +
        N', CHECK_POLICY = ON' +
        N', CHECK_EXPIRATION = OFF' +
        N', DEFAULT_DATABASE = [HORTIGEN];';

    EXEC sys.sp_executesql @Sql;
END;

-- Comprobar que el login está habilitado.
IF EXISTS (
    SELECT 1
    FROM sys.server_principals
    WHERE name = @LoginName
      AND is_disabled = 1
)
BEGIN
    THROW 50002,
        'El login hortigen_app está deshabilitado.',
        1;
END;
GO

-- Asociar login con HORTIGEN.
USE [HORTIGEN];
GO

-- Evitar continuar si no se creó el login.
IF SUSER_ID(N'hortigen_app') IS NULL
BEGIN
    THROW 50005,
        'No existe el login hortigen_app. Verifica el primer bloque.',
        1;
END;

-- Crear usuario de base de datos.
IF DATABASE_PRINCIPAL_ID(N'hortigen_app') IS NULL
BEGIN
    CREATE USER [hortigen_app]
    FOR LOGIN [hortigen_app];
END;

-- Verificar el rol.
IF DATABASE_PRINCIPAL_ID(N'hortigen_runtime') IS NULL
BEGIN
    THROW 50003,
        'No existe el rol hortigen_runtime.',
        1;
END;

-- Agregar al rol si todavía no pertenece.
IF NOT EXISTS (
    SELECT 1
    FROM sys.database_role_members drm
    INNER JOIN sys.database_principals r
        ON r.principal_id = drm.role_principal_id
    INNER JOIN sys.database_principals m
        ON m.principal_id = drm.member_principal_id
    WHERE r.name = N'hortigen_runtime'
      AND m.name = N'hortigen_app'
)
BEGIN
    ALTER ROLE [hortigen_runtime]
    ADD MEMBER [hortigen_app];
END;
GO

-- Resultado de verificación.
SELECT
    member.name AS DatabaseUser,
    role.name AS DatabaseRole
FROM sys.database_role_members drm
INNER JOIN sys.database_principals role
    ON role.principal_id = drm.role_principal_id
INNER JOIN sys.database_principals member
    ON member.principal_id = drm.member_principal_id
WHERE member.name = N'hortigen_app';
GO
