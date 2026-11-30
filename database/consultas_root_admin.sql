
USE [HORTIGEN];
GO

/* Consultar usuarios con el rol ROOT_ADMIN. */
SELECT
    u.UserId,
    u.Email,
    u.DisplayName,
    u.Status,
    u.CreatedAtUtc,
    r.Code AS RoleCode,
    r.Name AS RoleName,
    ra.AssignedAtUtc,
    ra.ScopeRootUserId,
    ra.RevokedAtUtc
FROM [identity].[Users] AS u
INNER JOIN [access].[RoleAssignments] AS ra
    ON ra.UserId = u.UserId
INNER JOIN [access].[Roles] AS r
    ON r.RoleId = ra.RoleId
WHERE
    r.Code = 'ROOT_ADMIN'
    AND ra.RevokedAtUtc IS NULL
ORDER BY
    ra.AssignedAtUtc DESC;
GO


--Consulta de Roles que tiene el usuario ROOT_ADMIN

USE [HORTIGEN];
GO

SELECT
    r.Code AS RoleCode,
    p.Code AS PermissionCode,
    p.ModuleCode,
    p.Description
FROM [access].[Roles] AS r
INNER JOIN [access].[RolePermissions] AS rp
    ON rp.RoleId = r.RoleId
INNER JOIN [access].[Permissions] AS p
    ON p.PermissionId = rp.PermissionId
WHERE r.Code = 'ROOT_ADMIN'
ORDER BY p.ModuleCode, p.Code;
GO

