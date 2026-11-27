# Migraciones SQL Server

Las migraciones de esquema se agregarán aquí como archivos SQL versionados y ordenados.

Convención sugerida:

- `0001_create_identity_users.sql`
- `0002_create_user_credentials.sql`
- `0003_create_access_roles.sql`

No se incluye todavía un ejecutor de migraciones ni DDL productivo. La primera migración se definirá junto con las restricciones, índices, claves foráneas y pruebas de integración de las entidades de identidad.
