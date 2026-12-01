# HORTIGEN Auth

**API modular de identidad y control de acceso de HORTIGEN.**

---

## Información general del proyecto

| Elemento | Versión / estado |
|---|---|
| Aplicación | `hortigen-auth` **0.3.0** |
| Documentación de arquitectura | **2.1 — 27/11/2026** |
| Node.js | **26.13.1** |
| TypeScript | 5.x |
| Framework HTTP | Fastify 5 |
| Persistencia | Microsoft SQL Server 2022 |
| Arquitectura | Monolito modular — Clean Architecture / Hexagonal |
| Estado | Fundaciones, bootstrap controlado de `ROOT_ADMIN`, verificación JWT RS256 y creación de usuarios implementados |

Esta entrega incorpora el dominio inicial de identidad y el procedimiento de inicialización segura del usuario raíz.

La versión `0.3.0` añade, además:

- Verificación de access tokens JWT firmados con **RS256** y guards HTTP de autenticación y autorización por permisos.
- Primer endpoint de negocio: `POST /api/v1/identity/users` (creación de usuarios), transaccional y auditado.
- Jerarquía de usuarios (responsable directo y cierre transitivo) y auditoría de eventos de seguridad.
- Scripts SQL de base de datos (`database/`), con catálogo de roles y permisos y un rol de ejecución de mínimo privilegio.
- Adaptador de cifrado de secretos MFA sobre OpenBao Transit (implementado, aún sin integrar).
- Contrato uniforme de errores HTTP y pruebas HTTP, de seguridad, de concurrencia y de autenticación.

Consulta el [historial de actualizaciones](#historial-de-actualizaciones) para el detalle por versión.

**Importante:** esta versión todavía no constituye un sistema completo de autenticación y no debe exponerse como una solución de autenticación productiva.

### Contenido

1. [Requisitos](#1-requisitos)
2. [Instalación](#2-instalación)
3. [Ejecutar la API sin base de datos](#3-ejecutar-la-api-sin-base-de-datos)
4. [Configurar SQL Server](#4-configurar-sql-server)
5. [Inicializar el usuario ROOT_ADMIN](#5-inicializar-el-usuario-root_admin)
6. [Compilar, verificar y probar](#6-compilar-verificar-y-probar)
7. [Endpoints disponibles](#7-endpoints-disponibles)
8. [Estructura del proyecto](#8-estructura-del-proyecto)
9. [Arquitectura y criterios de diseño](#9-arquitectura-y-criterios-de-diseño)
10. [Seguridad y límites de la entrega](#10-seguridad-y-límites-de-la-entrega)
11. [Próximos pasos](#11-próximos-pasos)
12. [Versionado](#12-versionado)
13. [Referencias técnicas oficiales](#13-referencias-técnicas-oficiales)

---

## 1. Requisitos

- Node.js **26.13.1**.
- npm incluido con Node.js.
- Microsoft SQL Server 2022 para ejecutar el bootstrap y habilitar la persistencia.
- Docker Desktop (opcional, para SQL Server local).
- Una herramienta administrativa de SQL Server para crear la base de datos y ejecutar la migración inicial.

La versión de Node.js se fija en los archivos `.node-version` y `.nvmrc`. El `package.json` restringe el runtime al rango `>=26.13.1 <27`.

Comprueba tu entorno:

```bash
node --version
npm --version
```

La versión esperada de Node.js es:

```text
v26.13.1
```

### Dependencias del proyecto

Declaradas en `package.json` (los rangos exactos resueltos están en `package-lock.json`):

| Paquete | Tipo | Rango declarado | Uso |
|---|---|---|---|
| `fastify` | Producción | `^5.0.0` | Servidor HTTP. |
| `mssql` | Producción | `^11.0.1` | Driver y pool de SQL Server. |
| `argon2` | Producción | `^0.41.1` | Hash de contraseñas con Argon2id. |
| `jose` | Producción | `^6.2.18` | Verificación de JWT RS256. |
| `dotenv` | Producción | `^16.4.7` | Carga de variables desde `.env`. |
| `@inquirer/prompts` | Producción | `^7.3.2` | Prompts interactivos de la CLI de bootstrap. |
| `typescript` | Desarrollo | `^5.8.3` | Compilación y verificación de tipos. |
| `tsx` | Desarrollo | `^4.19.0` | Ejecución en desarrollo y de la CLI. |
| `@types/node` | Desarrollo | `^26.0.0` | Tipos de Node.js. |
| `@types/mssql` | Desarrollo | `^12.3.1` | Tipos del driver SQL Server. |

El proyecto es privado (`"private": true`) y usa módulos ES (`"type": "module"`).
`tsconfig.json` compila a `ES2024` con `module` y `moduleResolution` en `NodeNext`, `strict` activo y, además, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitReturns`, `noImplicitOverride` y `noFallthroughCasesInSwitch`.

---

## 2. Instalación

Desde la raíz del proyecto, ejecuta:

```bash
npm install
cp .env.example .env
```

En PowerShell:

```powershell
Copy-Item .env.example .env
```

**Consideraciones de seguridad:**

- No subas el archivo `.env` al repositorio.
- Sustituye todos los valores de ejemplo.
- Utiliza contraseñas y secretos fuertes.
- No compartas contraseñas, claves ni cadenas de conexión en incidencias o registros.

### Referencia de variables de entorno

La configuración se lee y valida al iniciar (`src/app/config/environment.ts`). Una variable con formato inválido detiene el arranque.

| Variable | Valor por defecto del código | Valor de `.env.example` | Descripción |
|---|---|---|---|
| `NODE_ENV` | `development` | `development` | Entorno: `development`, `test` o `production`. |
| `APP_NAME` | `hortigen-auth` | `hortigen-auth` | Nombre de la aplicación, usado en logs. |
| `HOST` | `127.0.0.1` | `127.0.0.1` | Interfaz en la que escucha el servidor. |
| `PORT` | `3000` | `3000` | Puerto HTTP (entero entre 1 y 65535). |
| `LOG_LEVEL` | `info` | `info` | Nivel de log de Fastify. |
| `DATABASE_ENABLED` | `false` | `false` | Habilita la conexión a SQL Server. |
| `DB_SERVER` | `localhost` | `localhost` | Servidor SQL Server. |
| `DB_PORT` | `1433` | `1433` | Puerto (1–65535). |
| `DB_NAME` | `HORTIGEN` | `HORTIGEN_AUTH` | Base de datos. El script `database/database.sql` crea `HORTIGEN`. |
| `DB_USER` | `hortigen_app` | `sa` | Usuario SQL. `hortigen_app` es el usuario de ejecución que crea `database/user_app.sql`. |
| `DB_PASSWORD` | *(vacío)* | valor de ejemplo | Contraseña. Obligatoria si `DATABASE_ENABLED=true`. |
| `DB_ENCRYPT` | `true` | `true` | Cifrado de la conexión. |
| `DB_TRUST_SERVER_CERTIFICATE` | `false` | `false` | Confiar en el certificado del servidor (solo desarrollo local). |
| `DB_POOL_MAX` | `10` | `10` | Máximo de conexiones del pool (1–100). |
| `DB_POOL_MIN` | `0` | `0` | Mínimo de conexiones del pool (0–100). No puede superar `DB_POOL_MAX`. |
| `DB_CONNECTION_TIMEOUT_MS` | `15000` | `15000` | Tiempo máximo de conexión (1000–120000 ms). |
| `DB_REQUEST_TIMEOUT_MS` | `15000` | `15000` | Tiempo máximo por consulta (1000–120000 ms). |
| `JWT_ISSUER` | `https://auth.hortigen.local` | `https://auth.hortigen.local` | `iss` esperado en los access tokens. |
| `JWT_AUDIENCE` | `hortigen-api` | `hortigen-api` | `aud` esperado en los access tokens. |
| `JWT_PUBLIC_KEY` | *(vacío)* | *(vacío)* | Clave pública RSA en formato PEM (SPKI) para verificar firmas RS256. |

Los booleanos aceptan `true`, `1`, `yes`, `false`, `0` y `no`.

**Importante sobre `DB_NAME` y `DB_USER`:** si copias `.env.example` sin cambios, la aplicación apuntará a `HORTIGEN_AUTH` con el usuario `sa`. Ajusta ambos valores a la base de datos y al usuario que hayas creado (`HORTIGEN` y `hortigen_app` si usas los scripts de `database/`).

**Comportamiento de `JWT_PUBLIC_KEY`:**

- Si se define, se importa al arrancar. Una clave mal formada impide el arranque.
- Si está vacía, el servidor inicia, pero las rutas protegidas responden `503` (falla de forma cerrada).
- Puede escribirse en una sola línea usando `\n` literal como salto de línea; la configuración lo convierte a saltos reales.

**Validaciones adicionales cuando `NODE_ENV=production`:**

| Condición | Resultado |
|---|---|
| `DATABASE_ENABLED=false` | Error de arranque. |
| `JWT_PUBLIC_KEY` vacía | Error de arranque. |
| `DB_TRUST_SERVER_CERTIFICATE=true` | Error de arranque. |

El adaptador de OpenBao Transit (`OpenBaoTransitSecretProtector`) recibe su configuración (dirección, archivo de token, nombre de clave y tiempo de espera) por código; todavía no se lee desde variables de entorno.

---

## 3. Ejecutar la API sin base de datos

La configuración inicial de `.env.example` establece:

```env
DATABASE_ENABLED=false
```

Esto permite iniciar el servidor HTTP y comprobar los endpoints de salud sin conectarse a SQL Server.

Ejecuta:

```bash
npm run dev
```

Prueba los endpoints:

```bash
curl http://127.0.0.1:3000/health/live
curl http://127.0.0.1:3000/health/ready
```

### Respuestas esperadas

- `/health/live`: HTTP 200 si el proceso está activo.
- `/health/ready`: HTTP 200 si las dependencias requeridas están disponibles. Si la base de datos está deshabilitada, informa `database: disabled`.

---

## 4. Configurar SQL Server

### 4.1. Crear la base de datos

El script `database/database.sql` crea la base de datos `HORTIGEN` mediante su primera sentencia:

```sql
CREATE DATABASE HORTIGEN
```

Por ello no es necesario crearla antes. Si la base de datos ya existe, elimina o comenta esa línea antes de ejecutar el script.

Puedes ejecutarlo desde SQL Server Management Studio, `sqlcmd` u otra herramienta administrativa.

### 4.2. Configurar las variables de entorno

En el archivo `.env`, configura la conexión.

Ejemplo para una instancia local:

```env
DATABASE_ENABLED=true
DB_SERVER=localhost
DB_PORT=1433
DB_NAME=HORTIGEN
DB_USER=hortigen_app
DB_PASSWORD=TU_PASSWORD_FUERTE
DB_ENCRYPT=true
DB_TRUST_SERVER_CERTIFICATE=true
```

**Advertencia de seguridad:**

`DB_TRUST_SERVER_CERTIFICATE=true` se reserva exclusivamente para desarrollo local con un certificado autofirmado del contenedor.

No debe utilizarse en producción. En producción se debe validar el certificado TLS emitido por una autoridad de confianza.

La cuenta `sa` puede utilizarse temporalmente en un entorno local de aprovisionamiento si todavía no se dispone de otra cuenta administrativa. No debe configurarse como identidad permanente de la API.

Para la operación habitual se debe crear un login y usuario SQL específico con los permisos mínimos necesarios.

El script `database/user_app.sql` automatiza esa creación:

- Crea el login `hortigen_app` (con `CHECK_POLICY = ON` y base de datos predeterminada `HORTIGEN`) si no existe, y exige una contraseña de al menos 20 caracteres.
- Crea el usuario de base de datos y lo agrega al rol `hortigen_runtime`.
- Devuelve una consulta de verificación de la pertenencia al rol.

Antes de ejecutarlo, **establece una contraseña propia, nueva y privada** en la variable `@Password` del script, utiliza esa misma contraseña en `DB_PASSWORD` y no la subas al repositorio.

### 4.3. Iniciar SQL Server local con Docker (opcional)

Si el repositorio incluye `docker-compose.yml` y deseas utilizar el contenedor local:

```bash
docker compose up -d
```

Asegúrate de que la contraseña configurada en el contenedor coincida con `DB_PASSWORD` en `.env`.

El `docker-compose.yml` incluido define:

| Elemento | Valor |
|---|---|
| Servicio / contenedor | `sqlserver` / `hortigen-sqlserver` |
| Imagen | `mcr.microsoft.com/mssql/server:2022-latest` (edición `Developer`) |
| Contraseña de `sa` | Se toma de `DB_PASSWORD` (`MSSQL_SA_PASSWORD`). |
| Puerto publicado | `1433:1433` |
| Volumen persistente | `hortigen_sql_data` en `/var/opt/mssql` |
| Healthcheck | `sqlcmd` con `SELECT 1` cada 15 s (espera inicial de 30 s y hasta 10 reintentos). |

Ejecuta `docker compose up -d` con `DB_PASSWORD` disponible en el entorno o en `.env`. Para eliminar el contenedor conservando los datos, usa `docker compose down`; para eliminar también el volumen, `docker compose down -v`.

El contenedor usa `sa` como administrador. Tras crear la base de datos, ejecuta `database/user_app.sql` y configura la API con `hortigen_app`.

### 4.4. Aplicar la migración inicial

Ejecuta el siguiente script:

```text
database/database.sql
```

Ejecútalo con una cuenta administrativa de despliegue. El script registra la migración `001_initial_identity_access` en `infra.SchemaMigrations`.

El script crea los esquemas y objetos iniciales de:

- Identidad.
- Control de acceso.
- Integraciones.
- Auditoría.
- Infraestructura.

También incorpora los catálogos iniciales previstos.

**Importante:**

- La migración debe ejecutarse una sola vez por base de datos.
- Revisa el resultado antes de continuar.
- No ejecutes scripts DDL contra una base de datos productiva sin respaldo, revisión y un procedimiento de cambio aprobado.

### Contenido de la carpeta `database/`

| Archivo | Propósito |
|---|---|
| `database.sql` | Fundación de la base de datos (migración `001`): crea `HORTIGEN`, los cinco esquemas, tablas, restricciones, índices, catálogos iniciales de roles y permisos, y los roles de base de datos. No crea usuarios, contraseñas ni logins. Termina con consultas de verificación y una lista de comprobaciones de seguridad posteriores al despliegue. |
| `user_app.sql` | Crea el login `hortigen_app` y lo agrega al rol `hortigen_runtime`. |
| `consultas_root_admin.sql` | Consultas de apoyo: usuarios con el rol `ROOT_ADMIN` vigente y permisos de ese rol. |
| `migrations/README.md` | Convención prevista para futuras migraciones versionadas. Todavía no existe un ejecutor de migraciones. |
| `seeds/README.md` | Criterio de los datos iniciales: `ROOT_ADMIN` no se crea mediante un seed con contraseña fija, sino con el bootstrap controlado. |

### Esquemas y objetos creados

| Esquema | Tablas |
|---|---|
| `identity` | `Users`, `UserCredentials`, `MfaMethods`, `MfaRecoveryCodes`, `UserSessions`, `RefreshTokens` |
| `access` | `Roles`, `Permissions`, `RolePermissions`, `RoleGrantRules`, `RoleAssignments`, `UserHierarchy` |
| `integration` | `OAuthClients`, `OAuthClientRedirectUris`, `OAuthClientGrantTypes`, `OAuthClientPermissions`, `OAuthAuthorizationCodes` |
| `audit` | `SecurityEvents` |
| `infra` | `SchemaMigrations` |

### Modelo de datos

Identidad y control de acceso:

```mermaid
erDiagram
    IDENTITY_USERS ||--o{ IDENTITY_USERS : "responsable directo (ManagerUserId)"
    IDENTITY_USERS ||--o| IDENTITY_USER_CREDENTIALS : "credencial"
    IDENTITY_USERS ||--o{ IDENTITY_MFA_METHODS : "métodos MFA"
    IDENTITY_USERS ||--o{ IDENTITY_MFA_RECOVERY_CODES : "códigos de recuperación"
    IDENTITY_USERS ||--o{ IDENTITY_USER_SESSIONS : "sesiones"
    IDENTITY_USER_SESSIONS ||--o{ IDENTITY_REFRESH_TOKENS : "refresh tokens"
    IDENTITY_USERS ||--o{ ACCESS_ROLE_ASSIGNMENTS : "recibe"
    ACCESS_ROLES ||--o{ ACCESS_ROLE_ASSIGNMENTS : "se asigna"
    ACCESS_ROLES ||--o{ ACCESS_ROLE_PERMISSIONS : "otorga"
    ACCESS_PERMISSIONS ||--o{ ACCESS_ROLE_PERMISSIONS : "se otorga"
    ACCESS_ROLES ||--o{ ACCESS_ROLE_GRANT_RULES : "delegación (otorgante / receptor)"
    IDENTITY_USERS ||--o{ ACCESS_USER_HIERARCHY : "ancestro / descendiente"

    IDENTITY_USERS {
        uniqueidentifier UserId PK
        nvarchar NormalizedEmail UK
        nvarchar DisplayName
        varchar Status
        uniqueidentifier ManagerUserId FK
    }
    IDENTITY_USER_CREDENTIALS {
        uniqueidentifier UserId PK
        nvarchar PasswordHash
        varchar PasswordAlgorithm
        bit MustChangePassword
    }
    IDENTITY_MFA_METHODS {
        uniqueidentifier MfaMethodId PK
        varchar MethodType
        varbinary SecretCiphertext
        bit IsPrimary
    }
    IDENTITY_MFA_RECOVERY_CODES {
        uniqueidentifier RecoveryCodeId PK
        binary CodeHash UK
    }
    IDENTITY_USER_SESSIONS {
        uniqueidentifier SessionId PK
        datetime ExpiresAtUtc
        datetime RevokedAtUtc
    }
    IDENTITY_REFRESH_TOKENS {
        uniqueidentifier RefreshTokenId PK
        uniqueidentifier FamilyId
        binary TokenHash UK
    }
    ACCESS_ROLES {
        int RoleId PK
        varchar Code UK
        bit IsActive
    }
    ACCESS_PERMISSIONS {
        int PermissionId PK
        varchar Code UK
        varchar ModuleCode
    }
    ACCESS_ROLE_PERMISSIONS {
        int RoleId PK
        int PermissionId PK
    }
    ACCESS_ROLE_GRANT_RULES {
        int GrantorRoleId PK
        int GranteeRoleId PK
    }
    ACCESS_ROLE_ASSIGNMENTS {
        uniqueidentifier AssignmentId PK
        uniqueidentifier ScopeRootUserId FK
        datetime RevokedAtUtc
    }
    ACCESS_USER_HIERARCHY {
        uniqueidentifier AncestorUserId PK
        uniqueidentifier DescendantUserId PK
        int Depth
    }
```

Integraciones OAuth y auditoría:

```mermaid
erDiagram
    INTEGRATION_OAUTH_CLIENTS ||--o{ INTEGRATION_OAUTH_CLIENT_REDIRECT_URIS : "URIs de redirección"
    INTEGRATION_OAUTH_CLIENTS ||--o{ INTEGRATION_OAUTH_CLIENT_GRANT_TYPES : "grant types"
    INTEGRATION_OAUTH_CLIENTS ||--o{ INTEGRATION_OAUTH_CLIENT_PERMISSIONS : "permisos"
    ACCESS_PERMISSIONS ||--o{ INTEGRATION_OAUTH_CLIENT_PERMISSIONS : "se otorga"
    INTEGRATION_OAUTH_CLIENTS ||--o{ INTEGRATION_OAUTH_AUTHORIZATION_CODES : "códigos de autorización"
    IDENTITY_USERS ||--o{ INTEGRATION_OAUTH_AUTHORIZATION_CODES : "usuario"
    IDENTITY_USERS |o--o{ AUDIT_SECURITY_EVENTS : "actor"
    INTEGRATION_OAUTH_CLIENTS |o--o{ AUDIT_SECURITY_EVENTS : "cliente"

    INTEGRATION_OAUTH_CLIENTS {
        uniqueidentifier OAuthClientId PK
        nvarchar ClientKey UK
        varchar ClientType
        varchar TokenEndpointAuthMethod
    }
    INTEGRATION_OAUTH_CLIENT_REDIRECT_URIS {
        uniqueidentifier OAuthClientId PK
        binary RedirectUriHash PK
    }
    INTEGRATION_OAUTH_CLIENT_GRANT_TYPES {
        uniqueidentifier OAuthClientId PK
        varchar GrantType PK
    }
    INTEGRATION_OAUTH_CLIENT_PERMISSIONS {
        uniqueidentifier OAuthClientId PK
        int PermissionId PK
    }
    INTEGRATION_OAUTH_AUTHORIZATION_CODES {
        uniqueidentifier AuthorizationCodeId PK
        binary CodeHash UK
        varchar PkceMethod
    }
    AUDIT_SECURITY_EVENTS {
        bigint SecurityEventId PK
        varchar EventType
        varchar Result
        uniqueidentifier CorrelationId
    }
```

Convención de nombres del diagrama: `IDENTITY_USERS` corresponde a `[identity].[Users]`, `ACCESS_ROLES` a `[access].[Roles]`, y así sucesivamente. Solo se muestran columnas clave; la definición completa está en `database/database.sql`.

**Uso actual por el código:** `identity.Users`, `identity.UserCredentials`, `access.Roles`, `access.RoleAssignments`, `access.UserHierarchy` y `audit.SecurityEvents`. El resto de las tablas forman parte de la fundación de la base de datos y se utilizarán cuando se implementen MFA, sesiones, tokens de refresco y OAuth.

### Restricciones relevantes

- `identity.Users.Status` solo admite los estados definidos en el dominio (ver más abajo); `NormalizedEmail` es único y un usuario no puede ser su propio responsable.
- `identity.UserCredentials.PasswordAlgorithm` admite `ARGON2ID`, `PBKDF2` y `BCRYPT`.
- `access.UserHierarchy` exige filas reflexivas con `Depth = 0` y relaciones entre usuarios distintos con `Depth > 0`.
- `access.RoleAssignments` tiene un índice único filtrado por asignaciones no revocadas (`UserId`, `RoleId`, `ScopeRootUserId`).
- `audit.SecurityEvents.Result` admite `SUCCESS`, `FAILURE` y `DENIED`, exige un actor (usuario o cliente OAuth) salvo eventos `SYSTEM.*`, y `MetadataJson` debe ser JSON válido.
- Los códigos de autorización OAuth exigen PKCE con método `S256`.

### Catálogo inicial de roles y permisos

El script carga cinco roles y trece permisos. Es una propuesta inicial de política: la aplicación debe aplicar además el alcance jerárquico y la delegación, porque un código de permiso por sí solo no otorga acceso global.

| Rol | Permisos |
|---|---|
| `ROOT_ADMIN` | Todos (13): `users.read`, `users.create`, `users.update`, `users.suspend`, `roles.read`, `roles.assign`, `roles.revoke`, `permissions.read`, `sessions.read`, `sessions.revoke`, `audit.read`, `security.settings.read`, `security.settings.update` |
| `ADMINISTRATOR` | 12: los de `ROOT_ADMIN`, excepto `security.settings.update` |
| `MANAGER` | 7: `users.read`, `users.create`, `users.update`, `roles.read`, `permissions.read`, `sessions.read`, `sessions.revoke` |
| `OPERATOR` | 4: `users.read`, `roles.read`, `permissions.read`, `sessions.read` |
| `VIEWER` | 3: `users.read`, `roles.read`, `permissions.read` |

Reglas de delegación de roles (`access.RoleGrantRules`): `ROOT_ADMIN` puede otorgar `ADMINISTRATOR`, `MANAGER`, `OPERATOR` y `VIEWER`; `ADMINISTRATOR` puede otorgar `MANAGER`, `OPERATOR` y `VIEWER`; `MANAGER` puede otorgar `OPERATOR` y `VIEWER`.

### Permisos de base de datos

| Rol de base de datos | Permisos |
|---|---|
| `hortigen_runtime` | `SELECT`, `INSERT` y `UPDATE` sobre los esquemas `identity`, `access` e `integration`; solo `INSERT` sobre `audit.SecurityEvents` (con `UPDATE` y `DELETE` denegados). Sin `DELETE` ni DDL. |
| `hortigen_audit_reader` | `SELECT` sobre `audit.SecurityEvents`. |

El usuario de la aplicación no debe agregarse a `db_owner`, `db_datareader` ni `db_datawriter`. Los cambios de esquema deben ejecutarse con una identidad de despliegue distinta.

### Estados de usuario

`identity.Users.Status` admite los siguientes estados (definidos en `user-status.ts` y validados al leer de la base de datos; un valor desconocido produce un error):

| Estado | Uso actual |
|---|---|
| `PENDING` | Valor predeterminado de la columna. |
| `PASSWORD_CONFIGURED` | Definido. |
| `MFA_ENROLLMENT_REQUIRED` | Asignado al `ROOT_ADMIN` del bootstrap y a los usuarios creados mediante `POST /api/v1/identity/users`. |
| `MFA_VERIFIED` | Definido. |
| `ACTIVE` | Requerido en el usuario que crea a otros. Todavía ningún flujo implementado asigna este estado. |
| `SUSPENDED` | Definido. |
| `DISABLED` | Definido. |

Las transiciones entre estados se implementarán junto con los flujos de autenticación y MFA.

### 4.5. Iniciar la API con SQL habilitado

```bash
npm run dev
```

La aplicación abre el pool al iniciar si `DATABASE_ENABLED=true`.

Si SQL Server no está disponible o la configuración es incorrecta, el proceso falla al iniciar. La aplicación no debe aceptar tráfico como preparada cuando una dependencia obligatoria no existe.

---

## 5. Inicializar el usuario ROOT_ADMIN

La versión `0.2.0` incorpora un procedimiento de inicialización controlado mediante CLI.

No existe un endpoint HTTP público para crear el usuario raíz.

Antes de ejecutarlo:

1. Verifica que SQL Server esté disponible.
2. Confirma que la migración inicial se aplicó correctamente.
3. Configura `DATABASE_ENABLED=true` y las credenciales de base de datos en `.env`.
4. Ejecuta el comando desde la raíz del proyecto.

```bash
npm run bootstrap:root
```

La CLI solicita los datos del usuario y captura la contraseña de forma oculta, solicitando confirmación.

### Controles de seguridad implementados

- La contraseña debe tener al menos 12 caracteres.
- La contraseña no debe superar 1024 bytes UTF-8.
- Las contraseñas se procesan con Argon2id.
- La configuración implementada utiliza `memoryCost=19456`, `timeCost=2`, `parallelism=1` y `hashLength=32`.
- El bootstrap utiliza una transacción SQL `SERIALIZABLE`.
- Se utiliza un bloqueo de aplicación para evitar inicializaciones concurrentes.
- Se comprueba que exista el rol `ROOT_ADMIN`.
- Se comprueba que no haya una asignación raíz activa previa.
- La creación del usuario, credencial, relación jerárquica reflexiva, asignación del rol y evento de auditoría se realiza dentro de la misma transacción.
- El usuario se crea en estado `MFA_ENROLLMENT_REQUIRED`.

**Importante:** este procedimiento no emite access tokens, refresh tokens ni una sesión autenticada.

El usuario raíz deberá completar el flujo MFA cuando dicho flujo se implemente.

Protege el acceso al equipo, terminal, variables de entorno y credenciales utilizadas para ejecutar el bootstrap.

### Flujo del bootstrap

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operador
    participant CLI as CLI bootstrap:root
    participant UC as BootstrapRootAdminUseCase
    participant H as Argon2PasswordHasher
    participant R as SqlServerRootAdminBootstrapRepository
    participant DB as SQL Server

    Op->>CLI: Correo, nombre y contraseña (oculta + confirmación)
    CLI->>CLI: Valida DATABASE_ENABLED=true y confirmación explícita
    CLI->>UC: execute(email, displayName, password)
    UC->>UC: Valida contraseña (12+ caracteres, máx. 1024 bytes UTF-8)
    UC->>UC: User.create() normaliza y valida el correo y el nombre
    UC->>H: hash(password) con Argon2id
    UC->>R: bootstrap(datos)
    R->>DB: BEGIN TRANSACTION SERIALIZABLE
    R->>DB: sp_getapplock exclusivo (15 s)
    R->>DB: Verifica rol ROOT_ADMIN activo
    R->>DB: Verifica que no exista asignación ROOT_ADMIN vigente
    R->>DB: INSERT Users, UserCredentials, UserHierarchy, RoleAssignments, SecurityEvents
    R->>DB: COMMIT
    R-->>UC: OK
    UC-->>CLI: userId, email, displayName, estado MFA_ENROLLMENT_REQUIRED
    CLI-->>Op: Administrador raíz creado
```

### Objetos creados por el bootstrap

Todo se crea dentro de la misma transacción; si cualquier paso falla, se revierte por completo.

| Objeto | Contenido |
|---|---|
| `identity.Users` | Usuario con estado `MFA_ENROLLMENT_REQUIRED`. |
| `identity.UserCredentials` | Hash Argon2id, `PasswordAlgorithm = 'ARGON2ID'`, `MustChangePassword = 0`. |
| `access.UserHierarchy` | Relación reflexiva (ancestro = descendiente) con `Depth = 0`. |
| `access.RoleAssignments` | Asignación del rol `ROOT_ADMIN`, asignada por el propio usuario y sin alcance (`ScopeRootUserId = NULL`). |
| `audit.SecurityEvents` | Evento `IDENTITY.ROOT_ADMIN_BOOTSTRAPPED` con resultado `SUCCESS` y un `CorrelationId` nuevo. |

### Errores controlados del bootstrap

| Error | Causa | Resultado en la CLI |
|---|---|---|
| `InvalidUserDataError` | Contraseña, correo o nombre inválidos; las contraseñas no coinciden. | Mensaje y código de salida 1. |
| `EmailAlreadyExistsError` | Violación de unicidad de correo (errores SQL 2601 o 2627). | Mensaje y código de salida 1. |
| `RootAdminAlreadyBootstrappedError` | Ya existe una asignación `ROOT_ADMIN` vigente. | Mensaje y código de salida 1. |
| `RootAdminRoleNotConfiguredError` | No existe un rol `ROOT_ADMIN` activo en `access.Roles`. | Mensaje y código de salida 1. |
| Cualquier otro error | Fallo interno o de infraestructura. | Mensaje genérico sin detalles y código de salida 1. |

Si el operador no confirma la creación, la CLI termina sin realizar cambios.

---

## 6. Compilar, verificar y probar

Ejecuta los siguientes comandos desde la raíz del proyecto:

### Verificar tipos TypeScript

```bash
npm run typecheck
```

### Ejecutar pruebas

```bash
npm test
```

### Compilar el proyecto

```bash
npm run build
```

### Iniciar la aplicación compilada

```bash
npm start
```

### Scripts disponibles

| Comando | Descripción |
|---|---|
| `npm run dev` | Inicia el servidor en modo desarrollo mediante `tsx`. |
| `npm run typecheck` | Ejecuta TypeScript sin emitir archivos. |
| `npm test` | Compila el proyecto y ejecuta los tests compilados con el test runner integrado de Node.js. |
| `npm run build` | Compila TypeScript en `dist/`. |
| `npm start` | Inicia la aplicación compilada desde `dist/main.js`. |
| `npm run clean` | Elimina el directorio `dist/`. |
| `npm run bootstrap:root` | Ejecuta el procedimiento CLI de inicialización de `ROOT_ADMIN`. |
| `npm run test:security` | Compila y ejecuta únicamente las pruebas de seguridad: creación de usuarios (caso de uso y HTTP), seguridad HTTP y autenticación RS256. |

Las pruebas unitarias y HTTP disponibles utilizan el test runner integrado de Node.js y `fastify.inject()`.

Las pruebas que no requieren persistencia no necesitan SQL Server. El bootstrap y las pruebas de persistencia sí requieren una instancia configurada.

### Estado de verificación registrado

Con fecha **27/11/2026**, se confirmó que los siguientes comandos finalizaron correctamente en el entorno de desarrollo:

| Verificación | Resultado registrado |
|---|---|
| `npm run typecheck` | Aprobado |
| `npm test` | Aprobado |
| `npm run build` | Aprobado |

Este registro refleja la confirmación reportada para esta entrega.

No representa por sí mismo una certificación de:

- Pruebas de integración SQL.
- Pruebas de concurrencia.
- Pruebas E2E de autenticación.
- Pruebas MFA.
- SAST/DAST.
- Auditoría de seguridad.

No se consignan cantidades de pruebas ni porcentajes de cobertura porque no se dispone de un reporte con esas métricas.

El registro anterior no se ha vuelto a ejecutar como parte de la actualización de esta documentación. Antes de publicar una versión, ejecuta `npm run typecheck`, `npm test` y `npm run build` y actualiza el registro.

### Inventario de pruebas

Casos de prueba **declarados** en el código (no equivale a un resultado de ejecución ni a una medida de cobertura):

| Archivo | Alcance | Casos |
|---|---|---|
| `src/tests/health.test.ts` | Endpoints de salud: `live`, `ready` con SQL deshabilitado y con SQL no disponible. | 3 |
| `src/tests/identity/bootstrap-root-admin.use-case.test.ts` | Caso de uso de bootstrap: flujo exitoso, valor límite de 12 caracteres, 5 entradas inválidas y propagación de errores del hasher y del repositorio. | 9 |
| `src/tests/identity/http-security.integration.test.ts` | HTTP y seguridad con `fastify.inject()`: salud, errores internos sin fuga de detalles, validación de esquemas, JSON malformado, límite de payload, SQL injection y XSS en query, rutas y métodos inexistentes, errores inesperados. | 13 |
| `src/tests/shared/rs256-authentication.test.ts` | Guards RS256: sin token (401), token válido, firma alterada, token expirado, permiso ausente (403) y permiso presente. | 6 |
| `src/tests/identity/create-user.use-case.test.ts` | `CreateUserUseCase`: flujo exitoso, validaciones, administrador inactivo, correo duplicado, fallos de hasher, jerarquía y auditoría (con rollback), carga concurrente de 250 usuarios y carrera por un mismo correo. | 12 |
| `src/tests/identity/create-user.http.integration.test.ts` | `POST /api/v1/identity/users`: autenticación, permisos, token alterado, caso exitoso, rechazo de asignación masiva de roles y de suplantación del actor, validación de cuerpo, JSON malformado, límite de tamaño, SQL injection y HTML, errores internos y 150 solicitudes concurrentes. | 14 |
| **Total declarado** | | **57** |

Las pruebas de RS256 y de creación de usuarios generan un par de claves RSA en memoria y registran, cuando es necesario, rutas auxiliares (`/__test/...`) únicamente dentro de la prueba; esas rutas no forman parte de la API.

Ninguna de estas pruebas requiere SQL Server: la base de datos y los repositorios se sustituyen por dobles de prueba. Por lo tanto, las consultas SQL reales (incluida la jerarquía y la auditoría) todavía no cuentan con pruebas de integración contra una instancia de SQL Server.

---

## 7. Endpoints disponibles

Actualmente se encuentran disponibles los siguientes endpoints:

| Método | Ruta | Uso |
|---|---|---|
| GET | `/health/live` | Comprueba que el proceso está vivo. |
| GET | `/health/ready` | Comprueba si la aplicación está preparada para recibir tráfico. |
| POST | `/api/v1/identity/users` | Crea un usuario bajo la responsabilidad del usuario autenticado. Requiere JWT RS256 con el permiso `users.create`. |

Todavía no se han implementado endpoints de:

- Login.
- Registro.
- MFA.
- Consulta, actualización y suspensión de usuarios (solo existe la creación).
- Administración de roles.
- Administración de permisos.

Se incorporarán junto con sus casos de uso, contratos, controles de seguridad y pruebas correspondientes.

### Contratos de los endpoints de salud

**`GET /health/live`** — HTTP 200:

```json
{ "status": "ok", "service": "hortigen-auth" }
```

**`GET /health/ready`**

| Situación | HTTP | Cuerpo |
|---|---|---|
| SQL deshabilitado (`DATABASE_ENABLED=false`) | 200 | `{ "status": "ready", "dependencies": { "database": "disabled" } }` |
| SQL habilitado y responde | 200 | `{ "status": "ready", "dependencies": { "database": "connected" } }` |
| SQL habilitado y no responde | 503 | `{ "status": "not_ready", "dependencies": { "database": "unavailable" } }` |

Ambos endpoints son públicos y sus respuestas se serializan con esquemas explícitos (`additionalProperties: false`).

### Crear usuario — `POST /api/v1/identity/users`

Crea un usuario cuyo responsable directo es el usuario autenticado (el `sub` del JWT).

**Requisitos:**

- Encabezado `Authorization: Bearer <JWT RS256>` con el permiso `users.create`.
- El usuario autenticado debe existir en la base de datos con estado `ACTIVE`.
- `DATABASE_ENABLED=true`. Sin base de datos conectada, la operación no puede completarse y responde `500`.

**Cuerpo de la solicitud** (`application/json`, tamaño máximo 16 KiB; no se aceptan propiedades adicionales):

| Campo | Tipo | Reglas |
|---|---|---|
| `email` | string | 5–320 caracteres, formato `algo@dominio.tld`. Se normaliza a minúsculas para la unicidad. |
| `displayName` | string | 2–160 caracteres. |
| `temporaryPassword` | string | 12–1024 caracteres (máximo 1024 bytes UTF-8). |

**Ejemplo:**

```bash
curl -X POST http://127.0.0.1:3000/api/v1/identity/users \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email":"usuario@ejemplo.com","displayName":"Nombre Apellido","temporaryPassword":"una-contrasena-temporal-segura"}'
```

**Respuesta exitosa — HTTP 201:**

```json
{
  "success": true,
  "data": {
    "userId": "0b8d7f0e-5c1a-4a7e-9a3b-6f3d2c1e8a90",
    "email": "usuario@ejemplo.com",
    "displayName": "Nombre Apellido",
    "status": "MFA_ENROLLMENT_REQUIRED",
    "managerUserId": "6c2f4e1a-9d35-4b8c-a7f0-1e5d3b9c2a44"
  }
}
```

**Respuestas de error:**

| HTTP | Causa |
|---|---|
| 400 | Cuerpo inválido (esquema, tipos, propiedades adicionales, JSON malformado) o datos rechazados por el dominio. |
| 401 | Token ausente, mal formado, expirado o con firma o claims inválidos. |
| 403 | El token no incluye `users.create`, o el usuario autenticado no está `ACTIVE` en la base de datos. |
| 409 | Ya existe una cuenta con ese correo. |
| 413 | El cuerpo supera el límite de 16 KiB. |
| 503 | La verificación de tokens no está configurada (`JWT_PUBLIC_KEY` vacía). |

**Efectos de una creación exitosa**, todos dentro de una única transacción (si algo falla, se revierte todo):

| Objeto | Resultado |
|---|---|
| `identity.Users` | Usuario con estado `MFA_ENROLLMENT_REQUIRED` y `ManagerUserId` = usuario autenticado. |
| `identity.UserCredentials` | Hash Argon2id de la contraseña temporal y `MustChangePassword = 1`. |
| `access.UserHierarchy` | Se copian los ancestros del responsable con profundidad + 1 y se crea la fila reflexiva del nuevo usuario. Se rechazan ciclos. |
| `audit.SecurityEvents` | Evento `IDENTITY.USER_CREATED` (`SUCCESS`) con `managerUserId` e `initialStatus` en `MetadataJson`. |

El usuario creado **no recibe roles ni permisos**. El actor se toma siempre del token, nunca del cuerpo de la solicitud. El hash de la contraseña se calcula antes de abrir la transacción.

```mermaid
sequenceDiagram
    autonumber
    actor Cli as Cliente
    participant G as Guards HTTP
    participant R as identity.routes
    participant UC as CreateUserUseCase
    participant H as Argon2PasswordHasher
    participant U as UnitOfWork (SQL Server)

    Cli->>G: POST /api/v1/identity/users + Bearer JWT
    G->>G: authenticate (RS256) y requirePermissions('users.create')
    G->>R: request.auth = principal
    R->>R: Valida el cuerpo con el esquema JSON
    R->>UC: execute(actorUserId = sub, email, displayName, temporaryPassword)
    UC->>UC: Valida contraseña y User.create()
    UC->>H: hash(temporaryPassword)
    UC->>U: execute(transacción)
    U->>U: Busca al actor y exige estado ACTIVE
    U->>U: Comprueba que el correo no exista
    U->>U: INSERT usuario y credencial (MustChangePassword = 1)
    U->>U: Jerarquía: copia ancestros y fila reflexiva
    U->>U: Auditoría IDENTITY.USER_CREATED
    U-->>UC: COMMIT
    UC-->>R: userId, email, displayName, status, managerUserId
    R-->>Cli: 201 Created
```

**Limitación actual:** todavía no existe un emisor de tokens ni un flujo que lleve a un usuario al estado `ACTIVE` (el `ROOT_ADMIN` del bootstrap queda en `MFA_ENROLLMENT_REQUIRED`). Por ello, este endpoint no puede utilizarse de extremo a extremo en un entorno real hasta implementar el login y el enrolamiento MFA; sus pruebas se ejecutan con tokens generados en memoria y dobles de repositorio.

### Formato de errores HTTP

Todas las respuestas de error comparten la misma estructura y nunca incluyen mensajes internos ni *stack traces*:

```json
{
  "error": "Unauthorized",
  "message": "Se requiere autenticación válida.",
  "statusCode": 401,
  "requestId": "3f1c2c9e-8d4a-4f0e-9a52-0d7f1c6b2a10"
}
```

| Código | `error` | Cuándo se produce |
|---|---|---|
| 400 | `Bad Request` | Solicitud inválida (validación de esquema, JSON malformado o datos rechazados por el dominio). |
| 401 | `Unauthorized` | Falta el token, está mal formado, expiró o su firma, `iss`, `aud` o claims no son válidos. |
| 403 | `Forbidden` | El token es válido, pero no incluye todos los permisos requeridos o el actor no está habilitado. |
| 404 | `Not Found` | El recurso no existe. |
| 409 | `Conflict` | El recurso entra en conflicto con un registro existente (por ejemplo, correo duplicado). |
| 413 | `Payload Too Large` | El cuerpo excede el límite permitido. |
| 503 | `Service Unavailable` | La verificación de tokens no está configurada (`JWT_PUBLIC_KEY` vacía) en una ruta protegida. |
| 500 | `Internal Server Error` | Error no controlado. Se registra en el servidor y el cliente recibe un mensaje genérico. |

El campo `requestId` coincide con el identificador de la solicitud en los logs. Fastify toma el valor del encabezado `x-request-id` cuando se recibe; en caso contrario, se genera un UUID.

### Protección de rutas con JWT RS256

La infraestructura de protección de rutas está disponible para todos los módulos; el endpoint de creación de usuarios es el primero que la utiliza.

```mermaid
flowchart TD
    A([Solicitud HTTP]) --> B{"Encabezado Authorization<br/>con formato Bearer JWT<br/>y máximo 8192 caracteres"}
    B -- No --> E401[/"401 Unauthorized"/]
    B -- Sí --> C{"¿JWT_PUBLIC_KEY<br/>configurada?"}
    C -- No --> E503[/"503 Service Unavailable"/]
    C -- Sí --> D{"Firma RS256, iss, aud,<br/>claims obligatorios<br/>y vigencia válidos"}
    D -- No --> E401
    D -- Sí --> F["request.auth = principal<br/>subject, tokenId, roles, permissions"]
    F --> G{"requirePermissions(...)<br/>¿tiene todos los permisos?"}
    G -- No --> E403[/"403 Forbidden"/]
    G -- Sí --> H([Controlador de la ruta])
```

**Reglas de verificación (`Rs256JwtTokenVerifier`):**

| Aspecto | Regla |
|---|---|
| Algoritmo | Solo `RS256`; cualquier otro se rechaza. |
| Clave | Clave pública SPKI en PEM (`JWT_PUBLIC_KEY`). |
| `iss` y `aud` | Deben coincidir con `JWT_ISSUER` y `JWT_AUDIENCE`. |
| Claims obligatorios | `sub`, `iat`, `exp` y `jti`. |
| Límites | `sub` y `jti` no vacíos y de hasta 128 caracteres; `exp` debe ser posterior a `iat`. |
| Desfase de reloj | Se rechaza un `iat` situado más de 60 segundos en el futuro. |
| `roles` y `permissions` | Opcionales. Si existen, deben ser arreglos de cadenas no vacías de hasta 128 caracteres; se eliminan duplicados. |
| Errores | Cualquier fallo de verificación se informa al cliente como `401`, sin detallar la causa. |

El principal autenticado (`AuthenticatedPrincipal`) contiene `subject`, `tokenId`, `roles` y `permissions`, tomados exclusivamente del token validado.

**Uso en una ruta:**

```typescript
app.get('/ejemplo', {
  preHandler: [
    app.security.authenticate,
    app.security.requirePermissions('users.read'),
  ],
}, async (request) => ({ subject: request.auth?.subject }));
```

`requirePermissions` exige **todos** los permisos indicados y lanza un error al registrarse la ruta si recibe una lista vacía o permisos inválidos. `request.auth` es `null` en rutas que no usan `authenticate`.

**Nota:** esta versión solo **verifica** tokens. Todavía no existe un emisor de tokens ni un endpoint de login.

---

## 8. Estructura del proyecto

Estructura principal de la entrega `0.3.0`:

```text
hortigen-auth/
│
├── src/
│   │
│   ├── app/
│   │   ├── config/
│   │   │   └── environment.ts
│   │   │
│   │   └── composition-root/
│   │       ├── create-app.ts
│   │       ├── create-identity-http-dependencies.ts
│   │       └── create-identity-persistence.ts
│   │
│   ├── modules/
│   │   │
│   │   ├── health/
│   │   │   └── presentation/
│   │   │       └── health.routes.ts
│   │   │
│   │   └── identity/
│   │       │
│   │       ├── domain/
│   │       │   ├── user.entity.ts
│   │       │   ├── user-status.ts
│   │       │   └── identity.errors.ts
│   │       │
│   │       ├── application/
│   │       │   ├── ports/
│   │       │   │   ├── password-hasher.port.ts
│   │       │   │   ├── root-admin-bootstrap.port.ts
│   │       │   │   ├── user.repository.port.ts
│   │       │   │   ├── user-credential.repository.port.ts
│   │       │   │   ├── user-hierarchy.repository.port.ts
│   │       │   │   └── mfa-secret-protector.port.ts
│   │       │   │
│   │       │   └── use-cases/
│   │       │       ├── bootstrap-root-admin.use-case.ts
│   │       │       └── create-user.use-case.ts
│   │       │
│   │       ├── infrastructure/
│   │       │   ├── cryptography/
│   │       │   │   ├── argon2-password-hasher.ts
│   │       │   │   └── openbao-transit-secret-protector.ts
│   │       │   │
│   │       │   └── persistence/
│   │       │       ├── sql-server-root-admin-bootstrap.repository.ts
│   │       │       ├── sql-server-user.repository.ts
│   │       │       ├── sql-server-user-credential.repository.ts
│   │       │       └── sql-server-user-hierarchy.repository.ts
│   │       │
│   │       └── presentation/
│   │           ├── cli/
│   │           │   └── bootstrap-root-admin.cli.ts
│   │           │
│   │           └── http/
│   │               └── identity.routes.ts
│   │
│   ├── shared/
│   │   ├── application/
│   │   │   └── ports/
│   │   │       ├── token-verifier.port.ts
│   │   │       ├── security-audit.port.ts
│   │   │       ├── transaction-context.port.ts
│   │   │       └── unit-of-work.port.ts
│   │   │
│   │   ├── infrastructure/
│   │   │   ├── cryptography/
│   │   │   │   └── rs256-jwt-token-verifier.ts
│   │   │   │
│   │   │   └── database/
│   │   │       ├── sql-server-connection.ts
│   │   │       ├── sql-server-security-audit.repository.ts
│   │   │       ├── sql-server-transaction-context.ts
│   │   │       └── sql-server-unit-of-work.ts
│   │   │
│   │   └── presentation/
│   │       └── http/
│   │           ├── authentication-guard.ts
│   │           ├── error-handler.ts
│   │           └── http-error.ts
│   │
│   ├── tests/
│   │   ├── health.test.ts
│   │   │
│   │   ├── identity/
│   │   │   ├── bootstrap-root-admin.use-case.test.ts
│   │   │   ├── create-user.use-case.test.ts
│   │   │   ├── create-user.http.integration.test.ts
│   │   │   └── http-security.integration.test.ts
│   │   │
│   │   └── shared/
│   │       └── rs256-authentication.test.ts
│   │
│   └── main.ts
│
├── database/
│   ├── database.sql
│   ├── user_app.sql
│   ├── consultas_root_admin.sql
│   │
│   ├── migrations/
│   │   └── README.md
│   │
│   └── seeds/
│       └── README.md
│
├── .env.example
├── .node-version
├── .nvmrc
├── docker-compose.yml
├── package.json
├── package-lock.json
├── tsconfig.json
└── README.md
```

### Responsabilidades de las capas

**Domain**

Contiene entidades, objetos de valor, invariantes y reglas de negocio puras.

No depende de Fastify, SQL Server ni librerías de infraestructura.

**Application**

Contiene los casos de uso y puertos requeridos.

Orquesta el dominio y define lo que necesita de infraestructura.

**Infrastructure**

Contiene adaptadores técnicos, como repositorios SQL y hashing de contraseñas.

Implementa los puertos definidos por las capas internas.

**Presentation**

Contiene rutas HTTP, CLI y contratos de entrada y salida.

No contiene reglas de negocio ni consulta SQL directamente desde los controladores.

**Composition Root**

Es el lugar donde se conectan las implementaciones concretas y se construye la aplicación.

### Dependencias entre capas

Las flechas indican "depende de". Las capas internas no conocen a las externas.

```mermaid
flowchart LR
    PRES["Presentation<br/>rutas HTTP, guards, CLI"] --> APP["Application<br/>casos de uso y puertos"]
    APP --> DOM["Domain<br/>entidades, reglas y errores"]
    INFRA["Infrastructure<br/>SQL Server, Argon2id, JWT RS256, OpenBao"] -. implementa puertos .-> APP
    ROOT["Composition Root<br/>create-app.ts y create-identity-*.ts"] --> PRES
    ROOT --> INFRA
```

### Composición de la aplicación

`main.ts` carga la configuración, abre el pool SQL, construye los casos de uso (`createIdentityHttpDependencies`) y crea la aplicación con `createApp()`, que arma la instancia de Fastify en este orden:

```mermaid
flowchart TD
    A["Configuración validada<br/>loadConfig()"] --> B["Fastify<br/>bodyLimit 16 KiB, redacción de logs, Ajv estricto, x-request-id"]
    B --> C["Hook onClose<br/>cierra el pool SQL"]
    C --> D["Error handler centralizado"]
    D --> E{"¿JWT_PUBLIC_KEY<br/>definida?"}
    E -- Sí --> F["Rs256JwtTokenVerifier"]
    E -- No --> G["UnavailableTokenVerifier<br/>falla de forma cerrada"]
    F --> H["Decoradores<br/>request.auth y app.security"]
    G --> H
    H --> I["Rutas de salud<br/>/health/live y /health/ready"]
    I --> J{"¿Dependencias de identity<br/>proporcionadas?"}
    J -- Sí --> K["Rutas de identity<br/>prefijo /api/v1/identity"]
    J -- No --> L([Aplicación lista])
    K --> L
```

Si cualquier paso de la construcción falla, `createApp()` cierra la aplicación (y con ella el pool SQL) antes de propagar el error. `main.ts` registra el apagado controlado ante `SIGINT` y `SIGTERM`.

`createIdentityPersistence()` construye los adaptadores SQL de identidad (usuarios, credenciales, bootstrap, jerarquía, auditoría y `UnitOfWork`) sobre una misma conexión; lo reutilizan el servidor HTTP y la CLI de bootstrap.

### Componentes por módulo

| Módulo | Componente | Responsabilidad |
|---|---|---|
| `shared` | `SqlServerConnection` | Ciclo de vida del pool SQL, verificación de conexión, `ping()` y `getPool()`. |
| `shared` | `SqlServerUnitOfWork` / `SqlServerTransactionContext` | Ejecuta operaciones en una única transacción (`READ_COMMITTED`), con confirmación o reversión automática. |
| `shared` | `SqlServerSecurityAuditRepository` | Registra eventos en `audit.SecurityEvents` dentro de la transacción en curso (con `MetadataJson` opcional). |
| `shared` | `Rs256JwtTokenVerifier` / `UnavailableTokenVerifier` | Verificación de JWT RS256; la segunda variante rechaza toda solicitud mientras no haya clave. |
| `shared` | `createSecurityGuards` | Genera los guards `authenticate` y `requirePermissions`. |
| `shared` | `HttpError` y `registerErrorHandler` | Errores HTTP controlados (400, 401, 403, 409 y 503) y respuesta de error segura y uniforme. |
| `identity` | `User` | Entidad de dominio: valida identificador, correo (máx. 320 caracteres), nombre (2–160 caracteres) y responsable directo; calcula el correo normalizado en minúsculas. |
| `identity` | `BootstrapRootAdminUseCase` | Inicialización del administrador raíz. |
| `identity` | `CreateUserUseCase` | Creación transaccional de usuario, credencial, jerarquía y auditoría. |
| `identity` | `Argon2PasswordHasher` | Hash, verificación y comprobación de re-hash con Argon2id. Una verificación sobre un hash mal formado devuelve `false`. |
| `identity` | `SqlServerUserRepository` | Consulta por id y por correo normalizado, comprobación de existencia e inserción de usuarios (con responsable directo). Traduce la violación de unicidad de correo a `EmailAlreadyExistsError`. |
| `identity` | `SqlServerUserCredentialRepository` | Consulta e inserción de credenciales; acepta los algoritmos `ARGON2ID`, `PBKDF2` y `BCRYPT`. |
| `identity` | `SqlServerUserHierarchyRepository` | Materializa el cierre transitivo en `access.UserHierarchy`; valida la relación directa, que el responsable tenga jerarquía inicializada y que no se produzcan ciclos. |
| `identity` | `SqlServerRootAdminBootstrapRepository` | Bootstrap atómico del usuario raíz. |
| `identity` | `registerIdentityRoutes` | Ruta `POST /users`, montada bajo `/api/v1/identity`. |
| `identity` | `OpenBaoTransitSecretProtector` | Cifra y descifra secretos MFA con OpenBao Transit (ver abajo). |
| `health` | `registerHealthRoutes` | Endpoints `/health/live` y `/health/ready`. |

### Protección de secretos MFA (OpenBao Transit)

El puerto `MfaSecretProtectorPort` (`protect` / `unprotect`) y su adaptador `OpenBaoTransitSecretProtector` permiten cifrar secretos MFA (por ejemplo, TOTP) sin que la aplicación conozca las claves:

- Usa los endpoints `transit/encrypt` y `transit/decrypt` de OpenBao con una clave nombrada.
- Se autentica con un token de servicio leído desde un **archivo** (no desde variables de entorno ni desde el código).
- Exige HTTPS, salvo para `localhost` y `127.0.0.1`.
- El tiempo de espera debe estar entre 1000 y 120000 ms; el nombre de la clave no puede estar vacío.
- El texto cifrado debe tener el formato `vault:vN:...`; las respuestas inesperadas se tratan como servicio no disponible, sin exponer el cuerpo del error ni el token.

El texto cifrado se almacenará en `identity.MfaMethods.SecretCiphertext`. **Estado:** el adaptador está implementado, pero todavía no se construye en el composition root ni lo utiliza ningún caso de uso.

**Estado de integración:** el bootstrap y la creación de usuarios persisten datos. Los repositorios de credenciales y usuarios exponen además operaciones de consulta (`findById`, `findByNormalizedEmail`, `findByUserId`) que aún no consume ningún flujo de autenticación.

---

## 9. Arquitectura y criterios de diseño

El proyecto utiliza los siguientes criterios:

- Monolito modular con Clean Architecture / Hexagonal.
- Separación de responsabilidades por módulo y capa.
- Inversión de dependencias: los casos de uso dependen de puertos, no de adaptadores concretos.
- Principios SOLID aplicados de forma pragmática, evitando abstracciones y complejidad innecesarias.
- ESM (`"type": "module"`) y TypeScript estricto.
- Fastify utiliza esquemas explícitos para validación y serialización de respuestas.
- La configuración se valida al arrancar.
- No se incluyen secretos en el código.
- El pool SQL se administra mediante una clase dedicada y se cierra durante el apagado.
- Las operaciones de bootstrap que afectan a varias tablas se ejecutan de forma transaccional.

### Principios SOLID aplicados

| Principio | Aplicación |
|---|---|
| SRP — Single Responsibility Principle | Cada clase y módulo tiene una responsabilidad específica. |
| OCP — Open/Closed Principle | Se pueden incorporar nuevos adaptadores sin modificar las reglas centrales del dominio. |
| LSP — Liskov Substitution Principle | Las implementaciones de los puertos deben respetar los contratos definidos. |
| ISP — Interface Segregation Principle | Los puertos se mantienen específicos y enfocados en las operaciones necesarias. |
| DIP — Dependency Inversion Principle | Los casos de uso dependen de abstracciones, no de implementaciones concretas. |

### Configuración de Fastify y observabilidad

| Aspecto | Configuración |
|---|---|
| Tamaño de cuerpo | `bodyLimit` de 16 KiB. |
| Validación (Ajv) | `coerceTypes: false`, `removeAdditional: false`, `useDefaults: false`, `strict: 'log'`. No se convierten tipos ni se modifican los datos de entrada de forma implícita. |
| Redacción de logs | Se reemplazan por `[REDACTED]` `req.headers.authorization`, `req.headers.cookie`, `req.body.password`, `req.body.temporaryPassword`, `password`, `token`, `refreshToken` y `secret`. |
| Identificador de solicitud | Encabezado `x-request-id`; si no llega, se genera un UUID. Se incluye en las respuestas de error. |
| Errores | Gestor centralizado: los errores 5xx se registran con detalle en el servidor y se devuelven genéricos al cliente. |
| Nivel de log | `LOG_LEVEL` (por defecto `info`). |

---

## 10. Seguridad y límites de la entrega

### Controles y decisiones vigentes

- No se expone un endpoint público de bootstrap.
- La contraseña se captura de forma oculta en la CLI.
- La contraseña se almacena como hash Argon2id, nunca en texto plano.
- La inicialización raíz es transaccional.
- El bootstrap está protegido contra ejecuciones concurrentes.
- Se registra un evento de auditoría durante el bootstrap.
- Los secretos se configuran mediante variables de entorno.
- `.env` no debe subirse al repositorio.
- La cuenta SQL de ejecución debe seguir el principio de mínimo privilegio.
- El certificado TLS del servidor SQL debe validarse en producción.
- Los access tokens se verifican exclusivamente con RS256, con comprobación de firma, `iss`, `aud` y claims obligatorios.
- Sin clave pública configurada, las rutas protegidas responden `503` (falla de forma cerrada) en lugar de aceptar tokens.
- En producción, el arranque falla si falta `JWT_PUBLIC_KEY`, si SQL está deshabilitado o si `DB_TRUST_SERVER_CERTIFICATE=true`.
- El encabezado `Authorization` se acepta únicamente con el formato `Bearer <JWT>` y hasta 8192 caracteres.
- La creación de usuarios exige permiso `users.create`, un actor `ACTIVE`, un cuerpo validado sin propiedades adicionales y no permite asignar roles ni permisos.
- El actor de una operación se obtiene siempre del token, nunca del cuerpo de la solicitud.
- Los usuarios creados reciben una contraseña temporal con `MustChangePassword = 1`.
- Las operaciones multitabla (creación de usuario, credencial, jerarquía y auditoría) son atómicas.
- El rol de base de datos `hortigen_runtime` no tiene `DELETE` ni DDL y solo puede insertar en `audit.SecurityEvents`.
- Las respuestas de error no exponen mensajes internos, *stack traces* ni la causa del rechazo de un token.
- Los logs redactan encabezados de autorización, cookies y contraseñas.
- Las consultas SQL de los repositorios son parametrizadas.
- Los hashes con formato malformado se tratan como verificación fallida, nunca como acceso permitido.
- El adaptador de OpenBao exige HTTPS fuera del entorno local y lee su token desde un archivo.

### Consideraciones sobre la verificación de tokens y la autorización

- Los permisos y roles se leen del token; no se reconsultan en la base de datos en cada solicitud.
- El `jti` se valida y se expone en el principal, pero todavía no se consulta contra ningún registro de revocación.
- La autorización de la creación de usuarios se basa en el permiso del token y en el estado `ACTIVE` del actor; la validación del alcance jerárquico y de la delegación de roles se aplicará cuando se implementen las operaciones de administración.

### Buenas prácticas para los scripts SQL

- No guardes contraseñas reales en `database/user_app.sql` ni en ningún archivo versionado: sustituye el valor de `@Password` en tu equipo y no lo subas.
- Ejecuta los scripts de esquema con una identidad de despliegue distinta de la de ejecución de la aplicación.
- Revisa la lista de comprobaciones de seguridad posteriores al despliegue incluida al final de `database/database.sql`.

### Capacidades todavía no implementadas

- Login y autenticación de usuarios.
- MFA TOTP y WebAuthn.
- Desafíos MFA y códigos de recuperación.
- Emisión de JWT (la verificación RS256 está implementada desde `0.3.0`, pero no existe un emisor).
- Refresh tokens opacos.
- Rotación y revocación de tokens.
- Detección de reutilización de refresh tokens.
- Gestión de sesiones.
- Integración del cifrado de secretos MFA (OpenBao Transit) en los flujos de MFA.
- Endpoints de consulta, actualización y suspensión de usuarios.
- Administración de roles y permisos.
- Administración de jerarquía (reasignación o cambio de responsable); la jerarquía solo se alimenta al crear usuarios.
- Flujos OAuth para clientes externos.
- Pruebas de integración contra SQL Server real (las pruebas actuales utilizan dobles de repositorio).

Por lo anterior, **no debe exponerse esta versión como un sistema de autenticación productivo**.

---

## 11. Próximos pasos

El avance recomendado, respetando la arquitectura y el orden de dependencias, es:

1. Separar las credenciales administrativas de las de ejecución en el despliegue (el rol `hortigen_runtime` y el script `user_app.sql` ya existen desde `0.3.0`).
2. ~~Implementar el puerto `UserRepository` y su adaptador SQL Server.~~ Completado en `0.3.0`; ya lo utiliza la creación de usuarios.
3. Implementar los casos de uso de consulta y administración de usuarios (la creación está disponible desde `0.3.0`; faltan consulta, actualización y suspensión).
4. Construir el flujo de autenticación de credenciales.
5. Implementar enrolamiento y verificación MFA obligatoria antes de emitir una sesión o tokens.
6. Incorporar sesiones y tokens con rotación, revocación y detección de reutilización.
7. Continuar con autorización, delegación de roles, alcance jerárquico y auditoría.
8. Añadir pruebas de integración, concurrencia, E2E y seguridad conforme se implementen las capacidades.

Cada etapa deberá incluir sus pruebas y actualizar la documentación técnica.

---

## 12. Versionado

| Artefacto | Versión | Fecha | Descripción |
|---|---|---|---|
| Aplicación `hortigen-auth` | `0.3.0` | 30/11/2026 | Verificación de JWT RS256 y guards de permisos, `POST /api/v1/identity/users`, jerarquía y auditoría, scripts SQL de la base de datos, adaptador OpenBao Transit, contrato uniforme de errores y pruebas HTTP, de seguridad y de concurrencia. |
| Aplicación `hortigen-auth` | `0.2.0` | 27/11/2026 | Bootstrap controlado de `ROOT_ADMIN`, dominio inicial de identidad, hashing Argon2id, persistencia transaccional y CLI. |
| Documentación de arquitectura HORTIGEN | `2.1` | 27/11/2026 | Registro del avance de implementación, configuración de Node.js y resultados de verificación reportados. |

La versión del paquete (`package.json`) y la versión de la documentación se administran de forma independiente.

Cada cambio funcional debe actualizar el versionado de la aplicación según su alcance y dejar constancia en el historial de la documentación.

### Historial de actualizaciones

El formato sigue el criterio de *Keep a Changelog*: las versiones más recientes aparecen primero. La versión vigente es la declarada en `package.json`.

#### [0.3.0] — 30/11/2026 — versión actual

**Añadido**

- Verificación de access tokens JWT con **RS256** mediante `jose`: `Rs256JwtTokenVerifier`, validación de firma, `iss`, `aud`, claims obligatorios (`sub`, `iat`, `exp`, `jti`) y límites de tamaño.
- `UnavailableTokenVerifier`: verificador que falla de forma cerrada mientras no se configure la clave pública.
- Puerto `TokenVerifierPort` y tipo `AuthenticatedPrincipal`; guards `authenticate` y `requirePermissions`; decoradores `request.auth` y `app.security`.
- Endpoint `POST /api/v1/identity/users` y `CreateUserUseCase`: crea usuario, credencial temporal (`MustChangePassword = 1`), jerarquía y evento de auditoría `IDENTITY.USER_CREATED` en una única transacción.
- Responsable directo de usuario (`ManagerUserId`) en la entidad `User` y en `SqlServerUserRepository`.
- Puertos y adaptadores SQL Server: `UserRepositoryPort`, `UserCredentialRepositoryPort`, `UserHierarchyRepositoryPort` (cierre transitivo con detección de ciclos) y `SecurityAuditPort`.
- `UnitOfWorkPort`, `TransactionContext` y sus implementaciones para SQL Server.
- Composition root ampliado: `create-identity-persistence.ts` y `create-identity-http-dependencies.ts`; la CLI de bootstrap reutiliza la misma construcción de persistencia.
- `MfaSecretProtectorPort` y `OpenBaoTransitSecretProtector` para cifrar secretos MFA con OpenBao Transit (sin integrar todavía).
- Errores de dominio `UserNotEligibleToCreateUsersError` y `UserNotFoundError`; `HttpError.badRequest()` (400) y `HttpError.conflict()` (409).
- Variables de entorno `JWT_ISSUER`, `JWT_AUDIENCE` y `JWT_PUBLIC_KEY`, con validaciones específicas para producción.
- Carpeta `database/`: `database.sql` (fundación de la base de datos con catálogos de roles y permisos), `user_app.sql` (login de ejecución), `consultas_root_admin.sql` y READMEs de `migrations/` y `seeds/`.
- Límite de cuerpo HTTP de 16 KiB, redacción de `req.body.password` y `req.body.temporaryPassword` en logs e identificador de solicitud (`x-request-id`).
- Script `npm run test:security`.
- Pruebas: seguridad HTTP (13), autenticación RS256 (6), caso de uso de creación de usuarios (12, incluidas carga y concurrencia) y creación de usuarios por HTTP (14, incluida una carga de 150 solicitudes concurrentes).
- Dependencia `jose`.

**Cambiado**

- Versión de la aplicación `0.2.0` → `0.3.0` en `package.json`.
- Valores por defecto del código para `DB_NAME` (`HORTIGEN`) y `DB_USER` (`hortigen_app`), alineados con los scripts de `database/`.
- Las instrucciones de base de datos (secciones 4.1, 4.2 y 4.4) se actualizaron: la base de datos se crea con `database/database.sql` y se utiliza `hortigen_app`.
- Estructura del proyecto, variables de entorno, inventario de pruebas y capacidades pendientes actualizados.

#### [0.2.0] — 27/11/2026

**Añadido**

- Dominio inicial de identidad: entidad `User`, estados de usuario y errores de dominio.
- Procedimiento de inicialización controlada de `ROOT_ADMIN` mediante CLI (`npm run bootstrap:root`).
- Hash de contraseñas con Argon2id (`memoryCost=19456`, `timeCost=2`, `parallelism=1`, `hashLength=32`).
- Persistencia transaccional del bootstrap en SQL Server (`SERIALIZABLE` con bloqueo de aplicación y auditoría).
- Endpoints de salud `/health/live` y `/health/ready`, configuración validada al arrancar, pool SQL y manejador de errores.
- Pruebas de salud y del caso de uso de bootstrap.

Las versiones anteriores a `0.2.0` no cuentan con registro en esta documentación.

---

## 13. Referencias técnicas oficiales

Las siguientes fuentes se utilizan como referencia para las decisiones técnicas y de seguridad del proyecto:

### Node.js

Documentación oficial:

https://nodejs.org/docs/latest-v26.x/api/

### Fastify

Validation and Serialization:

https://fastify.dev/docs/latest/Reference/Validation-and-Serialization/

TypeScript:

https://fastify.dev/docs/latest/Reference/TypeScript/

### SQL Server

Microsoft Learn — SQL Server security best practices:

https://learn.microsoft.com/en-us/sql/relational-databases/security/sql-server-security-best-practices?view=sql-server-ver17

### Driver SQL Server para Node.js

node-mssql:

https://github.com/tediousjs/node-mssql

### JSON Web Tokens

jose:

https://github.com/panva/jose

IETF RFC 7519 — JSON Web Token (JWT):

https://www.rfc-editor.org/rfc/rfc7519.html

IETF RFC 8725 — JSON Web Token Best Current Practices:

https://www.rfc-editor.org/rfc/rfc8725.html

### Gestión de secretos

OpenBao — documentación oficial (motor Transit):

https://openbao.org/docs/

### Seguridad de contraseñas

OWASP — Password Storage Cheat Sheet:

https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

### OAuth 2.0

IETF RFC 9700 — OAuth 2.0 Security Best Current Practice:

https://www.rfc-editor.org/rfc/rfc9700.html

---

**HORTIGEN — Desarrollo y Gestión de Software Multiplataforma**

*Documento técnico del módulo de identidad y control de acceso.*  
*Versión de aplicación: 0.3.0 | Versión documental de arquitectura: 2.1 | Fecha: 30/11/2026*