# HORTIGEN Auth 0.4.1: usuarios, roles y organización

## 1. Estado de verificación (léelo primero)

- Verificado: tipos de la lógica nueva (con definiciones temporales de `fastify` y `mssql`) y 5 pruebas unitarias de delegación y posiciones.
- **No verificado:** compilación con las librerías reales, arranque del servidor, SQL de la migración 006 y de los repositorios contra SQL Server.

Antes de producción ejecuta `npm ci`, `npm run typecheck`, `npm test` y recorre la sección 6 en un ambiente de pruebas.

## 2. Instalación

1. Respalda la base `HORTIGEN`.
2. Con una cuenta de despliegue (no `hortigen_app`) y con 001–005 ya aplicadas, ejecuta en SSMS `database/migrations/006_administration_organization.sql`.
3. `npm ci && npm run build && npm start`
4. **Vuelve a iniciar sesión.** Los permisos nuevos viajan en el JWT; un token anterior dará 403.

## 3. Modificaciones

| Área | Cambio |
| --- | --- |
| `database/migrations/006_…sql` | Tablas `organization.*`, permisos `roles.create`, `organization.read/manage/assign` y GRANT mínimos (sin DELETE) |
| `shared/` | Errores de dominio, puerto de política de acceso, ayuda SQL transaccional, auditoría y soporte de rutas |
| `modules/identity/` | Listado, detalle, edición y estado de usuarios |
| `modules/access/` (nuevo) | Política de alcance, catálogo de roles, asignación y revocación |
| `modules/organization/` (nuevo) | Áreas, secciones y asignaciones de usuarios |
| `app/composition-root/` | Nueva composición; `create-app.ts` registra `/access` y `/organization` con el mismo límite de solicitudes |
| `main.ts` | Inyecta `createAdministrationDependencies` |
| `shared/presentation/http/cors.ts` | CORS (0.4.1), registrado en `create-app.ts` |
| `package.json`, `package-lock.json` | Versión 0.3.0 → 0.4.0 |

Las rutas de autenticación y `POST /users` no cambiaron.

### Historial de versiones

| Versión | Cambios |
| --- | --- |
| 0.4.1 | CORS activable con `WEB_ALLOWED_ORIGINS` (sin dependencias nuevas) |
| 0.4.0 | Administración de usuarios, roles y estructura organizacional |
| 0.3.0 | Versión anterior (autenticación, MFA, sesiones, creación de usuarios) |

## 4. Roles y alcance

| Operación | Permiso | ROOT_ADMIN | ADMINISTRATOR | MANAGER | OPERATOR / VIEWER |
| --- | --- | :-: | :-: | :-: | :-: |
| Ver usuarios | users.read | Sí | Sí | Sí | Sí |
| Crear / editar usuarios | users.create / update | Sí | Sí | Sí | No |
| Suspender / reactivar | users.suspend | Sí | Sí | No | No |
| Ver roles | roles.read | Sí | Sí | Sí | Sí |
| Crear rol | roles.create | Sí | No | No | No |
| Asignar / revocar rol | roles.assign / revoke | Sí | Sí | No | No |
| Ver organización | organization.read | Sí | Sí | Sí | Sí |
| Crear / editar áreas y secciones | organization.manage | Sí | Sí | No | No |
| Asignar personal | organization.assign | Sí | Sí | Sí (sin jefes de área) | No |

Reglas:

- **Alcance:** `ROOT_ADMIN` ve a todos. Los demás solo a sí mismos y a quienes descienden de ellos en la jerarquía (usuarios que crearon, directa o indirectamente). Fuera del alcance se responde 404.
- **Delegación:** ROOT_ADMIN → ADMINISTRATOR, MANAGER, OPERATOR, VIEWER. ADMINISTRATOR → MANAGER, OPERATOR, VIEWER. Nadie asigna `ROOT_ADMIN`, se cambia sus propios roles ni entrega permisos que no tiene.
- Revocar un rol, suspender o cambiar el correo cierra las sesiones del usuario afectado.
- La posición organizacional (`AREA_MANAGER`, etc.) **no** otorga permisos ni alcance.
- Un usuario nuevo no tiene rol: asígnale uno.

## 4.1 CORS (0.4.1)

Se controla con `WEB_ALLOWED_ORIGINS` en tu `.env`, la misma variable que ya validaba la cookie de refresco:

```
WEB_ALLOWED_ORIGINS=http://localhost:5173,https://app.hortigen.local
```

- Lista separada por comas, con esquema y puerto, sin barra final. Vacía = CORS desactivado.
- Para pruebas rápidas puedes usar `WEB_ALLOWED_ORIGINS=*`: permite cualquier origen, sin cookies. En producción la app se niega a arrancar con `*`.
- Origen permitido: responde con `Access-Control-Allow-Origin` (el mismo origen), credenciales, y a los `OPTIONS` de preflight con `204`. Métodos: GET, POST, PUT, PATCH, DELETE, OPTIONS. Cabeceras: Authorization, Content-Type, X-Request-Id.
- Origen no permitido: sin cabeceras CORS (el navegador lo bloquea) y `403` en el preflight.
- Postman y curl no usan CORS: solo afecta a navegadores.
- Reinicia el servidor tras cambiar el `.env`.

Comprobación rápida:

```
curl -i -X OPTIONS http://127.0.0.1:3000/api/v1/identity/login \
  -H "Origin: http://localhost:5173" \
  -H "Access-Control-Request-Method: POST"
```
Debe devolver `204` con `Access-Control-Allow-Origin: http://localhost:5173`.

## 5. Autenticación (solución del 401)

URL base: `http://127.0.0.1:3000/api/v1`. Primer administrador: `npm run bootstrap:root`. Requiere base de datos, OpenBao y llaves JWT configuradas.

1. `POST /identity/login`
```json
{ "email": "root@tudominio.com", "password": "TuContraseña-Larga-2026" }
```
Devuelve `data.challengeType` y `data.challengeToken`.

2. Según `challengeType`:
   - `PASSWORD_CHANGE` → `POST /identity/password/change` con `{ "challengeToken": "…", "newPassword": "Nueva-Contraseña-2026!" }`; continúa con `data.nextChallenge`.
   - `MFA_ENROLLMENT` → `POST /identity/mfa/totp/enrollment` con `{ "challengeToken": "…" }`, registra `provisioningUri` en tu app autenticadora y llama a `POST /identity/mfa/totp/enrollment/verify` con `{ "challengeToken": "…", "code": "123456" }`. Después repite el login.
   - `LOGIN_MFA` → `POST /identity/mfa/totp/login/verify/mobile` (recomendado en Postman) con `{ "challengeToken": "…", "code": "123456" }`.

3. En las demás peticiones: `Authorization: Bearer <data.accessToken>`.

El token dura 300 s por defecto. Si recibes 401 tras unos minutos, renueva con `POST /identity/session/refresh/mobile` y `{ "refreshToken": "…" }`, o sube `JWT_ACCESS_TTL_SECONDS` (máximo 900).

## 6. Endpoints

`GET` y `DELETE` no llevan cuerpo; en Postman quita el `Content-Type` JSON en los `DELETE`. Respuesta correcta: `{ "success": true, "data": … }`.

### Usuarios

**`GET /identity/users?page=1&pageSize=20`**. Filtros opcionales: `name`, `email`, `status`, `role`, `areaId`, `sectionId`.

**`GET /identity/users/:userId`**. Incluye roles (con `assignmentId`) y posición.

**`POST /identity/users`** (201)
```json
{ "email": "operador@tudominio.com", "displayName": "Ana López", "temporaryPassword": "Temporal-Segura-2026!" }
```

**`PATCH /identity/users/:userId`** (uno o ambos campos; nadie cambia su propio correo)
```json
{ "displayName": "Ana López Ruiz", "email": "ana@tudominio.com" }
```

**`PATCH /identity/users/:userId/status`** (`ACTIVE` solo reactiva suspendidos)
```json
{ "status": "SUSPENDED" }
```

### Roles

**`GET /access/roles`** y **`GET /access/roles/:roleId`** (`roleId` numérico).

**`POST /access/roles`** (201). `primaryAreaCode`: `identity`, `access`, `audit`, `security` u `organization`.
```json
{
  "code": "SUPERVISOR_CAMPO",
  "name": "Supervisor de campo",
  "description": "Consulta usuarios y organización",
  "primaryAreaCode": "organization",
  "permissions": ["users.read", "organization.read"],
  "grantableBy": ["ADMINISTRATOR"]
}
```

**`POST /access/users/:userId/roles`** (201; `expiresAtUtc` es opcional)
```json
{ "roleCode": "MANAGER", "expiresAtUtc": "2027-12-31T23:59:59Z" }
```

**`DELETE /access/users/:userId/roles/:assignmentId`**

### Organización

**`GET /organization/areas`**, **`GET /organization/areas/:areaId`**

**`POST /organization/areas`** (201; `code` en mayúsculas)
```json
{ "code": "PRODUCCION", "name": "Producción", "description": "Área de producción" }
```

**`PATCH /organization/areas/:areaId`** (cualquier combinación)
```json
{ "name": "Producción agrícola", "isActive": true }
```

**`GET /organization/areas/:areaId/sections`**

**`POST /organization/areas/:areaId/sections`** (201)
```json
{ "code": "INVERNADEROS", "name": "Invernaderos" }
```

**`PATCH /organization/sections/:sectionId`**
```json
{ "description": "Naves 1 a 4" }
```

**`PUT /organization/users/:userId/assignment`** (crea o reasigna; conserva historial)
```json
{ "areaId": "<areaId>", "sectionId": "<sectionId>", "position": "EMPLOYEE" }
```
Posiciones: `AREA_MANAGER` (sin `sectionId`), `SECTION_MANAGER`, `EMPLOYEE`. Solo hay un jefe activo por área y por sección, y una posición activa por usuario.

**`DELETE /organization/users/:userId/assignment`**

**`GET /organization/areas/:areaId/members`** (limitado a tu alcance)

## 7. Recorrido de prueba

1. Inicia sesión como ROOT_ADMIN.
2. Crea un área y una sección.
3. Crea un usuario y asígnale `MANAGER`.
4. Asígnalo como `SECTION_MANAGER`.
5. Entra con ese usuario (cambio de contraseña y MFA) y crea un empleado.
6. Confirma que el MANAGER solo ve a su gente y recibe 403 en `POST /organization/areas`.
7. Como ROOT_ADMIN, suspende al usuario y confirma que su token devuelve 401.

| Código | Significado |
| --- | --- |
| 400 | Cuerpo o parámetros inválidos |
| 401 | Token ausente, vencido o sesión cerrada |
| 403 | Falta permiso o la regla lo prohíbe |
| 404 | No existe o está fuera de tu alcance |
| 409 | Duplicado o estado incompatible |
| 429 | Demasiadas solicitudes |
| 503 | Falta configurar un servicio de autenticación |

## 8. Producción y pendientes

Para `NODE_ENV=production` la app exige base de datos, Redis, OpenBao y llaves JWT, y `DB_TRUST_SERVER_CERTIFICATE=false`. Publica solo detrás de HTTPS. No subas contraseñas ni llaves al repositorio (revisa `database/user_app.sql`).

Pendientes para siguientes versiones:

- Restablecer contraseña o MFA desde administración.
- Mover usuarios a otro responsable en la jerarquía.
- Editar o desactivar roles personalizados.
- Catálogo de permisos y consulta de auditoría.
- Pruebas de integración HTTP y SQL de los módulos nuevos.
