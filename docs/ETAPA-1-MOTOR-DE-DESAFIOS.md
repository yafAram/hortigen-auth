# HORTIGEN AUTH — Etapa 1: motor de desafíos y cambio obligatorio de contraseña

## Alcance

Esta entrega implementa la **Etapa 1** del plan de cierre de autenticación:

1. Motor de desafíos: validación, consumo único, expiración y control de intentos.
2. Cambio obligatorio de contraseña (`PASSWORD_CHANGE`) sobre ese motor.

No se emite JWT. No se modificó el esquema de base de datos (`AuthChallenges`,
`UserCredentials`, `UserSessions` y `RefreshTokens` ya existían).

## Flujo implementado

```
POST /api/v1/identity/login
  └─ devuelve desafío PASSWORD_CHANGE (mustChangePassword = 1)

POST /api/v1/identity/password/change   { challengeToken, newPassword }
  └─ valida y consume el desafío
  └─ cambia el hash Argon2id, MustChangePassword = 0
  └─ revoca sesiones y refresh tokens previos (PASSWORD_CHANGE)
  └─ emite el SIGUIENTE desafío:
       MFA_ENROLLMENT  si el usuario está en MFA_ENROLLMENT_REQUIRED
       LOGIN_MFA       si el usuario está en MFA_VERIFIED / ACTIVE
```

La respuesta contiene `nextChallenge` (mostrado una sola vez; en SQL Server solo
se guarda su hash SHA-256). Un usuario sigue sin recibir JWT mientras le falte
el requisito MFA.

## Archivos

Nuevos:

| Archivo | Propósito |
| --- | --- |
| `src/modules/identity/application/use-cases/complete-auth-challenge.use-case.ts` | Motor reutilizable de desafíos |
| `src/modules/identity/application/use-cases/change-password.use-case.ts` | Cambio obligatorio de contraseña |
| `src/modules/identity/application/ports/session-revocation.repository.port.ts` | Puerto de revocación de sesiones |
| `src/modules/identity/domain/auth-challenge.errors.ts` | Errores de desafío y política de contraseña |
| `src/modules/identity/infrastructure/persistence/sql-server-session-revocation.repository.ts` | Adaptador SQL Server de revocación |
| `src/tests/identity/support/memory-auth-world.ts` | Dobles en memoria con rollback y serialización |
| `src/tests/identity/complete-auth-challenge.use-case.test.ts` | 12 pruebas del motor |
| `src/tests/identity/change-password.use-case.test.ts` | 15 pruebas del cambio de contraseña |
| `src/tests/identity/password-change.http.integration.test.ts` | 6 pruebas HTTP de la ruta |
| `src/tests/identity/auth-challenge.sqlserver.integration.test.ts` | 5 pruebas contra SQL Server real (opcionales) |

Modificados (cambios aditivos; se conservó lo existente):

| Archivo | Cambio |
| --- | --- |
| `application/ports/auth-challenge.repository.port.ts` | + `findByTokenHashForUpdate`, `registerFailedAttempt`, `consume` |
| `application/ports/user-credential.repository.port.ts` | + `changePassword` (control optimista) |
| `infrastructure/persistence/sql-server-auth-challenge.repository.ts` | Implementa los tres métodos nuevos |
| `infrastructure/persistence/sql-server-user-credential.repository.ts` | Implementa `changePassword` |
| `presentation/http/identity.routes.ts` | + `POST /password/change` |
| `shared/presentation/http/http-error.ts` | + `invalidChallenge()`, `invalidPassword()` |
| `app/composition-root/create-identity-persistence.ts` | + `sessionRevocation` |
| `app/composition-root/create-identity-http-dependencies.ts` | + motor y `changePassword` |
| `app/composition-root/create-app.ts` | + `newPassword`, `challengeToken` en la redacción de logs |
| `tests/identity/login.use-case.test.ts`, `create-user.use-case.test.ts` | Dobles ajustados a los puertos ampliados |
| `.env.example` | `DB_NAME=HORTIGEN`, `DB_USER=hortigen_app` (antes `HORTIGEN_AUTH` / `sa`) |

## Decisiones de seguridad

- **Consumo único y concurrencia.** `findByTokenHashForUpdate` bloquea la fila con
  `UPDLOCK, ROWLOCK`; `consume` es un `UPDATE` condicionado a
  `ConsumedAtUtc IS NULL AND ExpiresAtUtc > SYSUTCDATETIME() AND FailedAttempts < MaxAttempts`
  y se verifica `rowsAffected = 1`. Dos solicitudes simultáneas con el mismo token:
  solo una completa.
- **Orden de bloqueo Users → AuthChallenges**, el mismo que ya usan `create()` y el
  login, para evitar interbloqueos entre un login y un cambio de contraseña.
- **Reloj único.** La expiración se evalúa con `SYSUTCDATETIME()` en SQL Server.
- **Intentos fallidos que persisten.** Si el requisito no se cumple y cuenta como
  intento, el incremento se confirma (no se pierde en un rollback). Si el requisito
  lanza una excepción (por ejemplo, política de contraseña), se revierte todo y no
  se cuenta intento.
- **Respuesta uniforme.** Token inexistente, vencido, consumido, agotado o de otro
  tipo producen el mismo `401`. El motivo real queda solo en auditoría
  (`IDENTITY.AUTH_CHALLENGE_REJECTED`). Un token anónimo desconocido no se audita.
- **Tipo esperado.** Un token `LOGIN_MFA` no sirve para cambiar contraseña y no se consume.
- **Política de contraseña:** 12+ caracteres, máximo 1024 bytes UTF-8, no solo
  espacios, distinta de la actual, y sin la parte local del correo (si tiene 4+
  caracteres). Los códigos de error son un catálogo cerrado.
- **Argon2id solo con desafío válido.** El hash de la nueva contraseña se calcula
  dentro de la transacción, después de validar el desafío, para que un cliente sin
  token válido no pueda forzar cálculos costosos. Hay rate limiting de 5/min en la ruta.
- **Atomicidad.** Contraseña, revocación de sesiones, siguiente desafío, consumo y
  auditoría se confirman juntos o no se confirma ninguno.
- **Mínimo privilegio.** Todo el SQL nuevo usa solo SELECT/UPDATE/INSERT, compatible
  con `hortigen_runtime`. No se requiere DELETE.

## Comandos de validación (PowerShell)

```powershell
# Pruebas unitarias nuevas y existentes (no requieren SQL Server)
npx tsx --test src/tests/identity/complete-auth-challenge.use-case.test.ts `
               src/tests/identity/change-password.use-case.test.ts `
               src/tests/identity/login.use-case.test.ts `
               src/tests/identity/create-user.use-case.test.ts

# Prueba HTTP de la ruta (requiere dependencias instaladas)
npx tsx --test src/tests/identity/password-change.http.integration.test.ts

# Compilación estricta
npx tsc --noEmit

# Integración real contra SQL Server (base de pruebas)
$env:SQLSERVER_INTEGRATION_TEST = "true"
$env:DATABASE_ENABLED = "true"
$env:DB_SERVER = "localhost"; $env:DB_NAME = "HORTIGEN"; $env:DB_USER = "hortigen_app"
$env:DB_PASSWORD = Read-Host "Contraseña de hortigen_app"
npx tsx --test src/tests/identity/auth-challenge.sqlserver.integration.test.ts
```

## Estado de verificación

| Verificación | Resultado |
| --- | --- |
| Pruebas del motor, cambio de contraseña, login y creación de usuarios | 52 / 52 correctas (ejecutadas con `tsx`) |
| `tsc` estricto sobre casos de uso, puertos y pruebas unitarias | Sin errores |
| Adaptadores SQL, rutas y composition root | Solo verificación de sintaxis y tipos parciales (ver límites) |
| Prueba HTTP `password-change.http.integration.test.ts` | **No ejecutada** |
| Prueba contra SQL Server real | **No ejecutada** |

### Límites de la verificación

El ZIP recibido no incluía `package.json` ni `node_modules`, y el entorno donde se
trabajó no tiene red. Por eso no se pudieron instalar `fastify`, `mssql` ni
`@fastify/rate-limit`. Quedan por validar en tu máquina:

1. `npx tsc --noEmit` completo (adaptadores SQL, rutas y composition root).
2. La prueba HTTP (incluye la comprobación del límite 5/min con `app.inject`).
3. La prueba contra SQL Server real, que es la que confirma el comportamiento de
   los bloqueos con concurrencia real.

El comportamiento concurrente se probó con dobles en memoria que serializan las
transacciones; eso valida la lógica de los casos de uso, no los bloqueos de SQL Server.

## Pendiente (etapas siguientes)

- Etapa 3: verificación TOTP en login y rutas HTTP de inscripción TOTP (siguen sin
  registrarse en `identity.routes.ts`). Reutilizarán `CompleteAuthChallengeUseCase`.
- Etapa 4–5: emisión JWT RS256, sesiones y refresh tokens. El puerto
  `SessionRevocationRepositoryPort` está pensado para moverse al módulo `sessions`.
- `/identity/challenges/complete` no se creó: con un único requisito implementado
  sería una ruta duplicada de `/password/change`. Tendrá sentido cuando existan
  varios requisitos.
