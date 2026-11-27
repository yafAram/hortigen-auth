# HORTIGEN Auth

Base ejecutable del módulo de identidad y control de acceso de HORTIGEN.

## 1. Requisitos

- Node.js **26.13.1** (la rama 26 se encuentra en LTS según el calendario oficial).
- npm incluido con Node.js.
- SQL Server 2022 si se desea habilitar la conexión a base de datos.
- Docker Desktop (opcional, para SQL Server local).

Comprueba el entorno:

```bash
node --version
npm --version
```

La versión esperada de Node es `v26.13.1`.

## 2. Instalación

En la raíz del proyecto:

```bash
npm install
cp .env.example .env
```

En PowerShell:

```powershell
Copy-Item .env.example .env
```

No subas `.env` al repositorio. Cambia cualquier contraseña de ejemplo antes de utilizar SQL Server.

## 3. Ejecutar sin base de datos

La configuración inicial deja `DATABASE_ENABLED=false`. Esto permite validar el servidor HTTP antes de preparar SQL Server.

```bash
npm run dev
```

Prueba:

```bash
curl http://127.0.0.1:3000/health/live
curl http://127.0.0.1:3000/health/ready
```

Respuestas esperadas:

- `/health/live`: HTTP 200 si el proceso está activo.
- `/health/ready`: HTTP 200 si las dependencias requeridas están disponibles. Si la base de datos está deshabilitada, indica `database: disabled`.

## 4. Ejecutar SQL Server local (opcional)

1. Define `DB_PASSWORD` en `.env` con una contraseña fuerte que cumpla la política de SQL Server.
2. Inicia el contenedor:

```bash
docker compose up -d
```

3. En `.env`, cambia:

```env
DATABASE_ENABLED=true
DB_SERVER=localhost
DB_PORT=1433
DB_NAME=HORTIGEN_AUTH
DB_USER=sa
DB_PASSWORD=TU_PASSWORD_FUERTE
DB_ENCRYPT=true
DB_TRUST_SERVER_CERTIFICATE=true
```

`DB_TRUST_SERVER_CERTIFICATE=true` se muestra solo para desarrollo local con el certificado autofirmado del contenedor. **No usar en producción.** En producción se debe validar el certificado TLS emitido por una autoridad de confianza.

4. Crea la base de datos `HORTIGEN_AUTH` desde una herramienta administrativa de SQL Server antes de iniciar la API, o adapta el proceso de aprovisionamiento local.
5. Ejecuta `npm run dev`.

La aplicación abre el pool al iniciar si `DATABASE_ENABLED=true`. Si SQL Server no está disponible, el proceso falla al iniciar: no debe aceptar tráfico listo cuando una dependencia obligatoria no existe.

## 5. Compilar, verificar y probar

```bash
npm run typecheck
npm test
npm run build
npm start
```

Las pruebas usan el test runner integrado de Node.js y `fastify.inject()`. No requieren SQL Server porque verifican la capa HTTP y el estado de salud con una dependencia simulada.

## 6. Endpoints iniciales

| Método | Ruta | Uso |
|---|---|---|
| GET | `/health/live` | Comprueba que el proceso está vivo. |
| GET | `/health/ready` | Comprueba si la aplicación está preparada para recibir tráfico. |

No se han creado endpoints de login, registro, MFA ni administración todavía. Se incorporarán cuando existan sus casos de uso y controles de seguridad.

## 7. Estructura

```text
src/
  app/
    config/
      environment.ts
    composition-root/
      create-app.ts
  modules/
    health/
      presentation/
        health.routes.ts
  shared/
    infrastructure/
      database/
        sql-server-connection.ts
    presentation/
      http/
        error-handler.ts
  tests/
    health.test.ts
  main.ts
database/
  migrations/
  seeds/
```

- `domain`: reglas de negocio puras (se crearán dentro de cada módulo cuando se modele el dominio).
- `application`: casos de uso y puertos.
- `infrastructure`: adaptadores técnicos, por ejemplo SQL Server.
- `presentation`: rutas HTTP y contratos de entrada/salida.
- `composition-root`: lugar único donde se conectan implementaciones concretas.

## 8. Decisiones y límites de esta entrega

- Se utiliza ESM (`"type": "module"`) y TypeScript estricto.
- Fastify recibe esquemas JSON explícitos para las respuestas de salud.
- La configuración se valida al arrancar; no se incluyen secretos en el código.
- El pool SQL se administra mediante una clase dedicada y se cierra durante el apagado.
- La conexión SQL está preparada, pero todavía no hay migraciones ni tablas de Auth.
- No se ha implementado autenticación, autorización, MFA, emisión de JWT ni refresh tokens. No debe exponerse este esqueleto como un sistema de autenticación productivo.

## 9. Próximo paso

Crear la primera migración versionada de SQL Server para `identity.Users` y `identity.UserCredentials`, junto con el dominio `User`, el repositorio y el caso de uso `BootstrapRootAdmin`. La creación del usuario raíz deberá ser un procedimiento de inicialización controlado y no un endpoint público abierto.
