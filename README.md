# HORTIGEN Auth

**API modular de identidad y control de acceso de HORTIGEN.**

---

## Información general del proyecto

| Elemento | Versión / estado |
|---|---|
| Aplicación | `hortigen-auth` **0.2.0** |
| Documentación de arquitectura | **2.1 — 27/11/2026** |
| Node.js | **26.13.1** |
| TypeScript | 5.x |
| Framework HTTP | Fastify 5 |
| Persistencia | Microsoft SQL Server 2022 |
| Arquitectura | Monolito modular — Clean Architecture / Hexagonal |
| Estado | Fundaciones y bootstrap controlado de `ROOT_ADMIN` implementados |

Esta entrega incorpora el dominio inicial de identidad y el procedimiento de inicialización segura del usuario raíz.

**Importante:** esta versión todavía no constituye un sistema completo de autenticación y no debe exponerse como una solución de autenticación productiva.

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

Crea la base de datos:

```sql
CREATE DATABASE HORTIGEN_AUTH;
GO
```

Puedes ejecutar este script desde SQL Server Management Studio, `sqlcmd` u otra herramienta administrativa.

### 4.2. Configurar las variables de entorno

En el archivo `.env`, configura la conexión.

Ejemplo para una instancia local:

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

**Advertencia de seguridad:**

`DB_TRUST_SERVER_CERTIFICATE=true` se reserva exclusivamente para desarrollo local con un certificado autofirmado del contenedor.

No debe utilizarse en producción. En producción se debe validar el certificado TLS emitido por una autoridad de confianza.

La cuenta `sa` puede utilizarse temporalmente en un entorno local de aprovisionamiento si todavía no se dispone de otra cuenta administrativa. No debe configurarse como identidad permanente de la API.

Para la operación habitual se debe crear un login y usuario SQL específico con los permisos mínimos necesarios.

### 4.3. Iniciar SQL Server local con Docker (opcional)

Si el repositorio incluye `docker-compose.yml` y deseas utilizar el contenedor local:

```bash
docker compose up -d
```

Asegúrate de que la contraseña configurada en el contenedor coincida con `DB_PASSWORD` en `.env`.

### 4.4. Aplicar la migración inicial

Con la base de datos `HORTIGEN_AUTH` creada, ejecuta el siguiente script:

```text
database/migrations/001_initial_identity_access.sql
```

Ejecuta el contenido conectado a la base de datos `HORTIGEN_AUTH`, utilizando una cuenta administrativa de despliegue.

La migración crea los esquemas y objetos iniciales de:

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

---

## 7. Endpoints disponibles

Actualmente se encuentran disponibles los siguientes endpoints:

| Método | Ruta | Uso |
|---|---|---|
| GET | `/health/live` | Comprueba que el proceso está vivo. |
| GET | `/health/ready` | Comprueba si la aplicación está preparada para recibir tráfico. |

Todavía no se han implementado endpoints de:

- Login.
- Registro.
- MFA.
- Administración de usuarios.
- Administración de roles.
- Administración de permisos.

Se incorporarán junto con sus casos de uso, contratos, controles de seguridad y pruebas correspondientes.

---

## 8. Estructura del proyecto

Estructura principal de la entrega `0.2.0`:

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
│   │       └── create-app.ts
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
│   │       │   │   └── root-admin-bootstrap.port.ts
│   │       │   │
│   │       │   └── use-cases/
│   │       │       └── bootstrap-root-admin.use-case.ts
│   │       │
│   │       ├── infrastructure/
│   │       │   ├── cryptography/
│   │       │   │   └── argon2-password-hasher.ts
│   │       │   │
│   │       │   └── persistence/
│   │       │       └── sql-server-root-admin-bootstrap.repository.ts
│   │       │
│   │       └── presentation/
│   │           └── cli/
│   │               └── bootstrap-root-admin.cli.ts
│   │
│   ├── shared/
│   │   ├── infrastructure/
│   │   │   └── database/
│   │   │       └── sql-server-connection.ts
│   │   │
│   │   └── presentation/
│   │       └── http/
│   │           └── error-handler.ts
│   │
│   ├── tests/
│   │   ├── health.test.ts
│   │   │
│   │   └── identity/
│   │       └── bootstrap-root-admin.use-case.test.ts
│   │
│   └── main.ts
│
├── database/
│   ├── migrations/
│   │   └── 001_initial_identity_access.sql
│   │
│   └── seeds/
│
├── .env.example
├── .node-version
├── .nvmrc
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

### Capacidades todavía no implementadas

- Login y autenticación de usuarios.
- MFA TOTP y WebAuthn.
- Desafíos MFA y códigos de recuperación.
- Emisión y validación de JWT.
- Refresh tokens opacos.
- Rotación y revocación de tokens.
- Detección de reutilización de refresh tokens.
- Gestión de sesiones.
- Endpoints de usuarios.
- Administración de roles y permisos.
- Administración de jerarquía.
- Flujos OAuth para clientes externos.
- Pruebas de integración SQL, concurrencia y seguridad para esos flujos.

Por lo anterior, **no debe exponerse esta versión como un sistema de autenticación productivo**.

---

## 11. Próximos pasos

El avance recomendado, respetando la arquitectura y el orden de dependencias, es:

1. Crear el principal SQL de runtime con permisos mínimos y separar las credenciales administrativas de las de ejecución.
2. Implementar el puerto `UserRepository` y su adaptador SQL Server.
3. Implementar los casos de uso de consulta y administración inicial de usuarios.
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
| Aplicación `hortigen-auth` | `0.2.0` | 27/11/2026 | Bootstrap controlado de `ROOT_ADMIN`, dominio inicial de identidad, hashing Argon2id, persistencia transaccional y CLI. |
| Documentación de arquitectura HORTIGEN | `2.1` | 27/11/2026 | Registro del avance de implementación, configuración de Node.js y resultados de verificación reportados. |

La versión del paquete (`package.json`) y la versión de la documentación se administran de forma independiente.

Cada cambio funcional debe actualizar el versionado de la aplicación según su alcance y dejar constancia en el historial de la documentación.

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

### Seguridad de contraseñas

OWASP — Password Storage Cheat Sheet:

https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

### OAuth 2.0

IETF RFC 9700 — OAuth 2.0 Security Best Current Practice:

https://www.rfc-editor.org/rfc/rfc9700.html

---

**HORTIGEN — Desarrollo y Gestión de Software Multiplataforma**

*Documento técnico del módulo de identidad y control de acceso.*  
*Versión de aplicación: 0.2.0 | Versión documental de arquitectura: 2.1 | Fecha: 27/11/2026*