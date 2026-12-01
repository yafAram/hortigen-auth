# HORTIGEN AUTH --- Guía de despliegue e infraestructura Docker

**Documento operativo de despliegue**\
**Proyecto:** HORTIGEN AUTH\
**Versión de aplicación observada en el repositorio:** `0.3.0`\
**Infraestructura observada:** SQL Server 2022 + OpenBao `2.7.3`\
**Entorno documentado:** Windows + PowerShell + Docker Desktop\
**Última revisión documental:** 1 de diciembre de 2026

> Esta guía complementa el `README.md` principal. Describe la
> infraestructura que existe en el repositorio y el procedimiento
> operativo que se ha seguido para levantar SQL Server y OpenBao. No
> afirma que los pasos pendientes de Transit o la integración Node.js ya
> estén implementados.
>
> **Estado importante:** el `docker-compose.yml` actual levanta
> únicamente `sqlserver` y `openbao`. La API Node.js se ejecuta
> actualmente desde el host con npm; no existe un servicio `api` ni un
> `Dockerfile` de la aplicación en el Compose inspeccionado.

------------------------------------------------------------------------

## Índice

1.  [Alcance y estado real](#1-alcance-y-estado-real)
2.  [Arquitectura desplegada](#2-arquitectura-desplegada)
3.  [Requisitos previos](#3-requisitos-previos)
4.  [Estructura de archivos
    relevante](#4-estructura-de-archivos-relevante)
5.  [Variables y secretos](#5-variables-y-secretos)
6.  [Configuración de Docker
    Compose](#6-configuración-de-docker-compose)
7.  [Despliegue inicial de SQL
    Server](#7-despliegue-inicial-de-sql-server)
8.  [Preparación e inicio de
    OpenBao](#8-preparación-e-inicio-de-openbao)
9.  [Solución documentada de permisos de
    Raft](#9-solución-documentada-de-permisos-de-raft)
10. [Inicialización y desbloqueo de
    OpenBao](#10-inicialización-y-desbloqueo-de-openbao)
11. [Configuración de Transit](#11-configuración-de-transit)
12. [Política y token de servicio](#12-política-y-token-de-servicio)
13. [Certificados TLS y confianza desde
    Node.js](#13-certificados-tls-y-confianza-desde-nodejs)
14. [Configuración de SQL Server y
    HORTIGEN](#14-configuración-de-sql-server-y-hortigen)
15. [Arranque y validación de la
    API](#15-arranque-y-validación-de-la-api)
16. [Operación diaria](#16-operación-diaria)
17. [Respaldos y recuperación](#17-respaldos-y-recuperación)
18. [Errores conocidos y
    diagnóstico](#18-errores-conocidos-y-diagnóstico)
19. [Checklist de despliegue](#19-checklist-de-despliegue)
20. [Pendientes antes de producción](#20-pendientes-antes-de-producción)
21. [Referencias oficiales](#21-referencias-oficiales)

------------------------------------------------------------------------

## 1. Alcance y estado real

Esta guía se construyó contrastando el ZIP del repositorio entregado el
1 de diciembre de 2026, los comandos y resultados compartidos durante la
configuración, y documentación oficial de Docker, OpenBao, Microsoft y
Node.js.

### 1.1. Componentes que existen en el ZIP inspeccionado

  ----------------------------------------------------------------------------------------------------------------------------
  Elemento                            Estado observado
  ----------------------------------- ----------------------------------------------------------------------------------------
  `docker-compose.yml`                Existe; define `sqlserver` y `openbao`

  SQL Server                          Imagen `mcr.microsoft.com/mssql/server:2022-latest`

  OpenBao                             Imagen `openbao/openbao:2.7.3`

  Persistencia SQL                    Volumen Docker `hortigen_sql_data`

  Persistencia OpenBao                Volumen Docker `hortigen_openbao_data`

  Red                                 `hortigen_internal`

  Configuración OpenBao               `docker/openbao/config/openbao.hcl`

  Certificado TLS                     `docker/openbao/tls/server-cert.pem`

  Clave privada TLS                   `docker/openbao/tls/server-key.pem`

  Política Transit                    `docker/openbao/policies/hortigen-auth.hcl`

  Puerto de aplicación MFA            `src/modules/identity/application/ports/mfa-secret-protector.port.ts`

  Adaptador Transit                   `src/modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.ts`

  Integración del adaptador en el     **Pendiente según el README y el código inspeccionado**
  composition root                    

  Variables OpenBao en `AppConfig`    **No están declaradas todavía en `environment.ts`**

  Contenedor Docker de la API         **No existe en el Compose inspeccionado**
  ----------------------------------------------------------------------------------------------------------------------------

### 1.2. Hitos ya realizados según la sesión

-   Se configuró SQL Server 2022 mediante Docker Compose y volumen
    persistente.
-   Se configuró OpenBao 2.7.3 con TLS y almacenamiento integrado Raft.
-   Se corrigió la ruta de persistencia Raft para utilizar
    `/openbao/file`.
-   Se ajustó el servicio OpenBao para ejecutar únicamente `server`,
    evitando duplicar el argumento `-config` que agrega el entrypoint
    oficial de la imagen.
-   Se configuró `SKIP_CHOWN=1` porque el directorio de configuración se
    monta como solo lectura.
-   Se reparó el propietario del volumen Raft después de encontrar un
    error de permisos.
-   OpenBao inició correctamente y `bao status` pudo consultar su estado
    al confiar en el certificado local.
-   Se ejecutó el procedimiento de inicialización y desbloqueo indicado
    en la sesión. El último resultado compartido quedó truncado después
    de `Initi...`; por eso se debe verificar el estado completo antes de
    repetir cualquier operación administrativa.

### 1.3. Hitos que esta guía explica, pero que deben verificarse o ejecutarse si aún no se han realizado

-   Habilitar el motor Transit.
-   Crear la clave `hortigen-mfa`.
-   Cargar la política `hortigen-auth`.
-   Crear y custodiar el token de servicio.
-   Probar cifrado y descifrado con ese token.
-   Conectar el adaptador Transit al composition root de Node.js.
-   Integrar el ciclo MFA completo.

**No ejecutes `operator init` por segunda vez en una instalación ya
inicializada.** Primero verifica el estado.

------------------------------------------------------------------------

## 2. Arquitectura desplegada

``` text
┌──────────────────────────────────────────────────────────────┐
│                    Equipo / servidor host                    │
│                                                              │
│  ┌────────────────────────────┐                              │
│  │ HORTIGEN AUTH API          │                              │
│  │ Node.js 26 + TypeScript    │                              │
│  │ Fastify 5                  │                              │
│  │ Ejecutada desde npm        │                              │
│  └─────────────┬──────────────┘                              │
│                │                                             │
│                │ SQL TCP 1433                                │
│                │ HTTPS 8200                                  │
│                ▼                                             │
│  ┌────────────────────────────────────────────────────────┐  │
│  │              Docker Compose                             │  │
│  │                                                        │  │
│  │  ┌──────────────────────┐  ┌────────────────────────┐  │  │
│  │  │ SQL Server 2022      │  │ OpenBao 2.7.3          │  │  │
│  │  │ hortigen-sqlserver   │  │ hortigen-openbao       │  │  │
│  │  │                      │  │                        │  │  │
│  │  │ HORTIGEN             │  │ Transit                │  │  │
│  │  │ identity/access      │  │ clave hortigen-mfa     │  │  │
│  │  │ audit                 │  │ Raft                   │  │  │
│  │  └──────────┬───────────┘  └───────────┬────────────┘  │  │
│  │             │                          │               │  │
│  │      hortigen_sql_data        hortigen_openbao_data    │  │
│  │                                                        │  │
│  │             Red Docker: hortigen_internal              │  │
│  └────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
```

### 2.1. Puertos

  ------------------------------------------------------------------------
  Servicio                               Puerto host Uso
  --------------------- ---------------------------- ---------------------
  SQL Server                                  `1433` Conexión desde
                                                     herramientas y API en
                                                     el host

  OpenBao                                     `8200` API HTTPS local

  OpenBao cluster                             `8201` Comunicación entre
                                                     nodos OpenBao; no
                                                     está publicado en el
                                                     Compose actual

  HORTIGEN AUTH                               `3000` API Fastify, iniciada
                                                     desde Node.js
  ------------------------------------------------------------------------

El puerto de OpenBao está enlazado a `127.0.0.1:8200`; esto limita el
acceso publicado al loopback del host. No cambies ese enlace a `0.0.0.0`
sin diseñar primero controles de red, firewall y TLS apropiados.

### 2.2. Advertencia sobre alta disponibilidad

Raft admite replicación y alta disponibilidad cuando se configura un
clúster con varios nodos. La instalación documentada tiene un solo
contenedor OpenBao y un solo nodo Raft. Que `bao status` muestre
`HA Enabled: true` indica que el backend soporta esa capacidad, **no
significa que esta instalación de un nodo tenga alta disponibilidad**.

------------------------------------------------------------------------

## 3. Requisitos previos

-   Windows 10/11 o Windows Server compatible.
-   PowerShell.
-   Docker Desktop actualizado y motor Linux habilitado.
-   Docker Compose v2 (`docker compose`, no el antiguo
    `docker-compose`).
-   Node.js `26.13.1` y npm.
-   Acceso al repositorio HORTIGEN AUTH.
-   Herramienta administrativa SQL, por ejemplo SQL Server Management
    Studio, Azure Data Studio o `sqlcmd`.
-   Gestor de contraseñas seguro para secretos de OpenBao y SQL Server.

Verificar versiones:

``` powershell
docker --version
docker compose version
node --version
npm --version
```

Resultado de Node esperado:

``` text
v26.13.1
```

Confirmar que Docker está activo:

``` powershell
docker info
```

------------------------------------------------------------------------

## 4. Estructura de archivos relevante

La siguiente estructura corresponde a los elementos de infraestructura
identificados:

``` text
hortigen-auth/
│
├── docker-compose.yml
├── package.json
├── package-lock.json
├── .env.example
├── .env                         # local, no versionar
├── .gitignore                   # debe proteger secretos
│
├── .secrets/                    # local, no versionar
│   └── openbao-token            # token de servicio, cuando se cree
│
├── docker/
│   └── openbao/
│       ├── config/
│       │   └── openbao.hcl
│       ├── policies/
│       │   └── hortigen-auth.hcl
│       └── tls/
│           ├── server-cert.pem
│           └── server-key.pem
│
├── database/
│   ├── database.sql
│   ├── user_app.sql
│   └── ...
│
└── src/
    ├── app/
    │   ├── config/
    │   │   └── environment.ts
    │   └── composition-root/
    └── modules/
        └── identity/
            ├── application/
            │   └── ports/
            │       └── mfa-secret-protector.port.ts
            └── infrastructure/
                └── cryptography/
                    └── openbao-transit-secret-protector.ts
```

**Protege siempre `server-key.pem`, `.env` y `.secrets/`.** El
certificado público `server-cert.pem` no es una clave privada, pero debe
distribuirse de forma controlada como certificado de confianza.

------------------------------------------------------------------------

## 5. Variables y secretos

### 5.1. Crear `.env`

Desde la raíz del repositorio:

``` powershell
Copy-Item .env.example .env
```

El `.env` es utilizado por Docker Compose para interpolar
`${DB_PASSWORD}` en el `docker-compose.yml`. La aplicación también carga
variables con `dotenv/config`.

**Atención al estado actual del Compose:** el archivo inspeccionado
asigna `DB_PASSWORD` a `MSSQL_SA_PASSWORD`. A su vez, el código de la
API usa `DB_PASSWORD` como contraseña del usuario definido por
`DB_USER`. No se debe reutilizar una misma contraseña para `sa` y
`hortigen_app`.

### 5.2. Separar la contraseña administrativa y la de ejecución

Antes de desplegar con el usuario SQL de mínimo privilegio, se
recomienda ajustar el Compose para usar una variable independiente
`DB_SA_PASSWORD`.

En `docker-compose.yml`, dentro de `services.sqlserver.environment`,
sustituir:

``` yaml
MSSQL_SA_PASSWORD: "${DB_PASSWORD}"
```

por:

``` yaml
MSSQL_SA_PASSWORD: "${DB_SA_PASSWORD:?Define DB_SA_PASSWORD en .env}"
```

Después, definir en `.env` valores independientes:

``` dotenv
# Credencial administrativa del contenedor SQL Server.
DB_SA_PASSWORD=REEMPLAZAR_POR_UN_SECRETO_ADMINISTRATIVO_FUERTE

# Credencial que utilizará la API.
DATABASE_ENABLED=true
DB_SERVER=localhost
DB_PORT=1433
DB_NAME=HORTIGEN
DB_USER=hortigen_app
DB_PASSWORD=REEMPLAZAR_POR_UN_SECRETO_DISTINTO_PARA_HORTIGEN_APP
DB_ENCRYPT=true
DB_TRUST_SERVER_CERTIFICATE=true

# API
NODE_ENV=development
APP_NAME=hortigen-auth
HOST=127.0.0.1
PORT=3000
LOG_LEVEL=info

# JWT verificación RS256
JWT_ISSUER=https://auth.hortigen.local
JWT_AUDIENCE=hortigen-api
JWT_PUBLIC_KEY=
```

Los valores anteriores son marcadores de posición, no credenciales
utilizables. Genera dos contraseñas distintas y fuertes.

`DB_TRUST_SERVER_CERTIFICATE=true` solo se admite en el entorno local
cuando se usa el certificado autofirmado del contenedor SQL. En
producción debe configurarse la validación normal del certificado del
servidor y mantenerse `false`.

### 5.3. Crear `.gitignore`

Verifica que el repositorio tenga estas reglas:

``` gitignore
# Variables de entorno
.env
.env.*
!.env.example

# Secretos locales
.secrets/

# Claves privadas TLS
docker/openbao/tls/server-key.pem

# Dependencias y artefactos
node_modules/
dist/
coverage/
```

Verifica el estado:

``` powershell
git status --short
git check-ignore .env
git check-ignore .secrets/openbao-token
git check-ignore docker/openbao/tls/server-key.pem
```

Los tres últimos comandos deben mostrar las rutas ignoradas. Si alguno
no lo hace, corrige `.gitignore` antes de continuar.

Si un secreto ya fue incluido en un commit, agregarlo a `.gitignore` no
lo elimina del historial. Rota el secreto y sigue el procedimiento de
limpieza del repositorio.

### 5.4. No imprimir la configuración resuelta

`docker compose config` muestra la configuración final con variables
interpoladas. Si hay secretos, puede imprimirlos en pantalla o en
registros de terminal.

Para validar sintaxis sin volcar la configuración:

``` powershell
docker compose config --quiet
```

Para listar servicios:

``` powershell
docker compose config --services
```

Evita compartir capturas o salidas completas de `docker compose config`,
`docker compose config --environment`, `docker inspect` con variables de
entorno o comandos que impriman tokens.

------------------------------------------------------------------------

## 6. Configuración de Docker Compose

### 6.1. Servicios presentes

El Compose inspeccionado contiene dos servicios:

  -----------------------------------------------------------------------------------------------------------------
  Servicio          Imagen                                         Contenedor             Persistencia
  ----------------- ---------------------------------------------- ---------------------- -------------------------
  `sqlserver`       `mcr.microsoft.com/mssql/server:2022-latest`   `hortigen-sqlserver`   `hortigen_sql_data`

  `openbao`         `openbao/openbao:2.7.3`                        `hortigen-openbao`     `hortigen_openbao_data`
  -----------------------------------------------------------------------------------------------------------------

Red compartida: `hortigen_internal`.

### 6.2. Configuración actual de OpenBao

El servicio OpenBao debe conservar estas decisiones:

``` yaml
openbao:
  image: openbao/openbao:2.7.3
  container_name: hortigen-openbao
  command:
    - server
  environment:
    SKIP_CHOWN: "1"
  restart: unless-stopped
  ports:
    - "127.0.0.1:8200:8200"
  volumes:
    - hortigen_openbao_data:/openbao/file
    - ./docker/openbao/config:/openbao/config:ro
    - ./docker/openbao/tls:/openbao/tls:ro
  networks:
    - hortigen_internal
  security_opt:
    - no-new-privileges:true
```

Puntos críticos:

1.  El comando es `server`, sin `-config=...`. El entrypoint oficial de
    la imagen ya inicia `bao server -config=/openbao/config`; añadir
    otro argumento de configuración provocó el aviso de configuración
    duplicada.
2.  El almacenamiento Raft usa `/openbao/file`, que es el directorio
    preparado por la imagen oficial para el almacenamiento integrado.
3.  El volumen persistente se monta exactamente en `/openbao/file`.
4.  La configuración y los certificados se montan como solo lectura.
5.  `SKIP_CHOWN=1` evita que el entrypoint intente cambiar el
    propietario del directorio de configuración montado como solo
    lectura. Los archivos deben seguir siendo legibles por el usuario
    `openbao`.
6.  La imagen ejecuta OpenBao con un usuario no root por defecto. No
    agregues `user: root` al servicio.

La imagen oficial crea `/openbao/file`, `/openbao/config` y el usuario
`openbao`. Consulta el Dockerfile y el entrypoint oficiales en las
referencias.

### 6.3. Configuración HCL actual

Archivo: `docker/openbao/config/openbao.hcl`

``` hcl
ui = true

disable_mlock = true

api_addr = "https://openbao:8200"
cluster_addr = "https://openbao:8201"

storage "raft" {
  path    = "/openbao/file"
  node_id = "hortigen-openbao-01"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"

  tls_cert_file = "/openbao/tls/server-cert.pem"
  tls_key_file  = "/openbao/tls/server-key.pem"
}
```

Descripción:

-   `ui`: habilita la interfaz web de OpenBao.
-   `disable_mlock`: configuración actual del proyecto; debe revisarse
    para el entorno productivo y las capacidades del host.
-   `api_addr`: dirección de API anunciada dentro de la red Docker.
-   `cluster_addr`: dirección de comunicación de clúster.
-   `storage "raft"`: almacenamiento integrado y persistente.
-   `listener "tcp"`: escucha HTTPS en el puerto 8200.
-   `tls_cert_file` / `tls_key_file`: certificado y clave privada del
    listener.

No se debe cambiar la ruta `/openbao/file` sin migrar cuidadosamente los
datos persistidos.

### 6.4. Volúmenes y red

``` yaml
volumes:
  hortigen_sql_data:
  hortigen_openbao_data:

networks:
  hortigen_internal:
    name: hortigen_internal
```

Los volúmenes sobreviven a la eliminación y recreación de contenedores.
No uses `docker compose down -v` como procedimiento rutinario: elimina
los volúmenes administrados por Compose y puede destruir la base de
datos y el almacenamiento de OpenBao.

------------------------------------------------------------------------

## 7. Despliegue inicial de SQL Server

### 7.1. Descargar imágenes e iniciar SQL Server

Con `.env` creado y `DB_SA_PASSWORD` configurado según la recomendación
de esta guía:

``` powershell
docker compose pull sqlserver
docker compose up -d sqlserver
```

Consultar estado:

``` powershell
docker compose ps
```

Consultar registros:

``` powershell
docker logs --tail 80 hortigen-sqlserver
```

El healthcheck configurado ejecuta `SELECT 1` mediante `sqlcmd`. Espera
hasta que el contenedor indique `healthy`.

Ejemplo orientativo:

``` text
NAME                 IMAGE                                        STATUS
hortigen-sqlserver   mcr.microsoft.com/mssql/server:2022-latest   Up ... (healthy)
```

El texto exacto y los tiempos pueden variar.

### 7.2. Verificar conectividad

La instancia publica el puerto `1433`. Desde el host, con una
herramienta SQL, conecta a:

``` text
Servidor: localhost,1433
Autenticación: SQL Server
Usuario administrativo: sa
Contraseña: valor local de DB_SA_PASSWORD
```

No utilices `sa` como usuario de ejecución permanente de la API.

### 7.3. Persistencia SQL

El directorio de datos del contenedor se guarda en `hortigen_sql_data`,
montado en `/var/opt/mssql`. Por ello, recrear el contenedor sin
eliminar el volumen conserva los archivos de base de datos.

Microsoft advierte que eliminar el volumen de datos puede borrar
permanentemente las bases de datos.

------------------------------------------------------------------------

## 8. Preparación e inicio de OpenBao

### 8.1. Certificados

La configuración del proyecto utiliza:

``` text
docker/openbao/tls/server-cert.pem
docker/openbao/tls/server-key.pem
```

El certificado generado durante esta configuración es autofirmado y
contiene nombres alternativos para `openbao`, `localhost` y `127.0.0.1`.

-   `server-cert.pem`: certificado público.
-   `server-key.pem`: clave privada; no compartir ni versionar.

El certificado autofirmado es adecuado para una prueba controlada local
si se instala como autoridad/certificado de confianza en los clientes
correspondientes. Para producción, utiliza certificados emitidos por una
CA interna o pública confiable, con SAN que coincidan con el hostname
real usado por los clientes.

No deshabilites la verificación TLS mediante
`NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false` o
`curl -k`.

### 8.2. Validar Compose

``` powershell
docker compose config --quiet
docker compose config --services
```

Salida esperada de servicios:

``` text
openbao
sqlserver
```

### 8.3. Iniciar OpenBao

``` powershell
docker compose pull openbao
docker compose up -d openbao
```

Consultar registros:

``` powershell
docker logs --tail 80 hortigen-openbao
```

Resultado esperado cuando el servidor inicia correctamente:

``` text
==> OpenBao server configuration:
...
Storage: raft (HA available)
Version: OpenBao v2.7.3
...
==> OpenBao server started!
```

`HA available` se refiere a la capacidad del backend Raft, no a que
exista un clúster de varios nodos.

### 8.4. Verificar TLS al consultar el estado

La primera consulta sin CA confiable puede fallar:

``` text
tls: failed to verify certificate: x509: certificate signed by unknown authority
```

Para las consultas CLI dentro del contenedor, especifica el certificado
generado:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao status
```

El certificado debe validarse; no se debe omitir TLS.

------------------------------------------------------------------------

## 9. Solución documentada de permisos de Raft

Durante la instalación inicial se presentó:

``` text
error initializing storage of type raft:
failed to create fsm:
failed to open bolt file:
open /openbao/data/vault.db: permission denied
```

También se observaron mensajes de `chown` sobre el directorio de
configuración montado como solo lectura y una advertencia de
configuración duplicada.

### 9.1. Causas

-   La ruta anterior era `/openbao/data`, no la ruta preparada por la
    imagen oficial.
-   El volumen se había montado en la ruta anterior y podía conservar
    propietario/permisos incorrectos.
-   El entrypoint oficial ya agrega `-config=/openbao/config`;
    especificarlo nuevamente producía configuración duplicada.
-   El directorio de configuración se monta `:ro`; por eso el intento de
    `chown` no podía modificarlo.

### 9.2. Corrección aplicada

-   En HCL, `storage "raft"` apunta a `/openbao/file`.
-   El volumen `hortigen_openbao_data` se monta en `/openbao/file`.
-   El comando del servicio se dejó como `server`.
-   Se añadió `SKIP_CHOWN: "1"`.
-   Se reparó el propietario del volumen para el usuario `openbao`.

### 9.3. Reparar un volumen existente si reaparece el error

Primero detén OpenBao:

``` powershell
docker compose stop openbao
```

Inspecciona los montajes:

``` powershell
docker inspect hortigen-openbao --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}'
```

Identifica el nombre exacto del volumen. En el despliegue documentado
fue:

``` text
hortigen-auth_hortigen_openbao_data
```

Si tu nombre es diferente, utiliza el que devuelve Docker. Repara
permisos sin borrar datos:

``` powershell
docker run --rm --user 0:0 `
  --mount "source=hortigen-auth_hortigen_openbao_data,target=/openbao/file" `
  --entrypoint /bin/sh openbao/openbao:2.7.3 `
  -c "chown -R openbao:openbao /openbao/file && chmod 700 /openbao/file"
```

Después:

``` powershell
docker compose up -d --force-recreate openbao
docker logs --tail 80 hortigen-openbao
```

**No borres el volumen como primera solución.** La reparación de
propietario conserva el contenido existente.

------------------------------------------------------------------------

## 10. Inicialización y desbloqueo de OpenBao

### 10.1. Comprobar antes de inicializar

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao status
```

Si el servidor aún no se ha inicializado, el resultado esperado incluye:

``` text
Initialized    false
Sealed         true
```

Si indica `Initialized true`, **no ejecutes `operator init`**.

### 10.2. Inicializar una sola vez

Solo en una instalación nueva, no inicializada:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao operator init -key-shares=5 -key-threshold=3
```

Este procedimiento configura cinco fragmentos de clave y requiere tres
para desbloquear el servidor.

La salida contiene:

-   cinco claves de desbloqueo (*unseal keys*);
-   un token raíz inicial (*initial root token*).

**No copies esa salida a tickets, chats, repositorios, capturas ni
archivos sin protección.** Custodia cada fragmento de forma segura y
distribuida. El token raíz debe conservarse como credencial
administrativa de emergencia y no debe ser usado por la API.

La inicialización prepara el almacenamiento cifrado y no puede repetirse
en un clúster que ya está inicializado.

### 10.3. Desbloquear con Shamir

Después de la inicialización, ejecutar tres veces:

``` powershell
docker exec -it -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao operator unseal
```

En cada ejecución, introducir una clave distinta cuando aparezca:

``` text
Key (will be hidden):
```

No pases la clave como argumento del comando, ya que podría quedar en el
historial de terminal.

### 10.4. Verificar estado

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao status
```

Resultado esperado:

``` text
Seal Type      shamir
Initialized    true
Sealed         false
Total Shares   5
Threshold      3
Version        2.7.3
Storage Type   raft
```

Los campos y el formato pueden variar ligeramente por versión.

### 10.5. Reinicios y desbloqueo

Con Shamir, OpenBao vuelve a iniciar sellado después de reiniciar el
proceso o el contenedor. Será necesario repetir el desbloqueo con el
umbral configurado.

No automatices el desbloqueo almacenando las tres claves juntas en el
mismo servidor. Para producción, diseña un procedimiento de custodia y
considera una solución Auto Unseal respaldada por un KMS/HSM o servicio
externo adecuadamente protegido.

------------------------------------------------------------------------

## 11. Configuración de Transit

Transit ofrece funciones criptográficas como servicio. La aplicación
envía el texto plano codificado en Base64, OpenBao devuelve un
ciphertext y la aplicación guarda ese ciphertext en su almacenamiento
primario. Transit no almacena por sí mismo el secreto de negocio enviado
para cifrar.

### 11.1. Autenticación administrativa

En una sesión administrativa controlada, autentícate con el token raíz:

``` powershell
docker exec -it -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao login
```

Introduce el token cuando el CLI lo solicite. No lo pases como argumento
ni lo compartas.

El token raíz solo se utiliza para operaciones administrativas
iniciales. Nunca debe quedar en `.env`, `.secrets/openbao-token`, el
código de la API ni logs.

### 11.2. Comprobar motores habilitados

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao secrets list
```

Si no aparece `transit/`, habilítalo:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao secrets enable transit
```

Si ya aparece, no intentes habilitarlo nuevamente.

Salida orientativa:

``` text
Path       Type       Accessor
----       ----       --------
cubbyhole/ cubbyhole  ...
identity/  identity   ...
secret/    kv         ...
transit/   transit    ...
```

### 11.3. Crear la clave MFA

Solo si la clave no existe:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao write transit/keys/hortigen-mfa type=aes256-gcm96 exportable=false allow_plaintext_backup=false
```

Consultar la configuración:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao read transit/keys/hortigen-mfa
```

Parámetros:

-   `aes256-gcm96`: algoritmo de cifrado autenticado AES-256-GCM.
-   `exportable=false`: impide exportar el material de clave mediante
    las funciones de exportación.
-   `allow_plaintext_backup=false`: evita permitir respaldos de clave en
    texto plano.

No elimines ni recrees la clave si ya existen ciphertexts protegidos con
ella. La administración de versiones, rotación y retención debe
planificarse para mantener la capacidad de descifrar los datos
históricos.

### 11.4. Cifrado y descifrado de prueba

La API Transit recibe el texto plano codificado en Base64. Para una
prueba manual, puede utilizarse un texto ficticio que no sea un secreto
real.

Ejemplo de texto:

``` text
hortigen-transit-test
```

Obtener su Base64 en PowerShell:

``` powershell
$plainText = "hortigen-transit-test"
$plainBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plainText))
```

Cifrar (esta prueba requiere un token con permiso de `update` sobre la
ruta correspondiente):

``` powershell
$body = @{ plaintext = $plainBase64 } | ConvertTo-Json -Compress
$headers = @{ "X-Vault-Token" = "<TOKEN_ADMINISTRATIVO_DE_PRUEBA>" }
Invoke-RestMethod -Method Post `
  -Uri "https://localhost:8200/v1/transit/encrypt/hortigen-mfa" `
  -Headers $headers `
  -ContentType "application/json" `
  -Body $body
```

Para esta prueba local, PowerShell debe confiar en el certificado del
servidor. Si no confía en él, instala el certificado en el almacén de
confianza apropiado o usa una configuración de cliente que valide
correctamente la CA. No deshabilites la validación TLS.

La respuesta contiene un valor semejante a:

``` json
{
  "data": {
    "ciphertext": "vault:v1:..."
  }
}
```

El ciphertext real será diferente en cada operación. No uses el
placeholder anterior como dato real.

Descifrar requiere enviar el ciphertext devuelto:

``` json
{
  "ciphertext": "vault:v1:..."
}
```

Al endpoint:

``` text
POST https://localhost:8200/v1/transit/decrypt/hortigen-mfa
```

La respuesta devuelve `data.plaintext` codificado en Base64. Al
decodificarlo debe recuperarse el texto de prueba original.

**No utilices secretos TOTP reales en una prueba manual ni imprimas
datos MFA en logs.** La prueba de integración automatizada debe
verificar que `unprotect(protect(valor))` recupera el valor original sin
registrar el valor.

------------------------------------------------------------------------

## 12. Política y token de servicio

### 12.1. Política de mínimo privilegio

Archivo:

``` text
docker/openbao/policies/hortigen-auth.hcl
```

Contenido actual:

``` hcl
# Permite cifrar secretos MFA.
path "transit/encrypt/hortigen-mfa" {
  capabilities = ["update"]
}

# Permite descifrar secretos MFA.
path "transit/decrypt/hortigen-mfa" {
  capabilities = ["update"]
}
```

La política permite las operaciones de cifrado y descifrado de la clave
indicada. No otorga permisos administrativos para gestionar motores,
políticas o claves.

### 12.2. Cargar la política

El directorio de políticas no está montado en el contenedor actual. Por
eso se copia el archivo:

``` powershell
docker cp .\docker\openbao\policies\hortigen-auth.hcl hortigen-openbao:/tmp/hortigen-auth.hcl
```

Cargar:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao policy write hortigen-auth /tmp/hortigen-auth.hcl
```

Verificar:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao policy read hortigen-auth
```

La salida debe mostrar ambas rutas con `capabilities = ["update"]`.

### 12.3. Crear carpeta local de secretos

Desde la raíz del proyecto:

``` powershell
New-Item -ItemType Directory -Force .secrets
```

### 12.4. Crear token de servicio

Autenticado administrativamente, crear un token con una política
específica y sin la política `default`:

``` powershell
$serviceToken = docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao token create -field=token -orphan -no-default-policy -policy=hortigen-auth -ttl=720h
```

Guardar localmente sin imprimirlo:

``` powershell
Set-Content -NoNewline -Encoding ascii -Path .secrets\openbao-token -Value $serviceToken
Remove-Variable serviceToken
```

El token tiene una vigencia inicial de 720 horas (30 días). Debe existir
un procedimiento operativo de renovación o reemplazo antes de su
expiración. No asumas que la API ya renueva este token: esa función no
aparece implementada en el código inspeccionado.

La opción `-orphan` requiere privilegios administrativos. No uses
`-orphan` desde un usuario de aplicación ordinario.

### 12.5. Verificar permisos sin revelar el token

No imprimas el contenido del archivo. Una verificación de permisos puede
realizarse autenticando el cliente con ese token y llamando a los
endpoints de cifrado/descifrado con datos ficticios. La prueba debe
confirmar:

-   `transit/encrypt/hortigen-mfa`: permitido.
-   `transit/decrypt/hortigen-mfa`: permitido.
-   Rutas administrativas como `sys/mounts`: denegadas.
-   Otras claves Transit: denegadas.

No uses `bao token lookup` en una salida que vayas a compartir si
pudiera mostrar información sensible o metadatos no destinados a
terceros.

------------------------------------------------------------------------

## 13. Certificados TLS y confianza desde Node.js

### 13.1. API ejecutada desde Windows host

El adaptador actual utiliza `fetch` nativo de Node.js y la dirección
HTTPS de OpenBao. Node debe confiar en el certificado autofirmado.

En PowerShell, antes de iniciar Node:

``` powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\docker\openbao\tls\server-cert.pem"
```

La variable se lee cuando arranca el proceso Node; establecerla después
de iniciar Node no cambia la confianza TLS de ese proceso.

Verifica que el nombre de la URL coincida con el SAN del certificado. En
esta configuración local:

``` text
https://localhost:8200
```

No utilices `https://openbao:8200` desde Windows host salvo que el DNS
del host resuelva ese nombre y el certificado incluya ese SAN.

### 13.2. API ejecutada dentro de Docker en el futuro

Si posteriormente se crea un servicio `api` en el mismo Compose:

-   La dirección de OpenBao dentro de la red Docker sería
    `https://openbao:8200`.
-   La dirección SQL Server sería `sqlserver` en el puerto interno
    `1433`.
-   Se debe montar el certificado público de OpenBao en el contenedor
    API en modo solo lectura.
-   Se debe inyectar el token mediante un mecanismo de secretos seguro o
    montar el archivo del token en modo solo lectura.
-   La variable `NODE_EXTRA_CA_CERTS` debe apuntar a la ruta interna
    donde se monte el certificado.

No uses `localhost` para comunicar dos contenedores: dentro del
contenedor API, `localhost` se refiere al propio contenedor API, no al
contenedor OpenBao.

### 13.3. Certificados para producción

El certificado autofirmado de desarrollo no es la configuración
recomendada para un despliegue productivo. Utiliza una CA confiable,
SANs adecuados al nombre DNS de servicio, renovación controlada y
permisos restrictivos sobre la clave privada.

------------------------------------------------------------------------

## 14. Configuración de SQL Server y HORTIGEN

### 14.1. Crear la base de datos

Archivo:

``` text
database/database.sql
```

El script crea la base de datos `HORTIGEN` y los esquemas/objetos
iniciales. Si la base ya existe, revisa el script y no vuelvas a
ejecutar una creación inicial sin seguir el procedimiento de migración
correspondiente.

Ejecuta el script con una identidad administrativa de despliegue, no con
el usuario runtime de la API.

El script registra la migración inicial:

``` text
001_initial_identity_access
```

### 14.2. Crear el usuario de aplicación

Archivo:

``` text
database/user_app.sql
```

El script crea el login `hortigen_app`, su usuario en `HORTIGEN` y lo
integra en el rol `hortigen_runtime`, con política de contraseña.

Antes de ejecutarlo:

1.  Abre el script en un editor local.
2.  Sustituye el valor de `@Password` por una contraseña nueva y
    privada.
3.  Ejecuta el script con una cuenta administrativa.
4.  Usa la misma contraseña en `DB_PASSWORD` del `.env`.
5.  Configura `DB_USER=hortigen_app`.
6.  No guardes la contraseña real en el archivo SQL versionado.

El rol runtime aplica mínimo privilegio; entre otras restricciones, no
concede permisos generales de borrado ni DDL y la auditoría está
protegida contra modificaciones/borrados por el usuario runtime, de
acuerdo con el diseño SQL del proyecto.

### 14.3. Variables de conexión para desarrollo local

``` dotenv
DATABASE_ENABLED=true
DB_SERVER=localhost
DB_PORT=1433
DB_NAME=HORTIGEN
DB_USER=hortigen_app
DB_PASSWORD=CONTRASEÑA_LOCAL_DE_HORTIGEN_APP
DB_ENCRYPT=true
DB_TRUST_SERVER_CERTIFICATE=true
```

En producción, configura TLS con certificado verificable y
`DB_TRUST_SERVER_CERTIFICATE=false`.

### 14.4. Verificación de la base de datos

Usa las consultas de verificación incluidas en los scripts del proyecto.
Comprueba:

-   La base `HORTIGEN` existe.
-   Los esquemas `identity`, `access`, `audit`, `integration` e `infra`
    existen.
-   La migración inicial está registrada.
-   El login `hortigen_app` puede conectarse.
-   El usuario pertenece a `hortigen_runtime`.
-   El usuario runtime no tiene permisos administrativos ni DDL.

No compartas contraseñas ni cadenas de conexión en resultados de
diagnóstico.

------------------------------------------------------------------------

## 15. Arranque y validación de la API

### 15.1. Instalar dependencias

Desde la raíz del repositorio:

``` powershell
npm ci
```

Si no existe `package-lock.json`, utiliza `npm install` y revisa los
cambios de lockfile.

### 15.2. Verificar y compilar

``` powershell
npm run typecheck
npm run build
npm test
npm run test:security
```

No continúes al despliegue si hay errores de compilación o pruebas.

### 15.3. Arrancar en desarrollo

``` powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\docker\openbao\tls\server-cert.pem"
npm run dev
```

El servidor Fastify usa la configuración de
`src/app/config/environment.ts`. Los endpoints de salud descritos en el
README principal pueden verificarse localmente, por ejemplo:

``` powershell
Invoke-RestMethod http://127.0.0.1:3000/health/live
Invoke-RestMethod http://127.0.0.1:3000/health/ready
```

Confirma las rutas exactas en
`src/modules/health/presentation/health.routes.ts` antes de automatizar
estas comprobaciones.

### 15.4. Estado de la integración OpenBao en el código

En el ZIP inspeccionado ya existen:

-   `MfaSecretProtectorPort`.
-   `OpenBaoTransitSecretProtector`.

El adaptador lee un token desde un archivo, realiza llamadas `fetch`
autenticadas a Transit y valida respuestas. Sin embargo:

-   `AppConfig` todavía no declara la configuración OpenBao.
-   El composition root no crea ni inyecta el adaptador.
-   El README del repositorio indica que la integración MFA está
    pendiente.
-   No existe todavía un flujo completo de enrolamiento/verificación
    MFA.

Por tanto, que OpenBao y Transit estén configurados no significa que la
API ya esté utilizando Transit. La integración debe implementarse y
probarse en una fase posterior.

------------------------------------------------------------------------

## 16. Operación diaria

### 16.1. Iniciar los servicios

``` powershell
docker compose up -d
```

### 16.2. Ver el estado

``` powershell
docker compose ps
```

### 16.3. Consultar logs

``` powershell
docker logs --tail 100 hortigen-sqlserver
docker logs --tail 100 hortigen-openbao
```

Evita imprimir variables de entorno, tokens o datos de configuración
sensible.

### 16.4. Detener servicios sin eliminar datos

``` powershell
docker compose stop
```

### 16.5. Detener y eliminar contenedores conservando volúmenes

``` powershell
docker compose down
```

Los volúmenes nombrados se conservan.

### 16.6. Recrear únicamente OpenBao

``` powershell
docker compose up -d --force-recreate openbao
```

Después verifica el estado. Con Shamir, será necesario desbloquearlo si
el proceso se reinició.

### 16.7. Reiniciar SQL Server

``` powershell
docker compose restart sqlserver
```

------------------------------------------------------------------------

## 17. Respaldos y recuperación

### 17.1. SQL Server

-   Programa respaldos nativos de SQL Server (`BACKUP DATABASE`) y
    prueba su restauración.
-   Guarda respaldos fuera del volumen Docker y fuera del mismo host.
-   Cifra los respaldos y restringe el acceso.
-   Documenta RPO/RTO.
-   No consideres el volumen Docker como único respaldo.

### 17.2. OpenBao Raft

-   Configura snapshots de Raft mediante el procedimiento oficial de
    OpenBao.
-   Guarda los snapshots en almacenamiento externo protegido.
-   Protege por separado las claves Shamir y el token administrativo.
-   Prueba periódicamente la restauración en un entorno aislado.
-   Documenta la compatibilidad entre la versión del servidor y el
    procedimiento de restauración.

Un volumen persistente protege frente a la recreación normal del
contenedor, pero no sustituye una copia de seguridad.

### 17.3. No ejecutar para mantenimiento ordinario

``` powershell
docker compose down -v
```

Este comando elimina también los volúmenes administrados por Compose y
puede destruir la base de datos y los datos Raft. Úsalo únicamente en un
entorno desechable y después de confirmar explícitamente que no se
necesita conservar ningún dato.

------------------------------------------------------------------------

## 18. Errores conocidos y diagnóstico

### 18.1. `permission denied` al abrir `vault.db`

Causa documentada: volumen Raft montado en ruta/permisos incorrectos.

Acción:

1.  Confirmar `path = "/openbao/file"` en HCL.
2.  Confirmar volumen montado en `/openbao/file`.
3.  Confirmar que el comando sea solo `server`.
4.  Reparar el propietario del volumen siguiendo la sección 9.
5.  Recrear OpenBao y consultar logs.

### 18.2. `duplicate configuration found`

Causa: el entrypoint oficial ya agrega `-config=/openbao/config`; se
había añadido un segundo argumento.

Acción: dejar `command: ["server"]`.

### 18.3. `chown ... Read-only file system`

Causa: el directorio de configuración está montado como solo lectura.

Acción: conservar `:ro` y `SKIP_CHOWN: "1"`. Asegurarse de que los
archivos sean legibles por el usuario `openbao`.

### 18.4. `certificate signed by unknown authority`

Causa: el cliente no confía en el certificado autofirmado.

Para CLI dentro del contenedor:

``` powershell
docker exec -e BAO_CACERT=/openbao/tls/server-cert.pem hortigen-openbao bao status
```

Para Node ejecutado desde el host:

``` powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\docker\openbao\tls\server-cert.pem"
```

No desactives la validación TLS.

### 18.5. `Initialized false`

El servidor no ha sido inicializado. Solo si es una instalación nueva y
se ha confirmado que no existe un estado previo, ejecutar
`operator init`.

### 18.6. `Sealed true`

El servidor está sellado. Introduce el umbral de claves Shamir mediante
`bao operator unseal`. No ejecutes de nuevo `operator init`.

### 18.7. Transit responde `403`

Causas posibles:

-   Token incorrecto o expirado.
-   Política no cargada.
-   Política sin permiso `update` en la ruta exacta.
-   Nombre de clave distinto.
-   Token sin la política `hortigen-auth`.

Verifica la política y genera un token de servicio con privilegios
mínimos. No soluciones el error usando el token raíz en la API.

### 18.8. `docker compose config` muestra contraseñas

Es el comportamiento de resolución de variables de Compose: el comando
imprime la configuración final. No compartas esa salida. Usa:

``` powershell
docker compose config --quiet
docker compose config --services
```

### 18.9. SQL Server no queda `healthy`

Consultar:

``` powershell
docker logs --tail 100 hortigen-sqlserver
docker compose ps
```

Verifica `DB_SA_PASSWORD`, aceptación de licencia, disponibilidad del
puerto 1433 y política de contraseña de SQL Server.

------------------------------------------------------------------------

## 19. Checklist de despliegue

### Preparación del host

-   [ ] Docker Desktop instalado y activo.
-   [ ] Docker Compose v2 disponible.
-   [ ] Node.js 26.13.1 disponible.
-   [ ] Repositorio descargado y rama/versión identificada.
-   [ ] `.env` creado localmente.
-   [ ] `.gitignore` protege `.env`, `.secrets/` y la clave TLS.
-   [ ] Contraseñas administrativas y runtime son distintas.
-   [ ] No existen secretos comprometidos en commits o artefactos.

### SQL Server

-   [ ] Compose validado sin imprimir secretos.
-   [ ] SQL Server inicia y pasa healthcheck.
-   [ ] Volumen `hortigen_sql_data` presente.
-   [ ] Base `HORTIGEN` creada.
-   [ ] Migración inicial aplicada.
-   [ ] Usuario `hortigen_app` creado.
-   [ ] Usuario integrado en `hortigen_runtime`.
-   [ ] Conexión verificada con mínimo privilegio.

### OpenBao

-   [ ] Certificado y clave privada disponibles.
-   [ ] Clave privada fuera de Git.
-   [ ] HCL apunta a `/openbao/file`.
-   [ ] Compose usa `command: ["server"]`.
-   [ ] `SKIP_CHOWN=1` configurado.
-   [ ] Puerto 8200 publicado solo en loopback cuando aplica.
-   [ ] Volumen `hortigen_openbao_data` presente.
-   [ ] Logs confirman inicio sin error Raft.
-   [ ] `bao status` valida TLS y muestra `Initialized true`.
-   [ ] OpenBao desbloqueado (`Sealed false`).
-   [ ] Claves Shamir custodiadas de forma segura.
-   [ ] Transit habilitado.
-   [ ] Clave `hortigen-mfa` creada.
-   [ ] Política `hortigen-auth` cargada.
-   [ ] Token de servicio de mínimo privilegio creado y protegido.
-   [ ] Prueba de cifrado/descifrado realizada con datos ficticios.
-   [ ] Renovación/reemplazo del token documentado.

### API

-   [ ] Dependencias instaladas.
-   [ ] Typecheck, build y pruebas exitosos.
-   [ ] Certificado OpenBao confiable por Node.
-   [ ] Configuración OpenBao incorporada a `AppConfig`.
-   [ ] Adaptador inyectado desde el composition root.
-   [ ] Pruebas de integración Transit aprobadas.
-   [ ] Flujo MFA completo implementado antes de habilitar MFA en
    producción.

------------------------------------------------------------------------

## 20. Pendientes antes de producción

La infraestructura actual es una base de desarrollo/integración. Antes
de producción, completar al menos:

1.  Separar completamente las credenciales `sa` y `hortigen_app` en la
    configuración Compose y en la configuración de la API.
2.  Sustituir el certificado autofirmado por certificados emitidos por
    una CA confiable, con SAN correctos y ciclo de renovación.
3.  Definir arquitectura de OpenBao con redundancia real: varios nodos
    Raft o un backend soportado y operado adecuadamente.
4.  Configurar respaldos y restauraciones probadas para SQL Server y
    OpenBao.
5.  Diseñar custodia y recuperación de claves Shamir o Auto Unseal con
    KMS/HSM.
6.  Sustituir el token estático de servicio por un mecanismo de
    autenticación de máquina adecuado, por ejemplo AppRole, con
    renovación/rotación y almacenamiento seguro.
7.  Integrar OpenBao en `environment.ts` y composition root mediante
    `MfaSecretProtectorPort`.
8.  Implementar MFA TOTP/WebAuthn, recuperación, desafíos, auditoría y
    gestión de sesiones.
9.  Definir rotación de claves Transit y compatibilidad con ciphertexts
    históricos.
10. Añadir monitoreo, alertas, auditoría de OpenBao, límites de red y
    firewall.
11. Fijar versiones de imágenes por digest y establecer un proceso de
    actualización/rollback.
12. Ejecutar pruebas de seguridad, recuperación y carga en un entorno
    equivalente a producción.
13. No exponer la API como un sistema de autenticación completo mientras
    login, emisión JWT, MFA, sesiones y revocación sigan pendientes.

------------------------------------------------------------------------

## 21. Referencias oficiales

Las siguientes referencias se utilizaron para complementar los pasos
operativos. Se recomienda consultar la documentación de la misma versión
mayor/menor desplegada antes de actualizar imágenes o cambiar
configuraciones.

### OpenBao

-   [OpenBao --- documentación general](https://openbao.org/docs/)
-   [OpenBao 2.7.x --- almacenamiento
    Raft](https://openbao.org/docs/configuration/storage/raft/)
-   [OpenBao --- configuración del
    servidor](https://openbao.org/docs/configuration/)
-   [OpenBao ---
    inicialización](https://openbao.org/docs/commands/operator/init/)
-   [OpenBao ---
    desbloqueo](https://openbao.org/docs/commands/operator/unseal/)
-   [OpenBao --- conceptos
    Seal/Unseal](https://openbao.org/docs/concepts/seal/)
-   [OpenBao --- Transit Secrets
    Engine](https://openbao.org/docs/secrets/transit/)
-   [OpenBao --- políticas](https://openbao.org/docs/concepts/policies/)
-   [OpenBao --- comando policy
    write](https://openbao.org/docs/commands/policy/write/)
-   [OpenBao --- creación de
    tokens](https://openbao.org/docs/commands/token/create/)
-   [OpenBao --- Dockerfile
    oficial](https://github.com/openbao/openbao/blob/main/Dockerfile)
-   [OpenBao --- entrypoint Docker
    oficial](https://github.com/openbao/openbao/blob/main/.release/docker/docker-entrypoint.sh)

### Docker

-   [Docker Compose --- inicio
    rápido](https://docs.docker.com/compose/gettingstarted/)
-   [Docker Compose --- variables de interpolación y
    `.env`](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/)
-   [Docker Compose --- comando
    config](https://docs.docker.com/reference/cli/docker/compose/config/)
-   [Docker Compose --- orden de inicio y
    healthchecks](https://docs.docker.com/compose/how-tos/startup-order/)
-   [Docker ---
    volúmenes](https://docs.docker.com/engine/storage/volumes/)

### Microsoft SQL Server

-   [Microsoft Learn --- ejecutar SQL Server en
    Docker](https://learn.microsoft.com/sql/linux/quickstart-install-connect-docker)
-   [Microsoft Learn --- configurar contenedores SQL
    Server](https://learn.microsoft.com/sql/linux/sql-server-linux-docker-container-configure)
-   [Microsoft Learn --- desplegar contenedores SQL
    Server](https://learn.microsoft.com/sql/linux/sql-server-linux-docker-container-deployment)

### Node.js y seguridad

-   [Node.js 26 --- CLI y
    `NODE_EXTRA_CA_CERTS`](https://nodejs.org/api/cli.html#node_extra_ca_certsfile)
-   [OWASP --- Secrets Management Cheat
    Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
-   [OWASP --- Password Storage Cheat
    Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

------------------------------------------------------------------------

**HORTIGEN --- Desarrollo y Gestión de Software Multiplataforma**\
*Guía operativa de despliegue de infraestructura para HORTIGEN AUTH.*\
*Documento complementario al README principal del repositorio.*
