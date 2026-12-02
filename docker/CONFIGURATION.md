# HORTIGEN AUTH — README de configuración e integración de OpenBao

**Documento:** Guía técnica de instalación, configuración, seguridad y operación de OpenBao  
**Proyecto:** HORTIGEN AUTH  
**Infraestructura:** Docker Desktop + OpenBao 2.7.3 + SQL Server 2022  
**Entorno documentado:** Windows 10/11, PowerShell y Node.js  
**Motor criptográfico:** Transit Secrets Engine  
**Clave criptográfica:** `hortigen-mfa`  
**Política de aplicación:** `hortigen-auth`

---

# 1. Introducción

Este documento describe el procedimiento de instalación, configuración y validación de OpenBao como servicio criptográfico para el proyecto HORTIGEN AUTH.

El objetivo es utilizar OpenBao como un servicio centralizado de protección de información sensible, particularmente para los secretos asociados con la autenticación multifactor (MFA).

OpenBao permite que la aplicación delegue las operaciones criptográficas a un servicio especializado, evitando que la clave maestra de cifrado tenga que almacenarse en la base de datos o administrarse directamente desde el código de la API.

La implementación utiliza el motor **Transit Secrets Engine**, que permite cifrar y descifrar información mediante claves administradas por OpenBao.

## 1.1. Objetivos de la configuración

- Desplegar OpenBao mediante Docker.
- Configurar almacenamiento persistente mediante Raft.
- Habilitar comunicaciones HTTPS.
- Inicializar y desbloquear OpenBao.
- Habilitar el motor Transit.
- Crear una clave criptográfica exclusiva para HORTIGEN MFA.
- Definir una política de mínimo privilegio.
- Crear un token de servicio para la aplicación.
- Almacenar el token fuera del repositorio.
- Validar las operaciones reales de cifrado y descifrado.
- Comprobar que el token no tiene acceso administrativo.
- Preparar la integración con la arquitectura de la API Node.js.

## 1.2. Estado de implementación

| Componente | Estado |
|---|---|
| Contenedor OpenBao 2.7.3 | Configurado |
| Almacenamiento Raft | Configurado |
| Volumen persistente | Configurado |
| Certificado TLS | Configurado |
| Inicialización de OpenBao | Realizada |
| Desbloqueo Shamir | Realizado |
| Motor Transit | Habilitado |
| Clave `hortigen-mfa` | Creada |
| Política `hortigen-auth` | Creada y cargada |
| Token de servicio | Creado |
| Token almacenado localmente | Confirmado |
| Cifrado de prueba | Correcto |
| Descifrado de prueba | Correcto |
| Acceso administrativo del token | Denegado correctamente |
| Eliminación de copia temporal del token | Confirmada |
| Integración completa con el flujo MFA | Pendiente de completar y validar |

---

# 2. Arquitectura de OpenBao dentro de HORTIGEN AUTH

La infraestructura está diseñada para mantener separados los componentes de persistencia, autenticación y administración criptográfica.

```text
                    HORTIGEN AUTH
                          |
                          |
              +-----------+-----------+
              |                       |
              v                       v
       +-------------+         +-------------+
       |  API REST   |         | SQL SERVER  |
       |  Node.js    |         | 2022        |
       |  Fastify 5  |         |             |
       +------+------+         +------+------+
              |                       |
              |                       |
              |                       v
              |                +--------------+
              |                | Base HORTIGEN|
              |                |              |
              |                | identity     |
              |                | access       |
              |                | audit        |
              |                +--------------+
              |
              | HTTPS 8200
              | Token de servicio
              v
       +----------------------+
       |       OPENBAO        |
       |       2.7.3          |
       |                      |
       | Transit Engine       |
       |                      |
       | Key: hortigen-mfa    |
       |                      |
       | Storage: Raft        |
       +----------------------+
```

## 2.1. Responsabilidad de cada componente

**HORTIGEN AUTH API**

Es el componente responsable de ejecutar los procesos de negocio y autenticación.

La API no debe administrar directamente las claves maestras de cifrado.

**SQL Server**

Almacena los datos de identidad, credenciales, sesiones, métodos MFA y demás información de la plataforma.

Los secretos MFA deben almacenarse cifrados, nunca como texto plano.

**OpenBao**

Es responsable de ejecutar las operaciones criptográficas.

Administra las claves utilizadas por Transit y proporciona las operaciones de cifrado y descifrado a la API mediante HTTPS.

## 2.2. Flujo de protección de un secreto MFA

El flujo previsto es:

1. El usuario inicia el proceso de enrolamiento MFA.
2. La aplicación genera un secreto TOTP.
3. La API solicita a OpenBao cifrar el secreto.
4. OpenBao devuelve un ciphertext.
5. La API almacena el ciphertext en SQL Server.
6. Cuando se necesita validar el código MFA, la API recupera el ciphertext.
7. La API solicita a OpenBao descifrarlo.
8. OpenBao devuelve el secreto original codificado en Base64.
9. La API realiza la validación TOTP.
10. El secreto descifrado se mantiene únicamente durante el tiempo necesario para completar la operación.

**Importante:** Transit no almacena automáticamente el secreto de negocio enviado para cifrarlo. El ciphertext debe almacenarse en el sistema de persistencia de la aplicación.

---

# 3. Requisitos previos

Antes de iniciar la instalación se requiere:

- Windows 10/11 o Windows Server compatible.
- PowerShell.
- Docker Desktop.
- Docker Compose v2.
- Node.js 26.13.1.
- npm.
- Repositorio HORTIGEN AUTH.
- Conexión a Internet para descargar las imágenes.
- OpenSSL para generar certificados si todavía no existen.
- Un gestor seguro para custodiar las claves de inicialización y los tokens administrativos.

Verificar las versiones:

```powershell
docker --version
docker compose version
node --version
npm --version
```

Verificar que Docker está activo:

```powershell
docker info
```

---

# 4. Estructura de archivos

La siguiente estructura contiene los archivos relevantes para OpenBao:

```text
hortigen-auth/
│
├── docker-compose.yml
├── .env
├── .env.example
├── .gitignore
│
├── .secrets/
│   └── openbao-token
│
├── docker/
│   └── openbao/
│       │
│       ├── config/
│       │   └── openbao.hcl
│       │
│       ├── policies/
│       │   └── hortigen-auth.hcl
│       │
│       └── tls/
│           ├── server-cert.pem
│           └── server-key.pem
│
└── src/
    │
    ├── app/
    │   ├── config/
    │   │   └── environment.ts
    │   │
    │   └── composition-root/
    │
    └── modules/
        └── identity/
            │
            ├── application/
            │   └── ports/
            │       └── mfa-secret-protector.port.ts
            │
            └── infrastructure/
                └── cryptography/
                    └── openbao-transit-secret-protector.ts
```

## 4.1. Responsabilidad de los archivos

| Archivo | Responsabilidad |
|---|---|
| `docker-compose.yml` | Define los contenedores y recursos Docker |
| `openbao.hcl` | Configura el servidor OpenBao |
| `server-cert.pem` | Certificado público TLS |
| `server-key.pem` | Clave privada TLS |
| `hortigen-auth.hcl` | Política de permisos de la aplicación |
| `.secrets/openbao-token` | Token de servicio utilizado por la API |
| `mfa-secret-protector.port.ts` | Contrato de protección criptográfica |
| `openbao-transit-secret-protector.ts` | Adaptador de comunicación con Transit |
| `environment.ts` | Configuración de variables de entorno |
| `composition-root` | Construcción e inyección de dependencias |

**Seguridad:** nunca versionar `.env`, `.secrets/` ni `server-key.pem`.

---

# 5. Configuración de Docker Compose

## 5.1. Servicios utilizados

El entorno Docker del proyecto contempla:

| Servicio | Imagen | Contenedor | Puerto |
|---|---|---|---|
| SQL Server | `mcr.microsoft.com/mssql/server:2022-latest` | `hortigen-sqlserver` | 1433 |
| OpenBao | `openbao/openbao:2.7.3` | `hortigen-openbao` | 8200 |

La red Docker utilizada es:

```text
hortigen_internal
```

Los volúmenes persistentes son:

```text
hortigen_sql_data
hortigen_openbao_data
```

## 5.2. Configuración del servicio OpenBao

Dentro de `docker-compose.yml`, el servicio OpenBao utiliza la siguiente configuración:

```yaml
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

### Consideraciones importantes

1. Se utiliza la imagen OpenBao 2.7.3.
2. El comando del contenedor es únicamente `server`.
3. El entrypoint de la imagen oficial administra el argumento de configuración.
4. El almacenamiento Raft utiliza `/openbao/file`.
5. El volumen persistente se monta en esa misma ruta.
6. Los archivos de configuración y certificados se montan como solo lectura.
7. `SKIP_CHOWN=1` evita el intento de modificar el propietario de directorios montados como solo lectura.
8. El puerto 8200 se publica únicamente en el loopback del host.
9. Se habilita `no-new-privileges`.

No agregar nuevamente un argumento `-config` al comando del contenedor sin revisar primero el entrypoint de la imagen.

## 5.3. Configuración HCL

Archivo:

```text
docker/openbao/config/openbao.hcl
```

Contenido:

```hcl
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

### Descripción de las propiedades

| Propiedad | Función |
|---|---|
| `ui` | Habilita la interfaz web |
| `disable_mlock` | Configuración de bloqueo de memoria |
| `api_addr` | Dirección anunciada para la API |
| `cluster_addr` | Dirección de comunicación entre nodos |
| `storage "raft"` | Configura el almacenamiento integrado |
| `path` | Directorio donde se almacenan los datos |
| `node_id` | Identificador del nodo |
| `listener "tcp"` | Configura el servidor TCP |
| `tls_cert_file` | Certificado TLS |
| `tls_key_file` | Clave privada TLS |

La instalación actual utiliza un solo nodo Raft. La persistencia no equivale a alta disponibilidad.

---

# 6. Certificados TLS

## 6.1. Archivos utilizados

```text
docker/openbao/tls/server-cert.pem
docker/openbao/tls/server-key.pem
```

El certificado configurado contiene los siguientes nombres alternativos:

```text
DNS:openbao
DNS:localhost
IP:127.0.0.1
```

Esto permite validar el certificado cuando se utilizan las direcciones correspondientes.

## 6.2. Generación del certificado en una instalación nueva

Si los archivos todavía no existen, se puede generar un certificado autofirmado de desarrollo con OpenSSL.

Crear el directorio:

```powershell
New-Item -ItemType Directory -Force "docker\openbao\tls"
```

Generar el certificado:

```powershell
openssl req -x509 -newkey rsa:3072 -sha256 -days 365 -nodes `
  -keyout docker/openbao/tls/server-key.pem `
  -out docker/openbao/tls/server-cert.pem `
  -subj "/CN=localhost" `
  -addext "subjectAltName=DNS:openbao,DNS:localhost,IP:127.0.0.1"
```

El comando anterior es un procedimiento reproducible para una instalación nueva; no debe ejecutarse sobre una clave privada existente sin haber planificado su reemplazo.

La clave privada debe mantenerse protegida y fuera de Git.

## 6.3. Configurar confianza TLS en Node.js

Cuando la API se ejecuta directamente desde Windows, Node.js debe confiar en el certificado utilizado por OpenBao.

Desde la raíz del proyecto:

```powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\docker\openbao\tls\server-cert.pem"
```

Esta variable debe estar configurada antes de iniciar Node.js.

No utilizar:

```text
NODE_TLS_REJECT_UNAUTHORIZED=0
```

Tampoco utilizar:

```text
rejectUnauthorized: false
```

Ni desactivar la validación de certificados con opciones equivalentes a `curl -k`.

## 6.4. Direcciones de conexión

Cuando la API se ejecuta desde Windows:

```text
https://localhost:8200
```

Cuando la API se ejecute dentro de la misma red Docker:

```text
https://openbao:8200
```

Dentro de un contenedor, `localhost` representa al propio contenedor, no al servicio OpenBao.

---

# 7. Inicio de OpenBao

Antes de iniciar, validar la configuración:

```powershell
docker compose config --quiet
```

Consultar los servicios:

```powershell
docker compose config --services
```

Iniciar OpenBao:

```powershell
docker compose pull openbao
docker compose up -d openbao
```

Consultar el estado:

```powershell
docker compose ps
```

Consultar registros:

```powershell
docker logs --tail 80 hortigen-openbao
```

El resultado esperado debe indicar que el servidor OpenBao inició correctamente y está utilizando almacenamiento Raft.

Para las consultas administrativas dentro del contenedor, utilizar el certificado:

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao status
```

---

# 8. Almacenamiento Raft y corrección de permisos

Durante la configuración inicial se presentó un problema de permisos al intentar crear el archivo de almacenamiento Raft.

El error observado fue:

```text
error initializing storage of type raft:
failed to create fsm:
failed to open bolt file:
open /openbao/data/vault.db: permission denied
```

También se observaron errores relacionados con `chown` sobre directorios montados como solo lectura y advertencias de configuración duplicada.

## 8.1. Causas identificadas

- La ruta inicial de almacenamiento no correspondía a la ruta preparada por la imagen.
- El volumen conservaba permisos incorrectos.
- El entrypoint ya incorporaba el argumento de configuración.
- El directorio de configuración estaba montado como solo lectura.

## 8.2. Correcciones realizadas

Se establecieron las siguientes decisiones:

- Cambiar la ruta Raft a `/openbao/file`.
- Montar el volumen persistente en `/openbao/file`.
- Utilizar únicamente `server` como comando.
- Configurar `SKIP_CHOWN=1`.
- Reparar el propietario del volumen persistente para el usuario `openbao`.

## 8.3. Recomendación ante futuros errores

Primero detener el servicio:

```powershell
docker compose stop openbao
```

Consultar los montajes:

```powershell
docker inspect hortigen-openbao --format '{{range .Mounts}}{{println .Name .Destination}}{{end}}'
```

Identificar el volumen real antes de realizar cualquier reparación.

No eliminar el volumen para resolver problemas de permisos. La reparación debe conservar los datos Raft.

---

# 9. Inicialización y desbloqueo

## 9.1. Comprobar el estado antes de inicializar

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao status
```

Una instalación nueva puede mostrar:

```text
Initialized    false
Sealed         true
```

Si aparece:

```text
Initialized    true
```

No ejecutar nuevamente `operator init`.

## 9.2. Inicialización inicial

Este comando se ejecuta únicamente cuando se confirma que OpenBao todavía no está inicializado:

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao operator init -key-shares=5 -key-threshold=3
```

La configuración utiliza:

| Parámetro | Valor |
|---|---:|
| Fragmentos de desbloqueo | 5 |
| Fragmentos requeridos | 3 |

La inicialización genera cinco fragmentos de clave y un token raíz inicial.

Estos valores son credenciales críticas.

Deben custodiarse de forma segura y distribuida. No se deben incluir en el repositorio, archivos de configuración de la aplicación, logs ni conversaciones.

El token raíz debe reservarse para operaciones administrativas.

## 9.3. Desbloqueo

El desbloqueo se realiza proporcionando tres fragmentos diferentes.

Ejecutar:

```powershell
docker exec -it `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao operator unseal
```

Repetir el procedimiento hasta alcanzar el umbral de tres fragmentos.

Introducir cada clave cuando el CLI la solicite.

No pasar las claves como argumentos visibles del comando.

## 9.4. Verificación

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao status
```

Resultado esperado:

```text
Initialized    true
Sealed         false
Total Shares   5
Threshold      3
Version        2.7.3
Storage Type   raft
```

## 9.5. Reinicios

Con la configuración Shamir actual, OpenBao requiere volver a desbloquearse después de un reinicio del servidor.

Este procedimiento debe considerarse parte de la operación normal de la infraestructura.

No almacenar los tres fragmentos juntos en el mismo servidor.

---

# 10. Habilitación del motor Transit

Transit es el motor criptográfico que utilizará HORTIGEN AUTH.

Permite realizar operaciones de cifrado y descifrado sin entregar a la aplicación el material criptográfico de la clave maestra.

## 10.1. Autenticación administrativa

La habilitación del motor requiere una identidad administrativa.

En el procedimiento inicial se utiliza el token raíz:

```powershell
docker exec -it `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao login
```

Introducir el token raíz cuando el CLI lo solicite.

No colocar el token raíz dentro del archivo de configuración de la API.

## 10.2. Comprobar motores habilitados

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao secrets list
```

Si Transit todavía no aparece, habilitarlo:

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao secrets enable transit
```

Si ya aparece como `transit/`, no repetir la habilitación.

**Estado alcanzado:** el motor Transit quedó habilitado. Durante la configuración se confirmó que la ruta `transit/` ya estaba en uso.

---

# 11. Creación de la clave criptográfica MFA

## 11.1. Nombre de la clave

Se estableció el siguiente nombre:

```text
hortigen-mfa
```

La clave se utilizará exclusivamente para proteger secretos asociados con el mecanismo MFA de HORTIGEN AUTH.

## 11.2. Creación

Solo si la clave no existe:

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao write transit/keys/hortigen-mfa `
  type=aes256-gcm96 `
  exportable=false `
  allow_plaintext_backup=false
```

No repetir la creación sobre una instalación que ya tenga la clave.

## 11.3. Consultar la configuración

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao read transit/keys/hortigen-mfa
```

Configuración confirmada durante esta implementación:

| Propiedad | Valor |
|---|---|
| Nombre | `hortigen-mfa` |
| Tipo | `aes256-gcm96` |
| Última versión | `1` |
| Exportable | `false` |
| Respaldo en texto plano | `false` |
| Cifrado | Soportado |
| Descifrado | Soportado |

## 11.4. Consideraciones sobre la clave

La opción `exportable=false` evita la exportación del material de la clave mediante las operaciones de exportación de Transit.

La opción `allow_plaintext_backup=false` impide habilitar respaldos de la clave en texto plano.

No eliminar ni recrear la clave si existen datos cifrados con ella.

La rotación debe realizarse mediante el mecanismo de versiones de Transit, conservando la capacidad de descifrar los datos históricos.

---

# 12. Política de mínimo privilegio

La aplicación no debe utilizar el token raíz para realizar operaciones criptográficas.

Por ello, se creó una política exclusiva para HORTIGEN AUTH.

## 12.1. Archivo de política

Ubicación:

```text
docker/openbao/policies/hortigen-auth.hcl
```

Contenido:

```hcl
# Permite cifrar secretos MFA.
path "transit/encrypt/hortigen-mfa" {
  capabilities = ["update"]
}

# Permite descifrar secretos MFA.
path "transit/decrypt/hortigen-mfa" {
  capabilities = ["update"]
}
```

## 12.2. Explicación de permisos

La política concede exclusivamente:

| Ruta | Permiso | Función |
|---|---|---|
| `transit/encrypt/hortigen-mfa` | `update` | Cifrar secretos |
| `transit/decrypt/hortigen-mfa` | `update` | Descifrar secretos |

No concede permisos para:

- Crear motores.
- Eliminar motores.
- Crear claves.
- Eliminar claves.
- Modificar políticas.
- Consultar configuraciones administrativas.
- Administrar usuarios o tokens.

La administración de claves permanece separada de la operación diaria de la aplicación.

## 12.3. Copiar la política al contenedor

Desde la raíz del repositorio:

```powershell
docker cp `
  .\docker\openbao\policies\hortigen-auth.hcl `
  hortigen-openbao:/tmp/hortigen-auth.hcl
```

## 12.4. Registrar la política

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao policy write hortigen-auth /tmp/hortigen-auth.hcl
```

## 12.5. Verificar la política

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao policy read hortigen-auth
```

El resultado debe mostrar las dos rutas con el permiso `update`.

**Estado alcanzado:** la política `hortigen-auth` quedó registrada y su contenido fue verificado.

---

# 13. Creación del token de servicio

## 13.1. Objetivo

El token de servicio es la credencial que permitirá a la API HORTIGEN AUTH autenticarse ante OpenBao.

Este token no debe tener privilegios administrativos.

Se crea asociado a la política:

```text
hortigen-auth
```

## 13.2. Crear el directorio local

Desde la raíz del proyecto:

```powershell
New-Item -ItemType Directory -Force -Path ".secrets" | Out-Null
```

## 13.3. Crear el token

Con una sesión administrativa previamente autenticada, ejecutar:

```powershell
$token = docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao token create `
  -field=token `
  -policy=hortigen-auth `
  -no-default-policy `
  -ttl=720h `
  -renewable=true

if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($token)) {
    $token = $null
    throw "No fue posible generar el token de servicio."
}

Set-Content `
  -Path ".secrets\openbao-token" `
  -Value $token.Trim() `
  -NoNewline `
  -Encoding ascii

$token = $null

Write-Host "Token de servicio guardado correctamente."
```

**Importante:** este comando corresponde al procedimiento que se ejecutó durante la configuración. No se utilizó `-orphan` ni se configuró un token periódico.

## 13.4. Características del token creado

| Propiedad | Valor |
|---|---|
| Política asociada | `hortigen-auth` |
| Política `default` | Excluida |
| TTL inicial | `720h` |
| Equivalencia | 30 días |
| Renovable | `true` |
| Almacenamiento local | `.secrets/openbao-token` |

El token es renovable, pero la API todavía necesita un mecanismo operativo para administrar su renovación o reemplazo.

No asumir que la renovación automática ya está implementada.

## 13.5. Proteger el token mediante Git

El archivo debe estar ignorado por Git.

En `.gitignore` debe existir:

```gitignore
.env
.env.*
!.env.example

.secrets/

docker/openbao/tls/server-key.pem

node_modules/
dist/
coverage/
```

Verificar:

```powershell
Test-Path ".secrets\openbao-token"
```

Comprobar que el archivo tiene contenido sin mostrarlo:

```powershell
(Get-Item ".secrets\openbao-token").Length -gt 0
```

Comprobar que Git lo ignora:

```powershell
git check-ignore .secrets/openbao-token
```

Durante esta implementación se verificó que:

- El archivo existe.
- El archivo contiene datos.
- Git reconoce la regla de exclusión.

**Nunca ejecutar `Get-Content .secrets\openbao-token` para mostrar su contenido en una captura o registro.**

---

# 14. Pruebas de funcionamiento de Transit

Esta sección documenta las pruebas reales realizadas con el token de servicio.

El objetivo fue comprobar que el token puede cifrar y descifrar, pero no administrar OpenBao.

## 14.1. Preparación de la prueba

Se utilizó el siguiente texto ficticio:

```text
HORTIGEN_OPENBAO_TEST_OK
```

No se utilizó ningún secreto TOTP real.

Se leyó el token desde el archivo local:

```powershell
$serviceToken = (Get-Content ".secrets\openbao-token" -Raw).Trim()
```

## 14.2. Codificación Base64

Transit requiere enviar el texto plano codificado en Base64.

```powershell
$plainText = "HORTIGEN_OPENBAO_TEST_OK"

$encoded = [Convert]::ToBase64String(
    [Text.Encoding]::UTF8.GetBytes($plainText)
)
```

## 14.3. Prueba de cifrado

```powershell
$cipherText = docker exec `
    -e "BAO_TOKEN=$serviceToken" `
    -e BAO_CACERT=/openbao/tls/server-cert.pem `
    hortigen-openbao `
    bao write -field=ciphertext transit/encrypt/hortigen-mfa "plaintext=$encoded"
```

Comprobar el resultado:

```powershell
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($cipherText)) {
    throw "Falló el cifrado con OpenBao."
}
```

El resultado debe ser un ciphertext generado por Transit.

Su formato es semejante a:

```text
vault:v1:...
```

El valor real no debe sustituirse por un ejemplo ficticio.

## 14.4. Prueba de descifrado

```powershell
$recoveredEncoded = docker exec `
    -e "BAO_TOKEN=$serviceToken" `
    -e BAO_CACERT=/openbao/tls/server-cert.pem `
    hortigen-openbao `
    bao write -field=plaintext transit/decrypt/hortigen-mfa "ciphertext=$cipherText"
```

Comprobar que la operación terminó correctamente:

```powershell
if ($LASTEXITCODE -ne 0) {
    throw "Falló el descifrado con OpenBao."
}
```

Decodificar el resultado:

```powershell
$recovered = [Text.Encoding]::UTF8.GetString(
    [Convert]::FromBase64String(($recoveredEncoded -join "").Trim())
)
```

Comparar el resultado:

```powershell
if ($recovered -ceq $plainText) {
    Write-Host "CORRECTO: cifrado y descifrado funcionan." -ForegroundColor Green
} else {
    throw "ERROR: el texto recuperado no coincide."
}
```

Liberar la variable del token:

```powershell
$serviceToken = $null
```

### Resultado real

```text
CORRECTO: cifrado y descifrado funcionan.
```

**Conclusión:** el token de servicio pudo ejecutar las operaciones de cifrado y descifrado utilizando la clave `hortigen-mfa`.

---

# 15. Prueba de aislamiento y permisos administrativos

Además de comprobar las operaciones permitidas, se verificó que el token no pudiera acceder a recursos administrativos.

## 15.1. Prueba con `bao token capabilities`

Se intentó consultar las capacidades del token:

```powershell
$serviceToken = (Get-Content ".secrets\openbao-token" -Raw).Trim()

docker exec `
  -e "BAO_TOKEN=$serviceToken" `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao token capabilities transit/encrypt/hortigen-mfa
```

La consulta devolvió:

```text
Code: 403
permission denied
```

El mismo resultado apareció al consultar la ruta de descifrado y la ruta administrativa.

### Interpretación

El comando `bao token capabilities` consulta el endpoint `sys/capabilities-self`.

La política de HORTIGEN AUTH no concede acceso a ese endpoint.

Por lo tanto, el error 403 de esta consulta no demuestra que Transit esté fallando.

Tampoco es necesario ampliar la política de la aplicación para conceder permisos de diagnóstico.

## 15.2. Prueba directa contra recursos administrativos

Se ejecutó:

```powershell
$serviceToken = (Get-Content ".secrets\openbao-token" -Raw).Trim()

docker exec `
  -e "BAO_TOKEN=$serviceToken" `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao read sys/mounts

$serviceToken = $null
```

Resultado real:

```text
Error reading sys/mounts

Code: 403

permission denied
```

### Conclusión

El token no tiene acceso a la configuración administrativa de motores de OpenBao.

La prueba confirma que el acceso a `sys/mounts` fue rechazado.

No se debe interpretar el 403 de `bao token capabilities` como un fallo de cifrado: ambas pruebas consultan rutas diferentes.

---

# 16. Limpieza de la copia temporal del token

Durante las pruebas se copió temporalmente el token al contenedor:

```text
/tmp/hortigen-service-token
```

Esto se hizo para intentar ejecutar pruebas mediante un script de shell dentro del contenedor.

Los intentos iniciales presentaron errores de interpretación de comandos y permisos al eliminar el archivo.

Finalmente, se eliminó correctamente utilizando el usuario root del contenedor:

```powershell
docker exec --user 0 hortigen-openbao rm -f /tmp/hortigen-service-token
```

Se comprobó la eliminación:

```powershell
docker exec --user 0 hortigen-openbao sh -c "test ! -e /tmp/hortigen-service-token && echo 'COPIA TEMPORAL ELIMINADA'"
```

Resultado real:

```text
COPIA TEMPORAL ELIMINADA
```

**Estado:** la copia temporal del token fue eliminada.

El archivo local `.secrets/openbao-token` se conserva porque es el archivo que utilizará la integración de la aplicación.

---

# 17. Integración de OpenBao con HORTIGEN AUTH

La infraestructura criptográfica está preparada, pero la integración debe respetar la arquitectura modular del proyecto.

## 17.1. Arquitectura hexagonal y SOLID

La API debe depender de una abstracción, no directamente del SDK o de la implementación de OpenBao.

El contrato de aplicación es:

Archivo:

```text
src/modules/identity/application/ports/mfa-secret-protector.port.ts
```

Contrato:

```typescript
export interface MfaSecretProtectorPort {
  protect(plaintext: string): Promise<string>;
  unprotect(ciphertext: string): Promise<string>;
}
```

### Responsabilidades

| Elemento | Responsabilidad |
|---|---|
| `MfaSecretProtectorPort` | Define el contrato de protección |
| `OpenBaoTransitSecretProtector` | Implementa la comunicación con Transit |
| `environment.ts` | Valida la configuración |
| `composition-root` | Construye e inyecta el adaptador |
| Casos de uso MFA | Utilizan el contrato sin conocer OpenBao |

## 17.2. Adaptador de infraestructura

Archivo:

```text
src/modules/identity/infrastructure/cryptography/openbao-transit-secret-protector.ts
```

Este adaptador es responsable de:

1. Leer el token desde un archivo protegido.
2. Conectarse mediante HTTPS.
3. Validar la configuración del servidor.
4. Codificar el texto plano en Base64.
5. Enviar la operación de cifrado.
6. Recuperar el ciphertext.
7. Enviar la operación de descifrado cuando corresponda.
8. Decodificar el resultado.
9. Manejar errores sin filtrar secretos.

El adaptador no debe registrar el token, el secreto MFA ni el contenido descifrado.

## 17.3. Variables de configuración previstas

La integración utiliza la siguiente configuración:

```dotenv
OPENBAO_ENABLED=true
OPENBAO_ADDRESS=https://localhost:8200
OPENBAO_TOKEN_FILE=.secrets/openbao-token
OPENBAO_KEY_NAME=hortigen-mfa
OPENBAO_TIMEOUT_MS=5000
```

Descripción:

| Variable | Función |
|---|---|
| `OPENBAO_ENABLED` | Activa o desactiva el adaptador |
| `OPENBAO_ADDRESS` | Dirección HTTPS del servidor |
| `OPENBAO_TOKEN_FILE` | Ubicación del token de servicio |
| `OPENBAO_KEY_NAME` | Nombre de la clave Transit |
| `OPENBAO_TIMEOUT_MS` | Tiempo máximo de espera |

Estos valores describen la configuración prevista para la integración. Deben comprobarse en `environment.ts` y en el `.env` local antes de iniciar la API.

No colocar el contenido del token directamente en `.env`.

## 17.4. Composición de dependencias

El flujo de dependencias debe ser:

```text
create-app
    |
    v
composition-root
    |
    v
create-identity-http-dependencies
    |
    v
MfaSecretProtectorPort
    |
    v
OpenBaoTransitSecretProtector
    |
    v
OpenBao Transit API
```

Los casos de uso deben depender de `MfaSecretProtectorPort`, no de `OpenBaoTransitSecretProtector`.

Esto permite sustituir OpenBao por otra implementación en el futuro sin modificar la lógica de negocio.

## 17.5. Relación con la base de datos

El flujo de persistencia previsto es:

```text
Secreto TOTP original
        |
        v
MfaSecretProtectorPort.protect()
        |
        v
OpenBao Transit
        |
        v
Ciphertext
        |
        v
SQL Server
        |
        v
identity.MfaMethods
```

Para la verificación:

```text
SQL Server
    |
    v
Ciphertext
    |
    v
MfaSecretProtectorPort.unprotect()
    |
    v
OpenBao Transit
    |
    v
Secreto TOTP original
    |
    v
Validación TOTP
```

El secreto original no debe persistirse en texto plano.

---

# 18. Operación diaria

## 18.1. Iniciar servicios

```powershell
docker compose up -d
```

## 18.2. Consultar estado

```powershell
docker compose ps
```

## 18.3. Consultar registros

```powershell
docker logs --tail 100 hortigen-openbao
```

## 18.4. Consultar estado de OpenBao

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao status
```

## 18.5. Detener servicios

```powershell
docker compose stop
```

## 18.6. Detener y eliminar contenedores conservando volúmenes

```powershell
docker compose down
```

Los volúmenes nombrados permanecen.

## 18.7. Reiniciar OpenBao

```powershell
docker compose restart openbao
```

Después de un reinicio, consultar el estado y desbloquear OpenBao si aparece `Sealed true`.

**No utilizar `docker compose down -v` como procedimiento habitual.** Ese comando puede eliminar los volúmenes persistentes y destruir los datos de OpenBao y SQL Server.

---

# 19. Seguridad y buenas prácticas

## 19.1. Gestión de tokens

- El token raíz se reserva para administración.
- La API utiliza exclusivamente el token de servicio.
- El token de servicio tiene la política `hortigen-auth`.
- La política `default` está excluida.
- El token no debe aparecer en logs.
- El token no debe estar dentro del repositorio.
- El token debe renovarse o reemplazarse antes de expirar.

## 19.2. Gestión de claves

- Mantener `exportable=false`.
- Mantener `allow_plaintext_backup=false`.
- No eliminar claves que protejan ciphertexts existentes.
- Diseñar la rotación de versiones.
- Conservar la posibilidad de descifrar datos históricos.

## 19.3. TLS

- Mantener HTTPS.
- Validar certificados.
- Utilizar certificados confiables en producción.
- Proteger la clave privada.
- No desactivar la verificación TLS.

## 19.4. Persistencia

- Mantener el volumen Raft.
- Realizar snapshots.
- Proteger los respaldos.
- Probar procedimientos de recuperación.
- Mantener separados los respaldos y las claves de desbloqueo.

## 19.5. Auditoría

Se debe habilitar y operar un dispositivo de auditoría de OpenBao antes de utilizarlo en producción.

Los eventos de auditoría deben almacenarse en un destino protegido y supervisado.

No registrar secretos en los logs de la API ni en los registros de diagnóstico.

---

# 20. Respaldos y recuperación

La persistencia mediante Raft permite conservar el estado de OpenBao cuando se recrea el contenedor, pero no reemplaza un respaldo.

Se debe implementar un procedimiento de snapshots Raft.

El respaldo debe almacenarse fuera del volumen original y protegerse con controles de acceso y cifrado.

También deben custodiarse de manera independiente:

- Fragmentos Shamir.
- Token administrativo.
- Certificados y claves privadas.
- Política de recuperación.
- Procedimientos de restauración.

La recuperación debe probarse en un entorno aislado.

No se debe considerar completado un respaldo hasta comprobar que puede restaurarse correctamente.

---

# 21. Errores conocidos y soluciones

## 21.1. Error de permisos Raft

Mensaje:

```text
permission denied
```

Revisar:

- Ruta `/openbao/file`.
- Volumen persistente.
- Propietario del directorio.
- Permisos del usuario `openbao`.

No borrar el volumen como primera solución.

## 21.2. Error de certificado

Mensaje:

```text
certificate signed by unknown authority
```

Para el CLI dentro del contenedor:

```powershell
docker exec `
  -e BAO_CACERT=/openbao/tls/server-cert.pem `
  hortigen-openbao `
  bao status
```

Para Node.js desde Windows:

```powershell
$env:NODE_EXTRA_CA_CERTS = "$PWD\docker\openbao\tls\server-cert.pem"
```

## 21.3. Error 403 al utilizar Transit

Revisar:

- Que el token sea el correcto.
- Que no haya expirado.
- Que la política esté cargada.
- Que la política incluya la ruta exacta.
- Que el nombre de la clave coincida.

No resolver un error de permisos utilizando el token raíz desde la API.

## 21.4. Error 403 al consultar `sys/capabilities-self`

El comando:

```powershell
bao token capabilities
```

requiere acceso a la ruta de diagnóstico `sys/capabilities-self`.

La política actual no concede ese acceso.

Por ello, el resultado 403 es compatible con la política de mínimo privilegio utilizada.

No ampliar la política únicamente para que esta consulta funcione.

## 21.5. Error 403 al consultar `sys/mounts`

Este resultado es esperado con el token de servicio:

```text
permission denied
```

La política no concede acceso administrativo a los motores.

No debe modificarse.

## 21.6. Error al eliminar una copia temporal

Si aparece:

```text
Operation not permitted
```

y se confirma que se trata de un archivo temporal de prueba dentro del contenedor, se puede eliminar mediante:

```powershell
docker exec --user 0 hortigen-openbao rm -f /tmp/hortigen-service-token
```

Verificar:

```powershell
docker exec --user 0 hortigen-openbao sh -c "test ! -e /tmp/hortigen-service-token && echo 'COPIA TEMPORAL ELIMINADA'"
```

No utilizar este procedimiento para eliminar archivos de datos Raft.

---

# 22. Checklist de configuración

## Infraestructura

- [ ] Docker Desktop instalado.
- [ ] Docker Compose disponible.
- [ ] Imagen OpenBao 2.7.3 descargada.
- [ ] Contenedor OpenBao iniciado.
- [ ] Red Docker creada.
- [ ] Volumen persistente creado.
- [ ] Configuración Raft validada.
- [ ] Puerto 8200 restringido al loopback del host.

## Seguridad TLS

- [ ] Certificado TLS generado.
- [ ] SAN correctos.
- [ ] Clave privada protegida.
- [ ] Certificado confiable desde el cliente.
- [ ] Verificación TLS habilitada.

## Inicialización

- [ ] OpenBao inicializado.
- [ ] Cinco fragmentos Shamir custodiados.
- [ ] Umbral de tres fragmentos configurado.
- [ ] Token raíz custodiado.
- [ ] OpenBao desbloqueado.

## Transit

- [ ] Motor Transit habilitado.
- [ ] Clave `hortigen-mfa` creada.
- [ ] Tipo `aes256-gcm96`.
- [ ] `exportable=false`.
- [ ] `allow_plaintext_backup=false`.
- [ ] Configuración de clave verificada.

## Política y token

- [ ] Política `hortigen-auth.hcl` creada.
- [ ] Política cargada.
- [ ] Política verificada.
- [ ] Token de servicio generado.
- [ ] Política `default` excluida.
- [ ] TTL de 720 horas.
- [ ] Token renovable.
- [ ] Token guardado en `.secrets/openbao-token`.
- [ ] Archivo ignorado por Git.

## Pruebas

- [ ] Cifrado correcto.
- [ ] Descifrado correcto.
- [ ] Texto recuperado coincide con el original.
- [ ] Consulta administrativa `sys/mounts` denegada.
- [ ] Error de diagnóstico `sys/capabilities-self` interpretado correctamente.
- [ ] Copia temporal del token eliminada.

## Integración de aplicación

- [ ] Configuración OpenBao validada en `environment.ts`.
- [ ] Adaptador inyectado desde el composition root.
- [ ] Token leído desde archivo seguro.
- [ ] Pruebas unitarias del adaptador.
- [ ] Pruebas de integración reales.
- [ ] Flujo de enrolamiento MFA.
- [ ] Flujo de verificación MFA.
- [ ] Manejo de errores y auditoría.
- [ ] Renovación o rotación del token de servicio.

---

# 23. Pendientes antes de producción

La configuración de OpenBao y Transit está realizada para el entorno documentado. Sin embargo, todavía deben completarse los siguientes puntos para considerar el proceso listo para producción:

1. Completar y validar la inyección del adaptador OpenBao en el composition root.
2. Confirmar las variables OpenBao en la configuración real de la API.
3. Incorporar pruebas automatizadas del adaptador.
4. Implementar enrolamiento TOTP.
5. Implementar validación TOTP.
6. Implementar protección contra reutilización de códigos.
7. Implementar códigos de recuperación de un solo uso.
8. Implementar auditoría de operaciones MFA.
9. Implementar renovación y rotación del token de servicio.
10. Evaluar autenticación de máquina mediante AppRole u otro mecanismo apropiado.
11. Habilitar auditoría de OpenBao.
12. Configurar snapshots y restauración de Raft.
13. Sustituir el certificado autofirmado por uno emitido por una CA confiable.
14. Diseñar alta disponibilidad real.
15. Definir un procedimiento de rotación de claves Transit.
16. Realizar pruebas de seguridad y recuperación.

La API no debe considerarse un sistema de autenticación completo hasta que estén implementados y probados los procesos de login, MFA, emisión de tokens, sesiones y revocación.

---

# 24. Referencias oficiales

## OpenBao

- Documentación oficial: https://openbao.org/docs/
- Arquitectura: https://openbao.org/docs/internals/architecture/
- Configuración del servidor: https://openbao.org/docs/configuration/
- Almacenamiento Raft: https://openbao.org/docs/configuration/storage/raft/
- Inicialización: https://openbao.org/docs/commands/operator/init/
- Desbloqueo: https://openbao.org/docs/commands/operator/unseal/
- Seal y Unseal: https://openbao.org/docs/concepts/seal/
- Transit Secrets Engine: https://openbao.org/docs/secrets/transit/
- API de Transit: https://openbao.org/docs/api/secret/transit/
- Políticas: https://openbao.org/docs/concepts/policies/
- Escritura de políticas: https://openbao.org/docs/commands/policy/write/
- Creación de tokens: https://openbao.org/docs/commands/token/create/

## Docker

- Docker Compose: https://docs.docker.com/compose/
- Variables de entorno: https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/
- Comando Compose config: https://docs.docker.com/reference/cli/docker/compose/config/
- Volúmenes: https://docs.docker.com/engine/storage/volumes/

## Node.js

- Node.js CLI: https://nodejs.org/api/cli.html
- `NODE_EXTRA_CA_CERTS`: https://nodejs.org/api/cli.html#node_extra_ca_certsfile

## Seguridad

- OWASP Secrets Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

---

# 25. Conclusión

OpenBao quedó configurado como servicio criptográfico independiente para HORTIGEN AUTH.

La infraestructura dispone de almacenamiento persistente Raft, comunicaciones HTTPS, un motor Transit habilitado y una clave exclusiva para la protección de secretos MFA.

Se creó una política de mínimo privilegio y un token de servicio independiente del token administrativo.

Las pruebas realizadas confirmaron que el token puede cifrar y descifrar información utilizando `hortigen-mfa`, mientras que el acceso a `sys/mounts` es rechazado.

La copia temporal del token utilizada durante las pruebas fue eliminada y el token de servicio permanece almacenado localmente en `.secrets/openbao-token`, excluido del repositorio.

El siguiente paso del proyecto es completar la integración de este servicio con la API mediante `MfaSecretProtectorPort`, respetando la arquitectura hexagonal, los principios SOLID y las reglas de seguridad de HORTIGEN AUTH.

**Fin del documento.**

*HORTIGEN — Desarrollo y Gestión de Software Multiplataforma*  
*Documento técnico de infraestructura y protección criptográfica.*
