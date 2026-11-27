# Datos iniciales

Los catálogos de roles y permisos se agregarán mediante scripts idempotentes y versionados.

La creación de `ROOT_ADMIN` no debe realizarse mediante un seed con contraseña fija. Se implementará un comando de bootstrap controlado que solicite o reciba un secreto mediante un canal seguro, fuerce MFA y registre el evento de inicialización.
