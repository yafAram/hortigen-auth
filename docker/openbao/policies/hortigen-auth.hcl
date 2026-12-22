
# ============================================================
# HORTIGEN AUTH - Política de servicio
# ============================================================
#
# Permisos mínimos necesarios para:
# - Cifrar secretos MFA.
# - Descifrar secretos MFA.
# - Renovar el token autenticado del propio servicio.
#
# No concede permisos administrativos.
# No permite crear, revocar ni renovar tokens de terceros.
# ============================================================
# Permite cifrar secretos MFA.
path "transit/encrypt/hortigen-mfa" {
  capabilities = ["update"]
}

# Permite descifrar secretos MFA.
path "transit/decrypt/hortigen-mfa" {
  capabilities = ["update"]
}

# Permite renovar el token de servicio autenticado.
path "auth/token/renew-self" {
  capabilities = ["update"]
}
