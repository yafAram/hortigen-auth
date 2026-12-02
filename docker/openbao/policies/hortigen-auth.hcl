
# Permite cifrar secretos MFA.
path "transit/encrypt/hortigen-mfa" {
  capabilities = ["update"]
}

# Permite descifrar secretos MFA.
path "transit/decrypt/hortigen-mfa" {
  capabilities = ["update"]
}
