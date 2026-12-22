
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


# Directorio de complementos externos
plugin_directory = "/openbao/plugins"

# Registrar automáticamente los complementos declarados
plugin_auto_register = true

# Complemento OCI KMS oficial de OpenBao
plugin "kms" "ocikms" {
  command   = "openbao-plugin-kms-oci"
  version   = "v0.1.1"
  sha256sum = "e004f76719bcc5f01430d8a583a3cee7241216d7351f34830774e702b15f391b"

  # Configuración de autenticación OCI User Principal
  env = [
    "OCI_CONFIG_FILE=/openbao/oci/config"
  ]
}

# OCI KMS Auto-Unseal
seal "ocikms" {
  key_id              = "ocid1.key.oc1.mx-queretaro-1.ibvsvf2baafqu.abyxeljrtfxz7bde56duznuuq4ypu7owmihpst6h43rlzqxaubzgc7ui4l5q"
  crypto_endpoint     = "https://ibvsvf2baafqu-crypto.kms.mx-queretaro-1.oci.oraclecloud.com"
  management_endpoint = "https://ibvsvf2baafqu-management.kms.mx-queretaro-1.oci.oraclecloud.com"
  auth_type_api_key   = true
}
