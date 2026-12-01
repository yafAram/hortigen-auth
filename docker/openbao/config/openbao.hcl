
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
