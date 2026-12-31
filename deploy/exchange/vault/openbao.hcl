# Local OpenBao for one exchange's signing keys, as in the Helm chart
# (bluedots-automation helm/openbao): raft storage that survives a restart, and a
# static seal, so it unseals itself from a key file. Local only: plain HTTP, and
# the unseal key sits in the same volume as the data (a deployment keeps it apart).
ui = false
disable_mlock = true
api_addr = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

storage "raft" {
  path    = "/openbao/file/raft"
  node_id = "local"
}

seal "static" {
  current_key_id = "local-1"
  current_key    = "file:///openbao/file/unseal.key"
}
