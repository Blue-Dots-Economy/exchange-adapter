#!/bin/sh
# Sets up the local Vault (dev mode): AppRole login, one read-only role per
# exchange for its adapter, and one keygen role that may create keysets.
# Dev mode keeps everything in memory, so this runs on every start; the role
# and secret ids are fixed so the adapters' credentials stay valid.
set -eu

vault auth list | grep -q '^approle/' || vault auth enable approle

# Registers a fixed secret id; a rerun finds it already registered.
set_secret_id() {
	out=$(vault write "auth/approle/role/$1/custom-secret-id" secret_id="$2" 2>&1) && return 0
	echo "$out" | grep -q 'already registered' && return 0
	echo "$out" >&2
	return 1
}

for id in $EXCHANGE_IDS; do
	name=$(echo "$id" | cut -d. -f1)
	vault policy write "$name-adapter" - <<POLICY
path "secret/data/keys/$id" {
  capabilities = ["read"]
}
POLICY
	vault write "auth/approle/role/$name-adapter" token_policies="$name-adapter" \
		token_ttl="$ADAPTER_TOKEN_TTL" token_max_ttl="$ADAPTER_TOKEN_MAX_TTL" >/dev/null
	vault write "auth/approle/role/$name-adapter/role-id" role_id="$name-adapter" >/dev/null
	set_secret_id "$name-adapter" "$name-adapter-local-secret"
done

vault policy write exchange-keygen - <<POLICY
path "secret/data/keys/*" {
  capabilities = ["create", "update", "read"]
}
POLICY
vault write auth/approle/role/exchange-keygen token_policies=exchange-keygen token_ttl=10m >/dev/null
vault write auth/approle/role/exchange-keygen/role-id role_id=exchange-keygen >/dev/null
set_secret_id exchange-keygen exchange-keygen-local-secret

echo "vault-init: AppRoles ready for $EXCHANGE_IDS"
