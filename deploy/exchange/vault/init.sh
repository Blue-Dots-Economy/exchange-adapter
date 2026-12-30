#!/bin/sh
# Sets up the local OpenBao: initialises it once (the root token is kept in its
# volume, local only), the KV store for keysets, AppRole login, one read-only
# role per exchange for its adapter, and one keygen role that may create
# keysets. Runs on every start and changes nothing that is already in place;
# the role and secret ids are fixed so the adapters' credentials stay valid.
set -eu

init=/openbao/file/init.json
until bao status >/dev/null 2>&1 || [ $? -eq 2 ]; do sleep 1; done
if ! bao status -format=json | grep -q '"initialized": true'; then
	bao operator init -recovery-shares=1 -recovery-threshold=1 -format=json > "$init.tmp"
	mv "$init.tmp" "$init"
	echo "vault-init: initialised"
fi
BAO_TOKEN=$(sed -n 's/.*"root_token": *"\([^"]*\)".*/\1/p' "$init")
export BAO_TOKEN
# The static seal unseals it; wait until it has.
until bao status >/dev/null 2>&1; do sleep 1; done

bao secrets list | grep -q '^secret/' || bao secrets enable -path=secret -version=2 kv
bao auth list | grep -q '^approle/' || bao auth enable approle

# Registers a fixed secret id; a rerun finds it already registered.
set_secret_id() {
	out=$(bao write "auth/approle/role/$1/custom-secret-id" secret_id="$2" 2>&1) && return 0
	echo "$out" | grep -q 'already registered' && return 0
	echo "$out" >&2
	return 1
}

for id in $EXCHANGE_IDS; do
	name=$(echo "$id" | cut -d. -f1)
	bao policy write "$name-adapter" - <<POLICY
path "secret/data/keys/$id" {
  capabilities = ["read"]
}
POLICY
	bao write "auth/approle/role/$name-adapter" token_policies="$name-adapter" \
		token_ttl="$ADAPTER_TOKEN_TTL" token_max_ttl="$ADAPTER_TOKEN_MAX_TTL" >/dev/null
	bao write "auth/approle/role/$name-adapter/role-id" role_id="$name-adapter" >/dev/null
	set_secret_id "$name-adapter" "$name-adapter-local-secret"
done

bao policy write exchange-keygen - <<POLICY
path "secret/data/keys/*" {
  capabilities = ["create", "update", "read"]
}
POLICY
bao write auth/approle/role/exchange-keygen token_policies=exchange-keygen token_ttl=10m >/dev/null
bao write auth/approle/role/exchange-keygen/role-id role_id=exchange-keygen >/dev/null
set_secret_id exchange-keygen exchange-keygen-local-secret

echo "vault-init: AppRoles ready for $EXCHANGE_IDS"
