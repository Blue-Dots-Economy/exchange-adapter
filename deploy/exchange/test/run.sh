#!/bin/sh
# Signing, verification and the handshake between the two local exchanges,
# through the Operator APIs (R2.10). Needs both stacks running, from
# signals-dpg/local-setup (LOCAL_SETUP.md §8):
#   docker compose -f docker-compose.exchange.yml up -d
#   docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
#     -f docker-compose.exchange.yml --profile keycloak up -d
# Run from the repository root. Takes a few minutes: a suspend or remove
# reaches the receiver once its cached registry lookup expires (cacheTTL).
#
# The Operator APIs need a Keycloak client-credentials token from a client the
# Adapter allows (settings.clientIds; default aggregator-dpg, the client the
# aggregator API uses). Either set the tokens:
#   OPERATOR_TOKEN_A, OPERATOR_TOKEN_B
# or the client, whose token is read from the realm each Adapter trusts (the
# aggregator realm of the local demo, signals-dpg/local-setup/docker-compose.aggregator.yml):
#   OPERATOR_CLIENT_ID (default aggregator-dpg), OPERATOR_CLIENT_SECRET
#   OPERATOR_REALM (default aggregator)
#   KEYCLOAK_A_URL (default http://exchange-a-kc.localhost:8080),
#   KEYCLOAK_B_URL (default http://exchange-b-kc.localhost:8180)
#
#   SIGNALS_DPG_DIR   signals-dpg/local-setup (default: ../../signals-dpg/local-setup)
#   QUICK=1           only the signature checks, after a handshake already made
#   EXCHANGE_A_PORT, EXCHANGE_B_PORT   the adapters on the host (default 8092, 8093)
#   MAP_A             mapping A applies to B's job postings (default the demo's)
set -eu

repo=$PWD
setup=${SIGNALS_DPG_DIR:-$repo/../../signals-dpg/local-setup}
network=bluedots-exchanges
a=exchange-a.local
b=exchange-b.local
port_a=${EXCHANGE_A_PORT:-8092}
port_b=${EXCHANGE_B_PORT:-8093}
# B's job postings, and the schema of A's they become on A.
p2=https://$b/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml
a1=https://$a/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml
map_a=${MAP_A:-https://$a/mappings/$b/job_posting_2.0.yaml}
schema_context=https://$b/schemas/blue_dot/provider/job_posting_2.0/context.jsonld
# A's seeker profiles, copied by B in the same schema.
profile_a=https://$a/schemas/blue_dot/seeker/profile_1.0/attributes.yaml

for side in a b; do
	if [ "$(docker inspect -f '{{.State.Running}}' exchange-$side-adapter 2>/dev/null)" != true ]; then
		echo "run.sh: exchange-$side-adapter is not running; start stack ${side} (LOCAL_SETUP.md §8)" >&2
		exit 1
	fi
done

step() { printf '\n== %s\n' "$*"; }
fail() {
	echo "run.sh: $*" >&2
	exit 1
}

# handshake.py for one exchange, in its own stack: handshake a|b <command> [args]
handshake() {
	side=$1
	shift
	if [ "$side" = a ]; then
		(cd "$setup" && docker compose -f docker-compose.exchange.yml run --rm --no-deps -T exchange-handshake "$@")
	else
		(cd "$setup" && docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
			-f docker-compose.exchange.yml run --rm --no-deps -T exchange-handshake "$@")
	fi 2>&1 | grep -vE '^ ?(Container|Network|Volume)|^$|"command"'
}

# token a|b: a client-credentials token for that exchange's Operator APIs
token() {
	if [ "$1" = a ]; then
		given=${OPERATOR_TOKEN_A:-} kc=${KEYCLOAK_A_URL:-http://exchange-a-kc.localhost:8080}
	else
		given=${OPERATOR_TOKEN_B:-} kc=${KEYCLOAK_B_URL:-http://exchange-b-kc.localhost:8180}
	fi
	if [ -n "$given" ]; then
		printf '%s' "$given"
		return
	fi
	[ -n "${OPERATOR_CLIENT_SECRET:-}" ] ||
		fail "set OPERATOR_TOKEN_A/B, or OPERATOR_CLIENT_SECRET (see the header)"
	curl -sf -d grant_type=client_credentials -d "client_id=${OPERATOR_CLIENT_ID:-aggregator-dpg}" \
		--data-urlencode "client_secret=$OPERATOR_CLIENT_SECRET" "$kc/realms/${OPERATOR_REALM:-aggregator}/protocol/openid-connect/token" |
		sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p'
}

# op a|b METHOD PATH [BODY]: an Operator API call. Prints the body and leaves
# the HTTP status in the file $status_file.
status_file=$(mktemp)
trap 'rm -f "$status_file"' EXIT
op() {
	if [ "$1" = a ]; then port=$port_a; else port=$port_b; fi
	body_file=$(mktemp)
	auth="Authorization: Bearer $(token "$1")"
	actor="x-exchange-actor: run.sh"
	url="http://localhost:$port/exchange/v1/operator$3"
	if [ $# -ge 4 ]; then
		curl -s -o "$body_file" -w '%{http_code}' -X "$2" -H "$auth" -H "$actor" -H 'Content-Type: application/json' \
			--data-raw "$4" "$url" >"$status_file"
	else
		curl -s -o "$body_file" -w '%{http_code}' -X "$2" -H "$auth" -H "$actor" "$url" >"$status_file"
	fi
	cat "$body_file"
	rm -f "$body_file"
}

# expect WANT a|b METHOD PATH [BODY]: an Operator API call that must answer
# WANT; prints the body
expect() {
	want=$1
	shift
	body=$(op "$@")
	got=$(cat "$status_file")
	[ "$got" = "$want" ] || fail "$2 $3 on $1 answered $got, want $want: $body"
	printf '%s' "$body"
}

# has TEXT PATTERN WHAT: TEXT matches the grep PATTERN, else fail with WHAT
has() { printf '%s' "$1" | grep -q -- "$2" || fail "$3: $(printf '%s' "$1" | cut -c1-400)"; }

# pending_on a|b: the requestId of the one incoming pending request
pending_on() {
	list=$(expect 200 "$1" GET '/requests?direction=incoming&state=pending')
	printf '%s' "$list" | sed -n 's/.*"requestId":"\([^"]*\)".*/\1/p'
}

mapped_request() {
	printf '{"domain":"%s","schemaPacks":["%s"],"mappings":[{"schemaPack":"%s","mapTo":"%s","mapping":"%s"}]}' \
		"$b" "$p2" "$p2" "$a1" "$map_a"
}

# handshake_ab: A asks B for its job postings, mapped; B approves.
handshake_ab() {
	expect 201 a POST /exchanges "$(mapped_request)" >/dev/null
	id=$(pending_on b)
	[ -n "$id" ] || fail "B holds no pending request from A"
	expect 200 b POST "/requests/$id/approve" '{}' >/dev/null
	r=$(expect 200 a GET "/exchanges/$b")
	has "$r" '"status":"active"' "B is not active on A"
	r=$(expect 200 b GET "/exchanges/$a")
	has "$r" '"status":"active"' "A is not active on B"
	echo "handshake $a -> $b done through the APIs (request $id)"
}

# go test against B's receiver, signing as A with A's key from A's Vault (on
# the host port): check [-run NAME] [VAR=value ...]
check() {
	run=TestSignedMessageAccepted\|TestRejected
	if [ "${1:-}" = -run ]; then
		run=$2
		shift 2
	fi
	vars="-e SCHEMA_CONTEXT=$schema_context"
	for kv in "$@"; do vars="$vars -e $kv"; done
	out=$(mktemp)
	# shellcheck disable=SC2086
	if docker run --rm --network "$network" --add-host host.docker.internal:host-gateway \
		-v "$repo":/src -w /src -v exchange-adapter-gomod:/go/pkg/mod \
		-e VAULT_ADDR=http://host.docker.internal:${EXCHANGE_A_VAULT_PORT:-8200} -e VAULT_TOKEN=exchange-local-root \
		-e RECEIVER_URL=http://exchange-b-adapter:8081/exchange/v1/receiver \
		$vars golang:1.26 \
		go test -count=1 -tags exchange_integration -run "$run" -v ./deploy/exchange/test/ >"$out" 2>&1; then
		ok=0
	else
		ok=1
	fi
	grep -E '^(=== RUN|--- |    |ok|FAIL|PASS)' "$out" || cat "$out"
	rm -f "$out"
	[ $ok -eq 0 ] || fail "check failed"
}

# sql CONTAINER QUERY: one value from a stack's Postgres, with the container's
# own user and database (they differ per stack and are not set on the host)
sql() {
	docker exec "$1" sh -c 'psql -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgresdb}" -tAc "$0"' "$2"
}

# served EDGE PATH: the front door serves PATH
served() {
	if docker exec "$1" wget -qO /dev/null --no-check-certificate "https://127.0.0.1/$2"; then
		echo "$1 serves /$2"
	else
		fail "$1 does not serve /$2"
	fi
}

adapter_key() { docker exec "exchange-$1-adapter" printenv SIGNALS_SEARCH_API_KEY 2>/dev/null || true; }
keyed() { [ "$(adapter_key "$1")" != not-set ] && [ -n "$(adapter_key "$1")" ]; }
copies() { sql signals-postgres "SELECT count(*) FROM items WHERE item_network = '$b'"; }

if [ -n "${QUICK:-}" ]; then
	step "signatures: accepted, tampered, missing, expired, unknown key"
	check
	exit 0
fi

step "register and publish both exchanges (scripts)"
handshake a register
handshake b register
handshake a publish --projection-ttl 3600
handshake b publish --projection-ttl 3600
served exchange-b-edge "${p2#https://"$b"/}"

step "Operator APIs refuse a call without a token"
got=$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:$port_a/exchange/v1/operator/exchanges")
[ "$got" = 401 ] || fail "no token answered $got, want 401"
echo "401 without a token"

step "start from no agreement"
op a DELETE "/exchanges/$b" >/dev/null
op b DELETE "/exchanges/$a" >/dev/null
r=$(expect 200 a GET /exchanges)
has "$r" '^\[\]$' "A still holds a peer"
r=$(expect 200 b GET /exchanges)
has "$r" '^\[\]$' "B still holds a peer"

step "preview: A reads and verifies B's documents"
preview=$(expect 200 a POST /exchanges/preview "{\"domain\":\"$b\"}")
has "$preview" "\"schemaPacks\":\[\"$p2\"\]" "B's packs in the preview"
has "$preview" '"keyFingerprint":"[0-9a-f]\{64\}"' "B's key fingerprint in the preview"

step "connect without a mapping is refused: A has no job_posting_2.0"
r=$(expect 400 a POST /exchanges "{\"domain\":\"$b\",\"schemaPacks\":[\"$p2\"]}")
has "$r" 'name a mapping target' "refusal reason"

step "connect: the request waits on B, nothing is admitted"
expect 201 a POST /exchanges "$(mapped_request)" >/dev/null
r=$(expect 409 a POST /exchanges "$(mapped_request)")
has "$r" 'already pending' "second request refused"
id=$(pending_on b)
[ -n "$id" ] || fail "B holds no pending request"
r=$(expect 200 a GET /exchanges)
has "$r" '^\[\]$' "A admitted B before B approved"
r=$(expect 200 b GET /exchanges)
has "$r" '^\[\]$' "B admitted A before its Operator approved"
check -run TestExpectation EXPECT=AUT_SUBSCRIBER_NOT_FOUND WAIT_SECONDS=90
echo "request $id pending on B; B refuses A"

step "reject: A records the denial, nothing is admitted"
expect 200 b POST "/requests/$id/reject" >/dev/null
r=$(expect 200 a GET '/requests?direction=outgoing&state=denied')
has "$r" "$id" "A's request not denied"
r=$(expect 200 a GET /exchanges)
has "$r" '^\[\]$' "A admitted B on a denial"

step "approve: A is a source of B's job postings, with the mapping; B serves A"
handshake_ab
r=$(expect 200 a GET "/exchanges/$b")
has "$r" "\"mapping\":\"$map_a\"" "the mapping on A"
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

step "signatures: accepted, tampered, missing, expired, unknown key"
check

step "every change is recorded, with the actor"
events=$(expect 200 b GET "/events?exchangeId=$a")
has "$events" '"actor":"run.sh"' "the actor header in B's history"
for action in request_received reject approve remove; do has "$events" "\"action\":\"$action\"" "B's $action event"; done
r=$(expect 200 a GET "/events?exchangeId=$b")
has "$r" '"action":"accepted_received"' "A's accepted_received event"

step "suspend A on B: refused once the cache expires; resume: accepted"
expect 200 b POST "/exchanges/$a/suspend" >/dev/null
check -run TestExpectation EXPECT=AUT_KEY_EXPIRED_OR_REVOKED WAIT_SECONDS=90
expect 409 b POST "/exchanges/$a/suspend" >/dev/null
expect 200 b POST "/exchanges/$a/resume" >/dev/null
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

step "remove A on B: refused; connect again: accepted"
expect 200 b DELETE "/exchanges/$a" >/dev/null
check -run TestExpectation EXPECT=AUT_SUBSCRIBER_NOT_FOUND WAIT_SECONDS=90
op a DELETE "/exchanges/$b" >/dev/null
handshake_ab
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

# Sync (R1.4) and purge, only with A's signals-search running and A's adapter
# given its key (LOCAL_SETUP.md §8.4). B's job postings are created in B's web app.
if [ "$(docker inspect -f '{{.State.Running}}' signals-search-api 2>/dev/null)" = true ] && keyed a; then
	step "sync: B's job postings copied to A; suspend deletes them; resume copies them again"
	on_b=$(sql signals-b-postgres "SELECT count(*) FROM items WHERE item_type = 'job_posting_2.0' AND lifecycle_status = 'live'")
	if [ "$on_b" = 0 ]; then
		echo "B holds no live job posting; create one in B's web app and run again to check the sync"
	else
		wait_copies() { # until A holds at least one copy of B's records
			for _ in $(seq 1 30); do
				[ "$(copies)" -ge 1 ] && return 0
				curl -s -X POST "http://localhost:$port_a/crawl/sync" -H 'content-type: application/json' \
					-d '{"exchangeId":"'"$b"'"}' >/dev/null || true
				sleep 3
			done
			fail "A holds no copy of B's $on_b live job postings"
		}
		wait_copies
		echo "A holds $(copies) copies of B's $on_b live job postings"
		suspended=$(expect 200 a POST "/exchanges/$b/suspend")
		[ "$(copies)" = 0 ] || fail "B's copies are still on A after suspend: $suspended"
		echo "suspend deleted them: $suspended"
		expect 200 a POST "/exchanges/$b/resume" >/dev/null
		wait_copies
		echo "resume: A holds $(copies) copies again"
	fi
fi

# Masked records (R1.6): A's seeker profiles copied to B carry no phone or email,
# a name or location only as its mask (e.g. R***, K***), and no location label, and no profile of an owner aged 18 or under,
# or of unknown age, is copied. Only when A holds a live seeker profile (test
# data: signals-dpg/local-setup/EXCHANGE_VERIFY.md step 22) and both
# signals-searches run with their Adapter keys. B asks A for its seeker profiles
# through the APIs first.
seekers_on_a=$(sql signals-postgres "SELECT count(*) FROM items WHERE item_network = 'blue_dot'
	AND item_domain = 'seeker' AND lifecycle_status = 'live'" 2>/dev/null || echo 0)
if [ "${seekers_on_a:-0}" != 0 ] &&
	[ "$(docker inspect -f '{{.State.Running}}' signals-b-search-api 2>/dev/null)" = true ] && keyed a && keyed b; then
	step "masked records: A's seeker profiles copied to B without personal details"
	expect 201 b POST /exchanges "{\"domain\":\"$a\",\"schemaPacks\":[\"$profile_a\"]}" >/dev/null
	id=$(pending_on a)
	[ -n "$id" ] || fail "A holds no pending request from B"
	expect 200 a POST "/requests/$id/approve" '{}' >/dev/null
	since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	# 409: a sync is already running (the automatic one starts with the agreement).
	for _ in $(seq 1 10); do
		got=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$port_b/crawl/sync" \
			-H 'content-type: application/json' -d '{"exchangeId":"'"$a"'"}')
		[ "$got" = 409 ] || break
		sleep 2
	done
	[ "$got" = 202 ] || [ "$got" = 409 ] || fail "B's adapter answered /crawl/sync with $got"
	for _ in $(seq 1 30); do
		docker logs --since "$since" exchange-b-adapter 2>&1 | grep "exchange synced" | grep -q "seeker" && break
		sleep 2
	done
	# An age-gated domain shares only owners known to be over 18; otherwise every
	# live profile is shared (signals-search exchange_sync_query.ts).
	gated=$(curl -sf "http://localhost:${SIGNALS_A_API_PORT:-2742}/api/v1/network/schemas" | python3 -c '
import json, sys
domains = [d for e in json.load(sys.stdin) if e.get("kind") == "network_config"
           for d in e["schema"].get("domains", []) if d.get("id") == "seeker"]
print("false" if domains and domains[0].get("guardian_consent_required") is False else "true")')
	adults=""
	[ "$gated" = true ] && adults="AND u.age IS NOT NULL AND u.age > 18"
	shared=$(sql signals-postgres "SELECT coalesce(string_agg(i.item_id::text, ',' ORDER BY i.item_id), '')
		FROM items i JOIN \"user\" u ON u.id = i.created_by
		WHERE i.item_network = 'blue_dot' AND i.item_domain = 'seeker' AND i.lifecycle_status = 'live' $adults")
	copied=$(sql signals-b-postgres "SELECT coalesce(string_agg(item_id::text, ',' ORDER BY item_id), '')
		FROM items WHERE item_network = '$a' AND item_domain = 'seeker'")
	leaks=$(sql signals-b-postgres "SELECT count(*) FROM items WHERE item_network = '$a' AND item_domain = 'seeker'
		AND (item_state ?| array['email','phone','phone_number','mobile','mobile_number']
		OR (item_state ? 'location' AND item_state->>'location' !~ '^.[*][*][*]$')
		OR (item_state ? 'name' AND item_state->>'name' !~ '^.[*][*][*]$')
		OR (item_state ? 'full_name' AND item_state->>'full_name' !~ '^.[*][*][*]$')
		OR EXISTS (SELECT 1 FROM jsonb_array_elements(item_locations) l WHERE l ? 'label'))")
	[ "$copied" = "$shared" ] || fail "B holds seeker copies [$copied], expected [$shared] (seeker age-gated: $gated)"
	[ "$leaks" = 0 ] || fail "$leaks seeker copies on B carry a phone, email, raw name or location, or a location label"
	echo "B holds the seeker profiles A shares (age-gated: $gated), without personal details"
fi

step "all checks passed"
