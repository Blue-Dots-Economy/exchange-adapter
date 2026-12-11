#!/bin/sh
# Signing, verification and the handshake between the two local exchanges.
# Needs both stacks running, from signals-dpg/local-setup (LOCAL_SETUP.md §8):
#   docker compose -f docker-compose.exchange.yml up -d
#   docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
#     -f docker-compose.exchange.yml --profile keycloak up -d
# Run from the repository root. Takes a few minutes: suspend and remove reach
# the receiver only once its cached registry lookup expires (60 s).
#
#   SIGNALS_DPG_DIR   signals-dpg/local-setup (default: ../../signals-dpg/local-setup)
#   QUICK=1           only the signature checks, no handshake steps
#   EXCHANGE_A_PORT   exchange A's adapter on the host (default 8092), for /crawl/sync
set -eu

repo=$PWD
setup=${SIGNALS_DPG_DIR:-$repo/../../signals-dpg/local-setup}
network=bluedots-exchanges
a=exchange-a.local
b=exchange-b.local
registry_a=${EXCHANGE_A_REGISTRY_URL:-http://localhost:8094}
# Packs as each exchange serves them from signals' item schemas.
job_path=schemas/blue_dot/provider/job_posting_1.0/attributes.yaml
profile_path=schemas/blue_dot/seeker/profile_1.0/attributes.yaml
job=https://$b/$job_path
profile=https://$b/$profile_path
mapping=https://$a/mappings/$b/job_posting_1.0.yaml

for side in a b; do
	if [ "$(docker inspect -f '{{.State.Running}}' exchange-$side-adapter 2>/dev/null)" != true ]; then
		echo "run.sh: exchange-$side-adapter is not running; start stack ${side} (LOCAL_SETUP.md §8)" >&2
		exit 1
	fi
done

step() { printf '\n== %s\n' "$*"; }

# handshake.py for one exchange, in its own stack: handshake a|b <command> [args]
# A's purge reaches signals-search when EXCHANGE_A_SIGNALS_SEARCH_URL and
# EXCHANGE_A_SIGNALS_SEARCH_API_KEY are set; B's always goes to its stub.
handshake() {
	side=$1
	shift
	if [ "$side" = a ]; then
		(cd "$setup" && EXCHANGE_SIGNALS_SEARCH_URL=${EXCHANGE_A_SIGNALS_SEARCH_URL:-} \
			EXCHANGE_SIGNALS_SEARCH_API_KEY=${EXCHANGE_A_SIGNALS_SEARCH_API_KEY:-} \
			docker compose -f docker-compose.exchange.yml run --rm -T exchange-handshake "$@")
	else
		(cd "$setup" && EXCHANGE_SIGNALS_SEARCH_URL= EXCHANGE_SIGNALS_SEARCH_API_KEY= \
			docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
			-f docker-compose.exchange.yml run --rm -T exchange-handshake "$@")
	fi 2>&1 | grep -vE '^ ?(Container|Network|Volume)|^$'
}

# go test against B's receiver, signing as A with A's key from A's Vault (on
# the host port): check [-run NAME] [VAR=value ...]
check() {
	run=TestSignedMessageAccepted\|TestRejected
	if [ "${1:-}" = -run ]; then run=$2; shift 2; fi
	vars=""
	for kv in "$@"; do vars="$vars -e $kv"; done
	out=$(mktemp)
	# shellcheck disable=SC2086
	if docker run --rm --network "$network" --add-host host.docker.internal:host-gateway \
		-v "$repo":/src -w /src -v exchange-adapter-gomod:/go/pkg/mod \
		-e VAULT_ADDR=http://host.docker.internal:${EXCHANGE_A_VAULT_PORT:-8200} -e VAULT_TOKEN=exchange-local-root \
		-e RECEIVER_URL=http://exchange-b-adapter:8081/exchange/v1/receiver \
		$vars golang:1.26 \
		go test -count=1 -tags exchange_integration -run "$run" -v ./deploy/exchange/test/ >"$out" 2>&1; then
		status=0
	else
		status=1
	fi
	grep -E '^(=== RUN|--- |    |ok|FAIL|PASS)' "$out" || cat "$out"
	rm -f "$out"
	if [ $status -ne 0 ]; then
		echo "run.sh: check failed" >&2
		exit 1
	fi
}

# purged NAME SINCE: the purge for NAME reached B's signals-search (its stub) after SINCE
purged() {
	if docker logs --since "$2" exchange-b-stub-upstream 2>&1 | grep -q "DELETE /v1/exchanges/$1/records"; then
		echo "purge of $1 reached signals-search"
	else
		echo "run.sh: no purge of $1 since $2" >&2
		exit 1
	fi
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
		echo "run.sh: $1 does not serve /$2" >&2
		exit 1
	fi
}

admit_both() { # admit_both SIDE PEER
	handshake "$1" admit --network-id "$2" --direction source --schema-packs all
	handshake "$1" admit --network-id "$2" --direction requester --schema-packs all
}

if [ -z "${QUICK:-}" ]; then
	step "register and publish both exchanges"
	handshake a register
	handshake b register
	# Each lets the other keep its records an hour (R1.4: the sync's expiry).
	handshake a publish --projection-ttl 3600
	handshake b publish --projection-ttl 3600
	handshake a verify --network-id $b
	handshake b verify --network-id $a
	served exchange-b-edge "$job_path"
	served exchange-b-edge "${job_path%attributes.yaml}context.jsonld"

	step "admit both ways"
	admit_both a $b
	admit_both b $a

	step "admit B as a source on A with a schema mapping"
	handshake a admit --network-id $b --direction source --schema-packs all \
		--map "$job" "https://$a/$job_path" "$mapping"
	stored=$(curl -sf -X POST -H 'Content-Type: application/json' \
		-d "{\"filters\":{\"participantId\":{\"eq\":\"$b\"}}}" "$registry_a/api/v1/Participant/search")
	if printf '%s' "$stored" | grep -q "\"mapping\":\"$mapping\""; then
		echo "A's registry holds the mapping for $b"
		served exchange-a-edge "mappings/$b/job_posting_1.0.yaml"
	else
		echo "run.sh: A's registry has no mapping for $b: $stored" >&2
		exit 1
	fi
fi

step "signatures: accepted, tampered, missing, expired, unknown key"
check

if [ -n "${QUICK:-}" ]; then exit 0; fi

step "a pack outside B's requester agreement with A is refused"
handshake b admit --network-id $a --direction requester --schema-packs "$profile"
check -run TestExpectation EXPECT=AUT_UNAUTHORIZED_ACTION WAIT_SECONDS=90
handshake b admit --network-id $a --direction requester --schema-packs "$job,$profile"
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

step "suspend A on B: refused once the cache expires, records purged"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
handshake b suspend --network-id $a --direction requester
handshake b suspend --network-id $a --direction source
purged $a "$since"
check -run TestExpectation EXPECT=AUT_KEY_EXPIRED_OR_REVOKED

step "admit A on B again: accepted"
admit_both b $a
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

step "remove A on B: refused once the cache expires, records purged"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
handshake b remove --network-id $a
purged $a "$since"
check -run TestExpectation EXPECT=AUT_SUBSCRIBER_NOT_FOUND

step "admit A on B again after remove: accepted"
admit_both b $a
check -run TestExpectation EXPECT=ACK WAIT_SECONDS=90

# Only with signals-search running with exchange on (--profile search, see
# LOCAL_SETUP.md §8.4) and A's handshake pointed at it.
if [ -n "${EXCHANGE_A_SIGNALS_SEARCH_API_KEY:-}" ] && [ -n "${EXCHANGE_A_SIGNALS_SEARCH_URL:-}" ] &&
	[ "$(docker inspect -f '{{.State.Running}}' signals-search-api 2>/dev/null)" = true ]; then
	step "remove B on A: B's copies deleted from A's signals-search"
	copies() { sql signals-postgres "SELECT count(*) FROM items WHERE item_network = '$b'"; }
	curl -sf -X POST "http://localhost:${SEARCH_API_PORT:-3100}/v1/publish" \
		-H "x-api-key: $EXCHANGE_A_SIGNALS_SEARCH_API_KEY" -H 'content-type: application/json' -d '{
		"sourceExchangeId": "'"$b"'", "syncRunId": "5b0d0000-0000-4000-8000-000000000013", "ttlSeconds": 3600,
		"scope": {"item_network": "blue_dot", "item_domain": "provider", "item_type": "job_posting_1.0"},
		"records": [{"item_network": "blue_dot", "item_domain": "provider", "item_type": "job_posting_1.0",
			"item_id": "b1300000-0000-4000-8000-000000000001", "item_state": {}, "item_locations": [],
			"item_instance_url": "https://'"$b"'/items/1", "item_schema_url": "https://'"$b"'/schemas/job_posting_1.0",
			"created_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z", "lifecycle_status": "live"}]
	}' >/dev/null
	[ "$(copies)" -ge 1 ] || { echo "run.sh: publish did not store B's copy" >&2; exit 1; }
	handshake a remove --network-id $b
	[ "$(copies)" = 0 ] || { echo "run.sh: B's copies are still in signals-search after remove" >&2; exit 1; }
	echo "B's copies deleted"
	admit_both a $b
fi

# Sync (R1.4): B's live job postings copied into A's signals-search. Only with
# both signals-searches running and each adapter given its key
# (EXCHANGE_SIGNALS_SEARCH_API_KEY in each stack, LOCAL_SETUP.md §8.4).
# Postings are created and withdrawn in B's web app.
adapter_key() { docker exec "exchange-$1-adapter" printenv SIGNALS_SEARCH_API_KEY 2>/dev/null || true; }
if [ "$(docker inspect -f '{{.State.Running}}' signals-search-api 2>/dev/null)" = true ] &&
	[ "$(docker inspect -f '{{.State.Running}}' signals-b-search-api 2>/dev/null)" = true ] &&
	[ "$(adapter_key a)" != not-set ] && [ -n "$(adapter_key a)" ] &&
	[ "$(adapter_key b)" != not-set ] && [ -n "$(adapter_key b)" ]; then
	step "sync: B's live job postings copied to A's signals-search"
	on_b=$(sql signals-b-postgres "SELECT count(*) FROM items WHERE item_network = 'blue_dot' AND item_domain = 'provider'
		AND item_type = 'job_posting_1.0' AND lifecycle_status = 'live'")
	if [ "$on_b" = 0 ]; then
		echo "B holds no live job posting; create one in B's web app and run again to check the sync"
	else
		since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
		curl -sf -X POST "http://localhost:${EXCHANGE_A_PORT:-8092}/crawl/sync" \
			-H 'content-type: application/json' -d '{"exchangeId":"'"$b"'"}' >/dev/null ||
			{ echo "run.sh: A's adapter refused /crawl/sync" >&2; exit 1; }
		copies=""
		for _ in $(seq 1 30); do
			if docker logs --since "$since" exchange-a-adapter 2>&1 | grep -q "exchange synced"; then
				copies=$(sql signals-postgres "SELECT count(*) FROM items WHERE item_network = '$b'
					AND item_type = 'job_posting_1.0'")
				break
			fi
			sleep 2
		done
		if [ "$copies" = "$on_b" ]; then
			echo "A holds $copies of B's $on_b live job postings"
		else
			docker logs --since "$since" exchange-a-adapter 2>&1 | grep catalogcrawler | tail -5 >&2
			echo "run.sh: A holds ${copies:-no} copies of B's $on_b live job postings" >&2
			exit 1
		fi
	fi
fi

# Masked records (R1.6): A's seeker profiles copied to B carry no phone or email,
# a name or location only as its mask (e.g. R***, K***), and no location label, and no profile of an owner aged 18 or under,
# or of unknown age, is copied. Only when A holds a live seeker profile (test
# data: signals-dpg/local-setup/EXCHANGE_VERIFY.md step 22) and both
# signals-searches run with their Adapter keys.
seekers_on_a=$(sql signals-postgres "SELECT count(*) FROM items WHERE item_network = 'blue_dot'
	AND item_domain = 'seeker' AND lifecycle_status = 'live'" 2>/dev/null || echo 0)
if [ "${seekers_on_a:-0}" != 0 ] &&
	[ "$(docker inspect -f '{{.State.Running}}' signals-b-search-api 2>/dev/null)" = true ] &&
	[ "$(adapter_key a)" != not-set ] && [ -n "$(adapter_key a)" ] &&
	[ "$(adapter_key b)" != not-set ] && [ -n "$(adapter_key b)" ]; then
	step "masked records: A's seeker profiles copied to B without personal details"
	since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
	curl -sf -X POST "http://localhost:${EXCHANGE_B_PORT:-8093}/crawl/sync" \
		-H 'content-type: application/json' -d '{"exchangeId":"'"$a"'"}' >/dev/null ||
		{ echo "run.sh: B's adapter refused /crawl/sync" >&2; exit 1; }
	for _ in $(seq 1 30); do
		docker logs --since "$since" exchange-b-adapter 2>&1 | grep "exchange synced" | grep -q "seeker" && break
		sleep 2
	done
	shared=$(sql signals-postgres "SELECT coalesce(string_agg(i.item_id::text, ',' ORDER BY i.item_id), '')
		FROM items i JOIN \"user\" u ON u.id = i.created_by
		WHERE i.item_network = 'blue_dot' AND i.item_domain = 'seeker' AND i.lifecycle_status = 'live'
		AND u.age IS NOT NULL AND u.age > 18")
	copied=$(sql signals-b-postgres "SELECT coalesce(string_agg(item_id::text, ',' ORDER BY item_id), '')
		FROM items WHERE item_network = '$a' AND item_domain = 'seeker'")
	leaks=$(sql signals-b-postgres "SELECT count(*) FROM items WHERE item_network = '$a' AND item_domain = 'seeker'
		AND (item_state ?| array['email','phone','phone_number','mobile','mobile_number']
		OR (item_state ? 'location' AND item_state->>'location' !~ '^.[*][*][*]$')
		OR (item_state ? 'name' AND item_state->>'name' !~ '^.[*][*][*]$')
		OR (item_state ? 'full_name' AND item_state->>'full_name' !~ '^.[*][*][*]$')
		OR EXISTS (SELECT 1 FROM jsonb_array_elements(item_locations) l WHERE l ? 'label'))")
	if [ "$copied" != "$shared" ]; then
		echo "run.sh: B holds seeker copies [$copied], expected only A's adult profiles [$shared]" >&2
		exit 1
	fi
	if [ "$leaks" != 0 ]; then
		echo "run.sh: $leaks seeker copies on B carry a phone, email, raw name or location, or a location label" >&2
		exit 1
	fi
	echo "B holds A's adult seeker profiles only, without personal details"
fi

step "all checks passed"
