#!/bin/sh
# Signing, verification and the handshake between the two local exchanges.
# Needs the stack with the test peer running, from signals-dpg/local-setup:
#   docker compose -f docker-compose.exchange.yml --profile exchange-peer up -d
# Run from the repository root. Takes a few minutes: suspend and remove reach
# the receiver only once its cached registry lookup expires (60 s).
#
#   SIGNALS_DPG_DIR   signals-dpg/local-setup (default: ../../signals-dpg/local-setup)
#   QUICK=1           only the signature checks, no handshake steps
set -eu

repo=$PWD
setup=${SIGNALS_DPG_DIR:-$repo/../../signals-dpg/local-setup}
network=${EXCHANGE_NETWORK:-signals-dpg_default}
a=exchange-a.local
b=exchange-b.local
registry_a=${EXCHANGE_A_REGISTRY_URL:-http://localhost:8094}
# Packs as each exchange serves them from signals' item schemas.
job_path=schemas/blue_dot/provider/job_posting_1.0/attributes.yaml
profile_path=schemas/blue_dot/seeker/profile_1.0/attributes.yaml
job=https://$b/$job_path
profile=https://$b/$profile_path
mapping=https://$a/mappings/$b/job_posting_1.0.yaml

if [ "$(docker inspect -f '{{.State.Running}}' exchange-b-adapter 2>/dev/null)" != true ]; then
	echo "run.sh: exchange-b-adapter is not running; start it with --profile exchange-peer" >&2
	exit 1
fi

step() { printf '\n== %s\n' "$*"; }

# handshake.py for one exchange: handshake a|b <command> [args]
handshake() {
	side=$1
	shift
	(cd "$setup" && docker compose -f docker-compose.exchange.yml --profile exchange-peer \
		run --rm -T "exchange-$side-handshake" "$@") 2>&1 | grep -vE '^ ?(Container|Network|Volume)|^$'
}

# go test against B's receiver, signing as A: check [-run NAME] [VAR=value ...]
check() {
	run=TestSignedMessageAccepted\|TestRejected
	if [ "${1:-}" = -run ]; then run=$2; shift 2; fi
	vars=""
	for kv in "$@"; do vars="$vars -e $kv"; done
	out=$(mktemp)
	# shellcheck disable=SC2086
	if docker run --rm --network "$network" -v "$repo":/src -w /src \
		-v exchange-adapter-gomod:/go/pkg/mod \
		-e VAULT_ADDR=http://exchange-vault:8200 -e VAULT_TOKEN=exchange-local-root \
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

# purged NAME SINCE: the purge for NAME reached signals-search (the stub) after SINCE
purged() {
	if docker logs --since "$2" exchange-stub-upstream 2>&1 | grep -q "DELETE /v1/exchanges/$1/records"; then
		echo "purge of $1 reached signals-search"
	else
		echo "run.sh: no purge of $1 since $2" >&2
		exit 1
	fi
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
	handshake a publish
	handshake b publish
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
	copies() {
		docker exec signals-postgres psql -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgresdb}" -tAc \
			"SELECT count(*) FROM exchange_items WHERE exchange_id = '$b'"
	}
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

step "all checks passed"
