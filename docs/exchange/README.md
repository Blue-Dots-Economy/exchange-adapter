# Blue Dots Exchange Adapter

## What this is

This repository is a fork of the OAN network adapter
([OpenAgriNet/network-adapter](https://github.com/OpenAgriNet/network-adapter)),
used as the Blue Dots exchange adapter. Every message between exchanges is
signed by the sender and verified by the receiver. Signing keys are held in
Vault; public keys are published in a Sunbird RC registry.

The code is upstream's. Names a user or operator sees come from config (see
Exchange settings), so the code keeps upstream's names as defaults.

## Local stack

Two Blue Dots stacks simulate two deployments, each with its own exchange:

| Stack | Compose project | Exchange | Signals |
|---|---|---|---|
| A | `signals-dpg` | `exchange-a.local` | postgres, redis, API, UI |
| B | `signals-dpg-b` (settings in `stack-b.env`) | `exchange-b.local` | postgres, redis, API, UI (port 3000) |

`deploy/exchange/docker-compose.yml` is one exchange: front door (TLS), adapter,
registry and Vault. Its registry keeps data in its stack's Postgres and its
adapter caches lookups in its stack's Redis, so it runs through
`signals-dpg/local-setup/docker-compose.exchange.yml` (signals-dpg
`LOCAL_SETUP.md` §8), with signals-dpg cloned next to `exchange-adapter/` (or `EXCHANGE_ADAPTER_DIR` set). The
stacks meet only on the Docker network `exchanges` and trust each other
through the CA in the volume `exchange-tls`.

```sh
cd <parent>/signals-dpg/local-setup
docker network create exchanges                   # once
docker volume create exchange-tls                 # once
docker compose -f docker-compose.exchange.yml build exchange-adapter
docker compose -f docker-compose.exchange.yml up -d
docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
  -f docker-compose.exchange.yml --profile keycloak up -d
curl -s localhost:8092/health     # "service":"exchange-adapter"
```

| Service (container in A / B) | Host port A / B | Purpose |
|---|---|---|
| `exchange-adapter` (`exchange-a-adapter` / `exchange-b-adapter`) | `8092` / `8093` | Adapter; config `deploy/exchange/config/<prefix>.yaml` |
| `exchange-edge` | `8443` / `8444` | Front door on `https://<exchangeId>`: the published documents, schemas, mappings and `/discover` |
| `exchange-registry` | `8094` / `8095` | Sunbird RC v2.1.0, database `registry` in its stack's Postgres; schemas in `deploy/exchange/registry/schemas/` |
| `exchange-vault` | `8200` / `8201` | Vault in dev mode (in memory); root token `exchange-local-root` |
| `exchange-vault-init`, `exchange-keygen`, `exchange-certs`, `exchange-registry-dbinit` | - | One-shot: AppRoles, keyset, the shared CA and this exchange's certificate, registry database |
| `exchange-handshake` | - | `handshake.py`, run on demand (Handshake) |
| `exchange-stub-upstream` | - | Receives the purge unless pointed at signals-search; returns 200 |

Only the front doors are meant for other exchanges. The adapter ports are
published for local testing: `/exchange/v1/caller/` takes unsigned requests.

After the handshake below, send a message from A to B through A's caller:

```sh
curl -s -X POST localhost:8092/exchange/v1/caller/discover \
  -H 'Content-Type: application/json' -d @deploy/exchange/test/discover-a-to-b.json
```

Run all checks (signatures, agreement, suspend, re-admit, remove, purge):

```sh
./deploy/exchange/test/run.sh        # a few minutes; QUICK=1 runs the signature checks only
```

## Handshake

Documents each exchange publishes, with samples, and what `admit` stores:
[HANDSHAKE-DOCUMENTS.md](HANDSHAKE-DOCUMENTS.md).

`handshake.py` connects, suspends and removes other exchanges. It is
OpenAgriNet's federation tool, copied with its user-facing names made
configurable, plus Blue Dots commands (`deploy/exchange/federation/`; origin and
changes in `SOURCE`). Run it as the exchange it acts for:

```sh
docker compose -f docker-compose.exchange.yml run --rm exchange-handshake <command>      # A
docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
  -f docker-compose.exchange.yml run --rm exchange-handshake <command>                  # B
```

| Command | What it does |
|---|---|
| `register` | Creates our own registry entry from the Vault keyset, and one schema pack per item schema signals serves. Create only; re-run after signals adds an item schema. |
| `publish` | Signs and writes our documents: `/.well-known/exchange`, `jwks.json`, `schema-packs.json`, and each item schema under `/schemas/`. Re-run after any change to our entry or to signals' item schemas. |
| `verify --network-id <id>` | Fetches a peer's documents and checks their signature. Changes nothing. |
| `admit --network-id <id> --direction source\|requester --schema-packs <urls\|all>` | Files the peer from its documents and records one direction: `source` = we read from them, `requester` = they may read from us. Run on both sides. Admitting a suspended peer makes it active again. With `source`, `--map <peer pack> <our pack> [<mapping url>]` records how the peer's records are stored here; repeatable. |
| `refresh --network-id <id>` | Re-reads an admitted peer's documents (new key, new revision) |
| `suspend --network-id <id> --direction source\|requester` | Withdraws one direction; with none left the peer is `inactive` and its calls are rejected. Withdrawing `source` purges its records in signals-search. |
| `remove --network-id <id>` | Deletes the peer's entry and purges its records in signals-search |
| `list` | Peers in our registry, with status and directions |

Connect A and B:

| Step | Command (in A's or B's stack) |
|---|---|
| 1 | `register` on A and on B |
| 2 | `publish` on A and on B |
| 3 | On A: `admit --network-id exchange-b.local --direction source --schema-packs all`, then `--direction requester` |
| 4 | On B: the same for `exchange-a.local` |

Every command appends a JSON line (time, command, exchange id, direction,
status before and after, result) to `/var/log/exchange/handshake.log`
in the stack's `exchange-handshake-log` volume.

The handshake reads two values of the deployment from signals-dpg's `.env`:

| Variable | Default | Used for |
|---|---|---|
| `EXCHANGE_CAPABILITY_NAMESPACE` | `exchange` | Namespace of the `SchemaRegistry` capability codes (Blue Dots: `bluedots`) |
| `EXCHANGE_OPERATING_PROFILE` | handshake.py's own | `operatingProfile` in the descriptor (Blue Dots: `BlueDots/v0.1`) |

Changing the namespace on a running exchange leaves the rows written under the
old one in the registry; delete those once.

### Schemas and mappings

Each exchange serves its own item schemas, read from the signals API
(`ITEM_SCHEMAS_URL`, `/api/v1/network/schemas`). `publish` writes a schema file
for every item schema of the network, and advertises in `schema-packs.json` only
those the exchange serves (`served: true`), never copies or exchange-only domains
(R1.9 R9-8): it adds a registry `SchemaRegistry` row for a newly served schema and
sets the row of one no longer served `inactive`.

| Path on `https://<exchangeId>` | Content |
|---|---|
| `/schemas/<network>/<domain>/<item_type>/attributes.yaml` | The item's JSON Schema; this URL is the schema pack |
| `/schemas/<network>/<domain>/<item_type>/context.jsonld` | The pack's name in agreements and in a discover's `schemaContext` |
| `/mappings/...` | Files in `deploy/exchange/mappings/<exchangeId>/` |

When a peer's schema differs from ours, the receiving exchange's Operator writes
a JSONata mapping file (the `jsonmapper` format) from the peer's schema to ours,
places it in `deploy/exchange/mappings/<exchangeId>/`, and records it when
admitting the peer as a source:

```sh
admit --network-id exchange-b.local --direction source --schema-packs all \
  --map https://exchange-b.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml \
        https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml \
        https://exchange-a.local/mappings/exchange-b.local/job_posting_1.0.yaml
```

`deploy/exchange/mappings/mappings_test.go` runs every mapping file on a sample
record (`go test ./deploy/exchange/mappings/`); a file that fails there would stop
the sync of its pack.

The mapping is stored in the source agreement (`federationRole.source.schemaMappings`).
Admitting again replaces the entry for a pack named in `--map` and keeps the others.
A pack without an entry is stored as is under the item type of the same name. The
sync applies the mapping (Sync, below), and stores the copy with the target pack
(`mapTo`) as its `item_schema_url`.

| Rule at `admit --direction source` | Refused with |
|---|---|
| A `--map` target must be an item schema of this exchange's network, served or exchange-only (R1.8) | `not an item schema of this exchange's network` |
| A pack whose item type this network does not have needs `--map` | `this exchange's network has no item schema …; name a target with --map` |
| A pack landing in a domain this network age-gates (`guardian_consent_required`, true when absent) needs the source to state the same for its domain: `ageGatedDomains` in its descriptor, which `publish` writes from the served domains | `… is age-gated here, and … does not state that it age-gates …` |

#### Writing a mapping

| Step | How |
|---|---|
| Input | `{"record": <record>}`: the source's shared record. `item_state` holds its public fields and the masks it shares (R1.6): a private field can only be passed through as its mask, never converted. |
| Output | `item_state` in the target's field names, and `item_locations` |
| Enum values | Map every source value explicitly (`$lookup` on an object). A value the mapping does not know gives no field: when that field is required by the target, the record does not fit (R1.9 G6). Map unknown values to a target value, or refuse them in `required`. |
| Dry run | `go run ./cmd/maptest -mapping <file or URL> -record <record.json> -schema <target item schema.json>` runs `required` and `response` as the sync does and checks the result against the target schema (declared fields, types, enum values, required fields that are not private). Exit status 1 when it does not fit. |
| Sample | A mapping from another item type or version carries `<name>.sample.json` beside it; `go test ./deploy/exchange/mappings/` runs each file on its sample. |

#### Upgrading an item type

| Step | Action |
|---|---|
| 1 | The source exchange serves the new item type (e.g. `job_posting_2.0`) and runs `publish`: the new pack is advertised, the old one is no longer |
| 2 | Each exchange copying from it runs `refresh` (it lists packs it holds that are no longer published), writes a mapping to its own item type, and admits again with `--schema-packs <new pack> --map <new pack> <our pack> <mapping>` |
| 3 | Copies held under the old pack expire at `projectionTtl` or are deleted by the next complete sync; records the source still holds under its old item type are not served or shared (R1.9 Q57) |

The purge calls `DELETE /v1/exchanges/<id>/records` on the discover index (signals-search) with the
`exchange-adapter` service user's API key. It goes to the stack's stub unless
both variables below are set when the command runs:

| Variable | Value |
|---|---|
| `EXCHANGE_DISCOVER_INDEX_URL` | `http://signals-search-api:3100` (signals-search started with `--profile search` in that stack) |
| `EXCHANGE_DISCOVER_INDEX_API_KEY` | That stack's `exchange-adapter` key, printed by `pnpm --filter api db:seed:services` in signals-dpg |

`run.sh` reads A's values as `EXCHANGE_A_DISCOVER_INDEX_URL` and
`EXCHANGE_A_DISCOVER_INDEX_API_KEY`; with both set and A's signals-search running,
it also checks that `remove` on A deletes B's copies from signals-search. B's
purge always goes to B's stub.

## Sync

Each exchange copies the shareable records of every exchange it admitted as a
source into its own signals-search. The Crawler does it, inside the adapter.

```mermaid
sequenceDiagram
  participant CA as Crawler (adapter A)
  participant EB as Front door B
  participant RB as Receiver B
  participant SB as signals-search B
  participant SA as signals-search A
  loop each source pack, each page of 100
    CA->>EB: signed discover: one schemaContext, pagination
    EB->>RB: /exchange/v1/receiver/discover
    RB->>RB: validateSign, checkCrossNetworkRequester
    RB->>SB: POST /v2/discover, Adapter key (sync)
    SB-->>RB: items, meta
    RB-->>CA: signed on_discover: items, meta
    CA->>CA: mapping, when the agreement names one
    CA->>SA: POST /v1/publish (syncRunId, ttlSeconds = projectionTtl)
  end
  CA->>SA: POST /v1/publish complete: true
```

| Part | Where |
|---|---|
| Message between exchanges | The signals-search sync request and response inside a signed Beckn `context`: A sends `message: {intent, pagination: {limit, offset}}`; B calls signals-search `/v2/discover` with its Adapter key, which makes it a sync, and answers signals-search's `message: {items[], meta}` unchanged |
| B's answer | Step `exchangeSync` in the receiver. The item type comes from the one pack in `schemaContext`, which `checkCrossNetworkRequester` has checked against A's agreement, never from the message. |
| A's copy | One run per exchange and pack (`syncRunId`). Records are kept for the source's `projectionTtl`. `complete: true` after a clean walk deletes what B no longer returns; a walk, publish or mapping file that fails sends no `complete`, so nothing is deleted. |
| Mapping | `required`, then `response`, of the agreed mapping file on `{"record": …}`; the result gives `item_state` and `item_locations`. A record that fails is skipped and counted. |
| Expiry | `publish --projection-ttl <seconds>` on the source; locally 3600 |

Crawler settings (`plugins.crawler.config`):

| Setting | Default | Meaning |
|---|---|---|
| `participantId` | - | This exchange's id |
| `federationEnabled` | `false` | `"true"` runs the sync |
| `signingKeyFrom` | `config` | `keyManager`: sign with the keyset of the top-level `plugins.keyManager` (Vault); ADR-0005 |
| `federationSink` | `beckn` | `beckn`: Beckn discover, catalogs published to `discoveryPushUrl`. `discoverIndex`: sync into the discover index (signals-search) |
| `discoverIndexUrl`, `discoverIndexApiKeyEnv` | - | The discover index, and the environment variable holding the `exchange-adapter` key |
| `federationRefreshSeconds` | `900` | Interval for every source exchange |
| `federationRefresh.<exchangeId>` | - | Interval for one exchange |
| `federationPageSize` | `100` | Records per page (signals-search's maximum) |

An exchange is synced again after its interval, never later than half its
`projectionTtl`. The Crawler checks every 30 s (`catalogIntervalSeconds`), and
syncs one exchange at a time. To sync one now:

```sh
curl -s -X POST localhost:8092/crawl/sync -H 'Content-Type: application/json' \
  -d '{"exchangeId":"exchange-b.local"}'     # 202 started; 409 while a sync runs
```

`/crawl/` is on the adapter's internal port only, never on the front door.

`exchangeSync` takes `discoverIndexUrl`, `discoverIndexApiKeyEnv` and
`timeoutSeconds` (default 10). Locally both read the key from
`DISCOVER_INDEX_API_KEY`, set from `EXCHANGE_DISCOVER_INDEX_API_KEY` in each stack;
until it is set, signals-search refuses the calls and nothing is copied. With a
live job posting on B, `run.sh` checks that A holds a copy of each.

## Signing and verification

| Module | Path | Steps |
|---|---|---|
| `exchangeCaller` | `/exchange/v1/caller/` | `addRoute`, `sign`, `validateAckSign` |
| `exchangeReceiver` | `/exchange/v1/receiver/` | `validateSign`, `checkCrossNetworkRequester`, `addRoute`, `signAck` |

| Rejected because | Code | HTTP |
|---|---|---|
| No `Authorization` header | `AUT_SIGNATURE_MISSING` | 401 |
| Body changed after signing, wrong key, expired signature | `AUT_SIGNATURE_INVALID` | 401 |
| Sender or key id not in the registry (never admitted, or removed) | `AUT_SUBSCRIBER_NOT_FOUND` | 401 |
| Sender not `active` (suspended in both directions) | `AUT_KEY_EXPIRED_OR_REVOKED` | 401 |
| `schemaContext` outside the sender's `federationRole.requester` | `AUT_UNAUTHORIZED_ACTION` | 400 |

The receiver caches registry lookups in Redis (keys `registry_lookup_*`) for
`cacheTTL` (60 s locally), so a suspension or removal applies within that time.

## Keys

| Item | Value |
|---|---|
| Vault path | `<vaultPath>/<exchangeId>`; `vaultPath` defaults to `secret/data/keys` (KV v2) |
| Fields | `uniqueKeyID`, `signingPublicKey`, `signingPrivateKey`, `encrPublicKey`, `encrPrivateKey` |
| Adapter login | AppRole from `VAULT_ROLE_ID`, `VAULT_SECRET_ID`; read-only policy on its own path |
| Expired token | The adapter logs in again and retries once |
| Key id in signatures | The keyset's `uniqueKeyID`, `1-<uuid>`: the `osid` of the signing key in our own registry. `register` files it there; a peer's `admit` files it under the same `osid`. |
| Create keys | `exchange-keygen` (in the image): needs `EXCHANGE_ID`, `VAULT_ADDR`, AppRole env; never overwrites; prints the public keys as JSON |

## Exchange settings

| Setting | Where in the config | Upstream default | Exchange value | What it changes |
|---|---|---|---|---|
| `serviceName` | top level | `beckn-adapter` | `exchange-adapter` | `service` in the `/health` response |
| `serviceName` | `plugins.otelsetup.config` | `beckn-onix` | `exchange-adapter` | `service.name` on metrics and traces |
| `metricNamePrefix` | `plugins.otelsetup.config` | empty (names unchanged) | `exchange` | `onix_*` and `beckn_*` metrics are exported as `exchange_*` |
| `namespace` | a module's `payloadStore.config` | `onix` | `exchange` | Redis key prefix `payload:<namespace>:…` |
| `vaultPath` | a module's `keyManager.config` | `secret/data/keys` | `secret/data/keys` | Where keysets are read |
| `disableRemoteRefresh` | `pluginManager.becknConstants` | `false` | `true` | No fetch of upstream protocol constants at startup |

With a setting left out, the adapter behaves exactly as upstream.

## Working with upstream

- Do not delete, move or rename upstream files. A file we delete conflicts
  every time upstream edits it.
- When a new user-facing name carries Beckn, OAN or ONIX, add a setting with
  upstream's value as the default, and set our value in the exchange config.
- Keep internal names (Go module path, packages, identifiers, comments, log
  text) as upstream has them.
- Put exchange files in their own places: `config/exchange-*.yaml`,
  `deploy/exchange/`, `docs/exchange/`.
- Run `make build test` and `make check-names` before pushing. `check-names`
  fails when exchange config or deploy files contain `beckn`, `oan`,
  `openagrinet` or `onix` (copied OpenAgriNet files, upstream config keys and
  Go import paths excepted), or when `config/exchange-adapter.yaml` does not
  set `serviceName` and `metricNamePrefix`.

## Plans

Implementation plans per story are in [`docs/plans/`](../plans/).

## Upstream docs

For everything else, see upstream's docs in the repository root:

- [README.md](../../README.md): overview and architecture
- [SETUP.md](../../SETUP.md): setting up a deployment
- [CONFIG.md](../../CONFIG.md): every config key
