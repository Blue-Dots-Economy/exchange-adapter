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
stacks meet only on the Docker network `bluedots-exchanges` and trust each other
through the CA in the volume `bluedots-exchange-tls`.

```sh
cd <parent>/signals-dpg/local-setup
docker network create bluedots-exchanges          # once
docker volume create bluedots-exchange-tls        # once
docker compose -f docker-compose.exchange.yml build exchange-adapter
docker compose -f docker-compose.exchange.yml up -d
docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
  -f docker-compose.exchange.yml --profile keycloak up -d
curl -s localhost:8092/health     # "service":"bluedots-exchange-adapter"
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

Run all checks (handshake through the APIs, signatures, suspend, resume, remove, sync, purge):

```sh
./deploy/exchange/test/run.sh        # a few minutes; QUICK=1 runs the signature checks only
```

## Handshake

Documents each exchange publishes, with samples, and what `admit` stores:
[HANDSHAKE-DOCUMENTS.md](HANDSHAKE-DOCUMENTS.md).

Connecting to another exchange, approving its requests, and suspending,
resuming or removing an agreement go through the **Exchange** pages of the
aggregator-dpg console, which call the Adapter's Operator APIs:
[OPERATOR-CONSOLE.md](OPERATOR-CONSOLE.md). The other exchange's network admin
approves a request before any data flows, and every change is recorded
as a `HandshakeEvent` in the registry.

`register` and `publish` (this exchange's own registry entry and published
documents) are the **Publish** action on the same pages; the Adapter writes the
files the front door serves. `handshake.py` keeps the Release 1 commands for
recovery. It is OpenAgriNet's federation tool, copied with
its user-facing names made configurable, plus Blue Dots commands
(`deploy/exchange/federation/`; origin and changes in `SOURCE`). Run it as the
exchange it acts for:

```sh
docker compose -f docker-compose.exchange.yml run --rm exchange-handshake <command>      # A
docker compose -p signals-dpg-b --env-file .env --env-file stack-b.env \
  -f docker-compose.exchange.yml run --rm exchange-handshake <command>                  # B
```

| Command | What it does |
|---|---|
| `register` | Recovery; the console's **Publish** does this the first time. Creates our own registry entry from the Vault keyset, and one schema pack per item schema signals serves. Create only; re-run after signals adds an item schema. |
| `publish` | Recovery; use the console's **Publish**. Signs and writes our documents: `/.well-known/exchange`, `jwks.json`, `schema-packs.json`, and each item schema under `/schemas/`. Re-run after any change to our entry or to signals' item schemas. |
| `verify --network-id <id>` | Fetches a peer's documents and checks their signature. Changes nothing. |
| `purge --network-id <id>` | Deletes the records copied from a peer again, after a suspend or remove whose purge failed |
| `admit`, `suspend`, `remove`, `list`, `refresh` | Release 1 commands, kept for recovery. Use the aggregator console instead; do not mix both on one peer. `suspend` here withdraws one direction and leaves the peer `inactive`, which the console cannot resume |

Connect A and B:

| Step | Where |
|---|---|
| 1 | A's and B's aggregator console, **Exchange** → **This exchange**: **Publish** |
| 2 | Check `https://<exchange id>/.well-known/exchange` answers on each front door |
| 3 | A's aggregator console, **Exchange** → **Connect**: `exchange-b.local`, B's packs and mappings, **Send request** |
| 4 | B's aggregator console, **Exchange** → **Requests**: **Approve** |
| 5 | For B to copy from A: the same with the roles swapped |

`deploy/exchange/test/run.sh` runs these steps through the APIs. It needs a
client-credentials token per exchange from a client the Adapter allows (see its header).

### Schemas and mappings

Each exchange serves its own item schemas, read from the signals API
(`SIGNALS_API_URL`, `/api/v1/network/schemas`). `publish` writes a schema file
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

The purge calls `DELETE /v1/exchanges/<id>/records` on signals-search with the
Adapter's Keycloak token (client `exchange-adapter`; see Adapter service auth).
It goes to the stack's stub unless `EXCHANGE_SIGNALS_SEARCH_URL` is set when the
command runs:

| Variable | Value |
|---|---|
| `EXCHANGE_SIGNALS_SEARCH_URL` | `http://signals-search-api:3100` (signals-search started with `--profile search` in that stack) |
| `EXCHANGE_ADAPTER_CLIENT_SECRET` | The `exchange-adapter` client secret of that stack's Keycloak (local realm: `exchange-adapter-dev-secret-change-me`) |
| `EXCHANGE_KEYCLOAK_TOKEN_URL` | Only when the token endpoint is not `http://keycloak:8080/realms/bluedots/protocol/openid-connect/token` |

`run.sh` reads A's signals-search URL as `EXCHANGE_A_SIGNALS_SEARCH_URL`; with it
set and A's signals-search running, it also checks that `remove` on A deletes B's
copies from signals-search. B's purge always goes to B's stub.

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
| `federationSink` | `beckn` | `signalsSearch`: publish to signals-search |
| `signalsSearchUrl` | - | signals-search |
| `tokenUrl`, `clientId`, `clientSecretEnv` | - | The Adapter's Keycloak token for signals-search (client credentials, client `exchange-adapter`); `clientSecretEnv` names the environment variable holding the secret. The same three settings serve every Adapter call to signals-dpg and signals-search; no `x-api-key` is sent |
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

`exchangeSync` takes `signalsSearchUrl`, the token settings above and
`timeoutSeconds` (default 10). Locally both read the client secret from
`EXCHANGE_ADAPTER_CLIENT_SECRET`, set the same way in each stack; until it is set,
signals-search refuses the calls and nothing is copied. With a
live job posting on B, `run.sh` checks that A holds a copy of each.

## Adapter service auth

Every call the Adapter makes to signals-dpg or signals-search carries a Keycloak
client-credentials token of the client `exchange-adapter` (decided 2026-12-22).
No API key and no instance HMAC.

| Caller | Header |
|---|---|
| Sync (`/v2/discover`), publish and purge on signals-search | `Authorization: Bearer <token>` |
| Peer route and update-status on signals-dpg | `Authorization: Bearer <token>` |
| Action entry forwarding a user's perform to signals-dpg | `x-exchange-service-token: Bearer <token>`; the user's own headers are passed unchanged |

| Setting | Where | Value locally |
|---|---|---|
| `tokenUrl`, `clientId`, `clientSecretEnv` | Every module that calls signals services (YAML anchor `serviceToken`) | `http://keycloak:8080/realms/bluedots/protocol/openid-connect/token`, `exchange-adapter`, `EXCHANGE_ADAPTER_CLIENT_SECRET` |
| `KEYCLOAK_SERVICE_CLIENT_IDS` | signals-api | includes `exchange-adapter` |
| `KEYCLOAK_ISSUER_URL`, `KEYCLOAK_JWKS_URL`, `EXCHANGE_ADAPTER_CLIENT_ID` | signals-search | the realm's browser-facing issuer, its internal JWKS URL, `exchange-adapter` |

The token's issuer must be the one signals-dpg and signals-search check (the
browser-facing Keycloak URL). The local Keycloak pins it with `KC_HOSTNAME`
(signals-dpg `local-setup/docker-compose.yml`), so a token fetched from
`http://keycloak:8080` carries it too.

## Actions across exchanges

A user on exchange A acts on a copy of a record held by exchange B (R2.1-R2.3;
plan and contracts in `docs/plans/R2.1-R2.3-*`). Every exchange runs both sides.

| Step | Who | What |
|---|---|---|
| 1 | Web app → Adapter A action entry | `POST /api/v1/action/perform` or `/perform/bulk`, through the API host's ingress (locally the API front, below) |
| 2 | Adapter A → signals-dpg A | The same request plus the Adapter's token. A local target is performed as before; for a copy, signals-dpg A runs the user's checks, stores a `requested` copy row and answers with the prepared request |
| 3 | Adapter A → front door B `/confirm` | Signed Beckn `confirm`, `transactionId` = the copy row's `action_id`, target mapped back to B's pack, source network = A's exchange id |
| 4 | Adapter B → signals-dpg B peer route | After the signature, the agreement (A a requester of the pack) and a lock on (A, `action_id`) |
| 5 | Adapter B → Adapter A | Signed `on_confirm` in the same HTTP answer |
| 6 | Adapter A → signals-dpg A update-status | B's status written to the copy row, or `failed` with B's code |
| 7 | Adapter A → web app | The answer with the prepared request removed |

Repeats are answered once: B stores the action under A's `action_id`. If B does
not answer, the copy row stays `requested` and the app shows "Pending".

### Local API front

`exchange-api-front` (nginx, `edge/api-front.conf.template`) stands in for the
API host's ingress on a local stack: the two perform paths go to the Adapter, the
rest to signals-api; preflights go to signals-api. The web app's API URL points
at it (signals-dpg `local-setup/ui-config.a.js` and `ui-config.b.js`).

| Stack | Front | Web app config |
|---|---|---|
| A | `http://localhost:2744` (`EXCHANGE_API_FRONT_PORT`, default) | `UI_CONFIG_JS=./ui-config.a.js` |
| B | `http://localhost:2745` (`EXCHANGE_API_FRONT_PORT=2745`) | `UI_CONFIG_JS=./ui-config.b.js` |

signals-api also needs `EXCHANGE_ACTIONS_ENABLED=true`; until then an action on
a copy is refused `EXCHANGE_ACTIONS_DISABLED`.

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
| `serviceName` | top level | `beckn-adapter` | `bluedots-exchange-adapter` | `service` in the `/health` response |
| `serviceName` | `plugins.otelsetup.config` | `beckn-onix` | `bluedots-exchange-adapter` | `service.name` on metrics and traces |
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
