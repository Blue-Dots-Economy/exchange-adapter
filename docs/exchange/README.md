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

`deploy/exchange/docker-compose.yml` is one exchange: front door (TLS), adapter,
registry and OpenBao (signing keys). Its registry keeps data in its stack's
Postgres and its adapter caches lookups in its stack's Redis, so a stack's
compose includes it (with `docker-compose.${EXCHANGE_TOPOLOGY:-solo}.yml`),
behind the `exchange` profile, on by default:

| Stack | Where | What |
|---|---|---|
| signals-dpg | `signals-dpg/local-setup` (`LOCAL_SETUP.md` §8) | signals, search and the exchange |
| aggregator-dpg full stack | `aggregator-dpg/local-setup` (`LOCAL_SETUP.md` §11) | everything, with the console's Exchange pages |
| Two-exchange demo | `aggregator-dpg/local-setup/exchange-demo` (`README.md` there) | two stacks, A (`signals-dpg`) and B (`signals-dpg-b`), on the shared network `bluedots-exchanges` and CA volume `bluedots-exchange-tls` (`EXCHANGE_TOPOLOGY=peer`, `docker-compose.peer.yml`) |

The checkouts sit next to each other (`EXCHANGE_ADAPTER_DIR` overrides this
one's path). The Adapter reads one config template,
`deploy/exchange/config/exchange.yaml`, filled in from the stack's settings by
the `exchange-config` step.

| Service (container in A / B) | Host port A / B | Purpose |
|---|---|---|
| `exchange-adapter` (`exchange-a-adapter` / `exchange-b-adapter`) | `8092` / `8093` | Adapter; config from `deploy/exchange/config/exchange.yaml` |
| `exchange-edge` | `8443` / `8444` | Front door on `https://<exchangeId>`: the published documents, schemas, mappings, `/discover` and the handshake and action paths |
| `exchange-api-front` | `2744` / `2745` | Actions through the Adapter, the rest to signals-api (the API host's ingress in a deployment) |
| `exchange-registry` | `8094` / `8095` | Sunbird RC v2.1.0, database `registry` in its stack's Postgres; schemas in `deploy/exchange/registry/schemas/` |
| `exchange-vault` | `8200` / `8201` | OpenBao 2.6.3, as in the Helm chart: raft storage in the volume `exchange-vault-data`, unsealed by a static seal key in the same volume (local only) |
| `exchange-vault-init`, `exchange-keygen`, `exchange-certs`, `exchange-config`, `exchange-registry-dbinit` | - | One-shot: OpenBao set-up and AppRoles, keyset (never overwritten), the CA and this exchange's certificate, the Adapter config, registry database |
| `exchange-init` (`exchange-a-init` / `exchange-b-init`) | - | One-shot, every start: registers this exchange and publishes it once. Later starts change nothing, unless the published documents carry another key (publishes again); a registry entry with another key stops it with "the key store was reset" |
| `exchange-handshake` | - | `handshake.py`, run on demand, for recovery (profile `tools`) |

Only the front doors are meant for other exchanges. The adapter ports are
published for local testing: `/exchange/v1/caller/` takes unsigned requests.

After the handshake below, send a message from A to B through A's caller (with `EXCHANGE_PEER_URL=https://exchange-b.local` for A, the caller's target):

```sh
curl -s -X POST localhost:8092/exchange/v1/caller/discover \
  -H 'Content-Type: application/json' -d @deploy/exchange/test/discover-a-to-b.json
```

Run all checks against the two-exchange demo (handshake through the APIs, signatures, suspend, resume, remove, sync, purge):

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
documents) are done at first start by the `exchange-init` container, so a new
install is ready for a handshake with no Operator step. Publishing again (a new
item schema, another projection TTL) is the **Publish** button on the same
pages; the Adapter writes the files the front door serves. `handshake.py` keeps
the Release 1 commands for recovery. It is OpenAgriNet's federation tool, copied with
its user-facing names made configurable, plus Blue Dots commands
(`deploy/exchange/federation/`; origin and changes in `SOURCE`). Run it as the
exchange it acts for:

```sh
# in aggregator-dpg/local-setup/exchange-demo, with A and B from its README.md
A run --rm exchange-handshake <command>      # A
B run --rm exchange-handshake <command>      # B
```

| Command | What it does |
|---|---|
| `init` | What `exchange-init` runs: `register`, then `publish` once. When a descriptor with the key store's key is already published it prints `<exchange id> is already published at revision <n>; nothing to do`, so a restart never raises the revision; documents with another key are published again. The projection TTL is `EXCHANGE_PROJECTION_TTL` (default 7200) |
| `register` | Recovery; `exchange-init` does this at first start. Creates our own registry entry from the Vault keyset (signing key, and the X25519 encryption key when the keyset has one), and one schema pack per item schema signals serves. Create only; re-run after signals adds an item schema. |
| `publish` | Recovery; use the console's **Publish**. Signs and writes our documents: `/.well-known/exchange`, `jwks.json` (signing key and the `use: enc` key), and each item schema under `/schemas/`, listed with its SHA-256 in the descriptor's `schemas`. Re-run after any change to our entry or to signals' item schemas. |
| `verify --network-id <id>` | Fetches a peer's documents and checks their signature. Changes nothing. |
| `purge --network-id <id>` | Deletes the records copied from a peer again, after a suspend or remove whose purge failed |
| `admit`, `suspend`, `remove`, `list`, `refresh` | Release 1 commands, kept for recovery. Use the aggregator console instead; do not mix both on one peer. `suspend` here withdraws one direction and leaves the peer `inactive`, which the console cannot resume |

Connect A and B:

| Step | Where |
|---|---|
| 1 | Nothing to run: `exchange-init` registered and published each exchange at first start. Check `docker logs exchange-a-init` (B: `exchange-b-init`), and that **Exchange** → **This exchange** shows Published, revision 1 |
| 2 | Check `https://<exchange id>/.well-known/exchange` answers on each front door |
| 3 | A's aggregator console, **Exchange** → **Connect**: `exchange-b.local`, B's packs and mappings, **Send request** |
| 4 | B's aggregator console, **Exchange** → **Requests**: **Approve** |
| 5 | For B to copy from A: the same with the roles swapped |

`deploy/exchange/test/run.sh` runs these steps through the APIs. It needs a
client-credentials token per exchange from a client the Adapter allows (see its header).

### Schemas and mappings

Each exchange serves its own item schemas, read from the signals API
(`SIGNALS_API_URL`, `/api/v1/network/schemas`). `publish` writes a schema file
for every item schema of the network, and lists in the descriptor's `schemas` only
those the exchange serves (`served: true`), never copies or exchange-only domains
(R1.9 R9-8): it adds a registry `SchemaRegistry` row for a newly served schema and
sets the row of one no longer served `inactive`.

| Path on `https://<exchangeId>` | Content |
|---|---|
| `/schemas/<network>/<domain>/<item_type>/attributes.yaml` | The item's JSON Schema; this URL is the schema pack |
| `/schemas/<network>/<domain>/<item_type>/context.jsonld` | The pack's name in agreements and in a discover's `schemaContext` |
| `/mappings/<peer>/<file>` | Mappings saved in the console (written by the Adapter into the published volume, served first), else files placed in `deploy/exchange/mappings/<exchangeId>/` |

When a peer's schema differs from ours, the receiving exchange's Operator writes
the mapping (JSONata, the `jsonmapper` format) from the peer's schema to ours in
the console's mapping editor ([OPERATOR-CONSOLE.md](OPERATOR-CONSOLE.md)): Check
compiles it, Test runs it on one record, and saving writes the text on our front
door as a new file `mappings/<peer>/<item type>-<UTC time>.<yaml|json>` and
records its URL in the agreement. No file is placed by hand and no restart is
needed. For recovery, the Release 1 route is to place a file in
`deploy/exchange/mappings/<exchangeId>/` and record its URL when admitting the
peer as a source:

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
| 1 | The source exchange serves the new item type (e.g. `job_posting_2.0`) and presses **Publish** in its console: the new pack is advertised, the old one is no longer |
| 2 | Each exchange copying from it opens **Connect** → **Check**, ticks the new pack, chooses **Our schema** and writes the mapping in the editor (Check, Test on a sample record), then **Send request**; the source's network admin approves. **Edit** under the exchange's **Data flow** changes a mapping later |
| 3 | Copies held under the old pack expire at `projectionTtl` or are deleted by the next complete sync; records the source still holds under its old item type are not served or shared (R1.9 Q57) |

The scripts remain for recovery (R2.10 D11): `publish`, `refresh` (it lists packs held that are no longer published) and `admit --schema-packs <new pack> --map <new pack> <our pack> <mapping URL>`. Do not mix both routes on one peer.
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

`/crawl/` is on the adapter's internal port only, never on the front door. A network admin starts the same sync with **Sync now** in the aggregator console (Operator API `POST /exchange/v1/operator/exchanges/{id}/sync`).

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
| Action entry forwarding a user's perform or update-status to signals-dpg | `x-exchange-service-token: Bearer <token>`; the user's own headers are passed unchanged |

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
API host's ingress on a local stack: the perform paths (`/api/v1/action/perform`,
`/perform/bulk`) and `/api/v1/action/update-status` go to the Adapter, the rest
to signals-api; preflights go to signals-api. The web app's API URL points
at it (signals-dpg `local-setup/ui-config.a.js` and `ui-config.b.js`).

| Stack | Front | Web app config |
|---|---|---|
| A | `http://localhost:2744` (`EXCHANGE_API_FRONT_PORT`, default) | `UI_CONFIG_JS=./ui-config.a.js` |
| B | `http://localhost:2745` (`EXCHANGE_API_FRONT_PORT=2745`) | `UI_CONFIG_JS=./ui-config.b.js` |

signals-api also needs `EXCHANGE_ACTIONS_ENABLED=true`; until then an action on
a copy is refused `EXCHANGE_ACTIONS_DISABLED`.

## Consent, status and contact between exchanges (R2.4-R2.5)

A user on exchange A applies to (or connects with) a record B holds; B's owner
answers. Plan and contracts: `docs/plans/R2.4-R2.5-*`. Where the plan and the
code differ, the code is described here.

### Consent (R2.4)

Each side shows a detailed notice and records the consent of its own user only.

| Side | When | Consent row (`consent_record`) |
|---|---|---|
| A, the user who acts | Perform on a copy (apply or connect). The dialog shows the exchange notice; the tick box stays locked until it is read to the end | `action_stage = exchange_initiate`, `action_id` = the copy row, `metadata.exchange` = B's id. Same transaction as the copy row. The local `initiate` row is not written in addition |
| B, the record owner | Every response to a request from another exchange (any status except `cancelled`, so a reject too). Same notice and read-then-tick | `action_stage = exchange_accept`, `action_id`, `metadata.exchange` = A's id. Same transaction as the status change. The local `accept` row is not written in addition |

- Consent is recorded locally only. Nothing about it is sent to the other
  exchange, and B's peer route writes no consent row for A's user.
- Without the tick: `CONSENT_REQUIRED`. With no statement configured for the
  action type: `CONSENT_VERSION_UNCONFIGURED` (409). Nothing is created or sent in
  either case.
- A local action (same exchange) is unchanged.

Config, in the network's consent file (`examples/schemas/blue_dot/consent.json`),
under `actions.<action type>` (`apply`, `connect`), next to `initiate` and `accept`:

| Key | Content |
|---|---|
| `exchange_initiate` | Notice for A's user. `current_version` and `versions[]` |
| `exchange_accept` | Notice for B's owner. Same shape |
| `versions[].statement` | The tick-box label (required) |
| `versions[].title`, `versions[].content` | The full notice (markdown). Given together. When present, the dialog shows it and the tick unlocks after it is read |
| `__COUNTERPARTY__`, `__EXCHANGE__` | Filled in all three texts: the other side's domain noun, and the other exchange's id |

The notice text in the example file is a draft for legal review. It has no
retention period, deletion route or grievance contact yet.

### Status, cancel and contact (R2.5)

B's owner responds in signals-dpg B. The Adapters carry the result to A.

| Step | Who | What |
|---|---|---|
| 1 | Web app B → Adapter B → signals-dpg B | `POST /api/v1/action/update-status`. signals-dpg stores the status and adds an `exchange` block to the answer |
| 2 | Adapter B → front door A `/on_status` | Signed, encrypted `on_status`: `action_id`, `action_status`, `update_count`, and the owner's contact only when the status is in `reveals_pii_on_status` (`accepted`, `completed` in `blue_dot`) |
| 3 | Adapter A → signals-dpg A | The status is written to the copy row (a newer `update_count` only). The contact is stored encrypted |
| 4 | Adapter A → front door B `/update` | Only the first time A applies a reveal status: A's user's contact, signed and encrypted. B refuses it (`CONTACT_NOT_REVEALED`) unless its row is in a reveal status. B stores it encrypted |

| Case | Behaviour |
|---|---|
| Contact before acceptance | Not sent by either side. The contact-details route answers `PII_NOT_REVEALED` while the status does not reveal |
| Contact after acceptance | Each side sees the other's contact through `GET /api/v1/action/:action_id/contact-details`; every view is audited |
| A's user withdraws (cancel) | Sent to B at `/cancel` while the request is unanswered. B answers `on_cancel`; A's row changes only on that answer. Once B answered, B refuses it `RECEIVER_ALREADY_ACTED` and A's row does not change. A also refuses at once when it already holds B's answer |
| Status change on a copy row without the Adapter | `409 EXCHANGE_ACTION_NOT_LOCAL` |
| Row that does not belong to the peer | `NOT_EXCHANGE_ROW` |
| Peer not admitted, or no encryption key published | Not sent: `EXCHANGE_NOT_ADMITTED`. A cancel that cannot reach B: `EXCHANGE_UNAVAILABLE`, row unchanged |

The action entry never logs the update-status bodies, which carry contact details. The receiver logs each message it receives at `info` (module `exchangeReceiver`, with a `body` field); in it `message.action` is the encrypted envelope.

### End-to-end encryption between Adapters

Every action message (`confirm`, `on_confirm`, `on_status`, `update`, `cancel`,
`on_cancel`) carries its `message.action` encrypted to the receiving exchange.
`context` stays in clear for routing, the signature check and the agreement check,
and the Beckn signature covers the ciphertext. `message.error` stays in clear (a
code and a message, no personal data). Front doors, proxies and their logs see
ciphertext only; only the two Adapters read the payload.

| Item | Value |
|---|---|
| Envelope | `{"alg": "HPKE-X25519-SHA256-AES256GCM", "kid", "enc", "ct"}` in place of `message.action` |
| Cipher | HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; fresh ephemeral key per message; `info` = `bluedots-exchange-action-v1` |
| Bound to | `senderId\|receiverId\|transactionId\|messageId\|action` as associated data, so a ciphertext cannot be moved to another message |
| Key published | In the signed JWKS (`/.well-known/jwks.json`) as `{"kty": "OKP", "crv": "X25519", "use": "enc", "kid", "x"}`, and in the registry entry as a key with `alg: x25519`. The sender reads it through the registry's `EncrPublicKey` lookup. The key comes from the Vault keyset (`encrPublicKey`) |
| No key for the receiver | The message is not sent: `EXCHANGE_NOT_ADMITTED` (retried, since the key may not be published yet) |
| Unknown `kid`, or the payload does not open or check | The receiver answers NACK `ENCRYPTION_FAILED`. The sender retries it, as the key may have rotated |
| Plain-text fallback | None |

### Retries

A message that gets no answer is kept in the Adapter's Redis and sent again;
the same `action_id` and `update_count` go out each time, so the other exchange
applies it once.

| Message | Queued when | Not queued |
|---|---|---|
| `on_status` (B → A) | A did not acknowledge | B's owner's answer stands whatever becomes of it |
| `update` (A → B) | B did not acknowledge | - |
| `confirm` (A → B) | The copy row is still `requested` | - |
| `cancel` (A → B) | Never queued: the user sees `EXCHANGE_UNAVAILABLE` and can try again | - |

First retry after 30 s, then twice as long each time up to 1 hour between
tries, for 24 hours; after that the message is given up and a warning is logged
(`… is not delivered after 24h0m0s; given up`). The worker looks every 15 s and
several Adapters may share one Redis. A job's payload is encrypted to this
exchange's own key, so Redis holds nothing readable; only the kind, the peer and
the `action_id` are in clear.

### Contact at rest

A contact received from the other exchange is stored on an `action_events` row
of the action, in `event_payload.exchange_contact`, encrypted with the
exchange's `SIGNALS_PII_KEY` (AES-256-GCM, value starts with `v1:`). It is read
back only for the contact-details route and is never logged.

### Known limits

| Limit | Status |
|---|---|
| Retiring a profile on A does not reach B; a record retired on B reaches A only as its copy disappearing at the next sync | Known limit in R2 |
| A contact change after acceptance is not resent | Known limit in R2 |
| A received contact is kept as long as its action row | Contact retention and deletion is a proposal (plan, "Contact retention and deletion"), not built |
| Withdrawing consent after contact was shared | Not built. A user can withdraw only before B answers. Full DPDP handling is backlog #34 |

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
