# Exchange Adapter

## What this is

This repository is a fork of the OAN network adapter
([OpenAgriNet/network-adapter](https://github.com/OpenAgriNet/network-adapter)),
used as an exchange adapter. Every message between exchanges is signed by the
sender and verified by the receiver. Signing keys are held in Vault; public keys
are published in a Sunbird RC registry.

The code is upstream's. Names a user or operator sees come from config (see
Exchange settings), so the code keeps upstream's names as defaults. This page
covers the exchange code of this repository; the documents each exchange
publishes are in [HANDSHAKE-DOCUMENTS.md](HANDSHAKE-DOCUMENTS.md).

| Path | What |
|---|---|
| `deploy/exchange/docker-compose.yml` | One exchange: front door (TLS), Adapter, registry, OpenBao. A stack's compose includes it |
| `deploy/exchange/config/exchange.yaml` | The Adapter config template, filled in from the stack's settings by `exchange-config` |
| `deploy/exchange/federation/` | `handshake.py` and `exchange-keygen` (origin and changes in `SOURCE`) |
| `deploy/exchange/mappings/` | Example mappings and their sample records |
| `deploy/exchange/test/run.sh` | All checks against two running exchanges (handshake, signatures, suspend, resume, remove, sync, purge); `QUICK=1` runs the signature checks only |

## Handshake

Each exchange's network admin connects, approves, suspends, resumes and removes
agreements through the Adapter's Operator APIs (`/exchange/v1/operator/`),
which a console calls. Every change is recorded as a `HandshakeEvent` in the
registry. The other exchange approves a request before any data flows.

At every start the `exchange-init` container runs `handshake.py init`: it
registers this exchange and publishes it once. `handshake.py` also keeps the
command-line route, for recovery:

| Command | What it does |
|---|---|
| `init` | `register`, then `publish` once. When a descriptor with the key store's key is already published it prints `<exchange id> is already published at revision <n>; nothing to do`; documents with another key are published again. Projection TTL: `EXCHANGE_PROJECTION_TTL` (default 7200) |
| `register` | Creates our own registry entry from the Vault keyset (signing key, and the X25519 encryption key when the keyset has one), and one schema pack per item schema the exchange serves. Create only |
| `publish` | Signs and writes our documents: `/.well-known/exchange`, `jwks.json` (signing key and the `use: enc` key), and each item schema under `/schemas/`, listed with its SHA-256 in the descriptor's `schemas` |
| `verify --network-id <id>` | Fetches a peer's documents and checks their signature. Changes nothing |
| `purge --network-id <id>` | Deletes the records copied from a peer, after a suspend or remove whose purge failed |
| `admit`, `suspend`, `remove`, `list`, `refresh` | Command-line agreements, for recovery. Do not mix them with the Operator APIs on one peer. `suspend` here withdraws one direction and leaves the peer `inactive`, which the Operator APIs cannot resume |

The purge calls `DELETE /v1/exchanges/<id>/records` on signals-search with the
Adapter's token (Adapter service auth). It goes to the stack's stub unless
`EXCHANGE_SIGNALS_SEARCH_URL` is set when the command runs;
`EXCHANGE_KEYCLOAK_TOKEN_URL` overrides the token endpoint.

### Schemas and mappings

Each exchange serves its own item schemas, read from the signals API
(`SIGNALS_API_URL`, `/api/v1/network/schemas`). `publish` writes a schema file
for every item schema of the network, and lists in the descriptor only those the
exchange serves (`served: true`).

| Path on `https://<exchangeId>` | Content |
|---|---|
| `/schemas/<network>/<domain>/<item_type>/attributes.yaml` | The item's JSON Schema; this URL is the schema pack |
| `/schemas/<network>/<domain>/<item_type>/context.jsonld` | The pack's name in agreements and in a discover's `schemaContext` |
| `/mappings/<peer>/<file>` | Mappings saved through the Operator API (a new file `<item type>-<UTC time>.<yaml\|json>` per save), else files placed in `deploy/exchange/mappings/<exchangeId>/` |

When a peer's schema differs from ours, the receiving exchange maps it (JSONata,
the `jsonmapper` format) from the peer's schema to ours. The mapping is stored in
the source agreement (`federationRole.source.schemaMappings`); a pack without one
is stored as is under the item type of the same name. The sync applies it and
stores the copy with the target pack (`mapTo`) as its `item_schema_url`.

| Step | How |
|---|---|
| Input | `{"record": <record>}`: the source's shared record. `item_state` holds its public fields and the masks it shares: a private field can only be passed through as its mask |
| Output | `item_state` in the target's field names, and `item_locations` |
| Enum values | Map every source value explicitly (`$lookup` on an object). A value the mapping does not know gives no field; when the target requires that field, the record does not fit |
| Check | `POST /exchange/v1/operator/mappings/check` compiles a mapping as the sync would |
| Test | `POST /exchange/v1/operator/mappings/test` runs it on one live record of the peer, or on a `sample` record sent with the call |
| Dry run | `go run ./cmd/maptest -mapping <file or URL> -record <record.json> -schema <target item schema.json>`; exit status 1 when the result does not fit |
| Samples | `go test ./deploy/exchange/mappings/` runs each mapping file on its `<name>.sample.json` |

| Rule when a pack is admitted as a source | Refused with |
|---|---|
| A mapping target must be an item schema of this exchange's network | `not an item schema of this exchange's network` |
| A pack whose item type this network does not have needs a mapping | `this exchange's network has no item schema …; name a target with --map` |
| A pack landing in a domain this network age-gates needs the source to age-gate its domain too (`ageGatedDomains` in its descriptor) | `… is age-gated here, and … does not state that it age-gates …` |

## Sync

Each exchange copies the shareable records of every exchange it admitted as a
source into its own signals-search. The Crawler does it, inside the Adapter.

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
    Note over RB: validateSign, checkCrossNetworkRequester
    RB->>SB: POST /v2/discover, Adapter token (sync)
    SB-->>RB: items, meta
    RB-->>CA: signed on_discover: items, meta
    Note over CA: mapping, when the agreement names one
    CA->>SA: POST /v1/publish (syncRunId, ttlSeconds = projectionTtl)
  end
  CA->>SA: POST /v1/publish complete: true
```

| Part | Where |
|---|---|
| B's answer | Step `exchangeSync` in the receiver. The item type comes from the one pack in `schemaContext`, checked against A's agreement, never from the message |
| A's copy | One run per exchange and pack (`syncRunId`). Records are kept for the source's `projectionTtl`. `complete: true` after a clean walk deletes what B no longer returns; a walk, publish or mapping that fails sends no `complete`, so nothing is deleted |
| Mapping | `required`, then `response`, of the agreed mapping on `{"record": …}`. A record that fails is skipped and counted |
| Schema check | Before copying, the Crawler checks each pack's schema against the SHA-256 the source published. A breaking change, or too many failing records, pauses that pack (`sync_paused` in History) until the Operator API resumes it |

Crawler settings (`plugins.crawler.config`):

| Setting | Default | Meaning |
|---|---|---|
| `participantId` | - | This exchange's id |
| `federationEnabled` | `false` | `"true"` runs the sync |
| `signingKeyFrom` | `config` | `keyManager`: sign with the keyset of `plugins.keyManager` (Vault); ADR-0005 |
| `federationSink` | `beckn` | `signalsSearch`: publish to signals-search |
| `signalsSearchUrl` | - | signals-search |
| `tokenUrl`, `clientId`, `clientSecretEnv` | - | The Adapter's token (Adapter service auth) |
| `federationRefreshSeconds` | `900` | Interval for every source exchange |
| `federationRefresh.<exchangeId>` | - | Interval for one exchange |
| `federationPageSize` | `100` | Records per page (signals-search's maximum) |
| `catalogIntervalSeconds` | `30` | How often the Crawler checks what is due |

An exchange is synced again after its interval, never later than half its
`projectionTtl`, one exchange at a time. To sync one now:

```sh
curl -s -X POST localhost:8092/crawl/sync -H 'Content-Type: application/json' \
  -d '{"exchangeId":"exchange-b.local"}'     # 202 started; 409 while a sync runs
```

`/crawl/` is on the Adapter's internal port only. The Operator API's
`POST /exchange/v1/operator/exchanges/{id}/sync` starts the same sync.

## Adapter service auth

Every call the Adapter makes to signals-dpg or signals-search carries a Keycloak
client-credentials token of the client `exchange-adapter`. No API key.

| Call | Header |
|---|---|
| Sync (`/v2/discover`), publish and purge on signals-search | `Authorization: Bearer <token>` |
| Peer route and update-status on signals-dpg | `Authorization: Bearer <token>` |
| Action entry forwarding a user's request to signals-dpg | `x-exchange-service-token: Bearer <token>`; the user's own headers pass unchanged |

`tokenUrl`, `clientId` and `clientSecretEnv` are set in every module that calls
these services (YAML anchor `serviceToken`); the secret is read from
`EXCHANGE_ADAPTER_CLIENT_SECRET`. The token's issuer must be the one signals-dpg
and signals-search check.

## Action messages

A user on exchange A acts on a copy of a record held by exchange B. The Adapter's
action entry takes the user's request, signals-dpg prepares it, and the Adapters
carry it as signed Beckn messages:

| Message | From → to | Carries |
|---|---|---|
| `confirm` / `on_confirm` | A → B, answered in the same call | The action, `transactionId` = A's `action_id` |
| `on_status` | B → A | B's status, and B's contact when the status reveals it |
| `update` | A → B | A's user's contact, once, after a revealing status |
| `cancel` / `on_cancel` | A → B | A withdraws before B answers |

Every message's `message.action` is encrypted to the receiving exchange; `context`
stays in clear for routing and checks, and the signature covers the ciphertext.

| Item | Value |
|---|---|
| Envelope | `{"alg": "HPKE-X25519-SHA256-AES256GCM", "kid", "enc", "ct"}` in place of `message.action` |
| Cipher | HPKE (RFC 9180) base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; `info` = `bluedots-exchange-action-v1` |
| Bound to | `senderId\|receiverId\|transactionId\|messageId\|action` as associated data |
| Receiver's key | The `use: enc` key in its signed JWKS and registry entry (`EncrPublicKey` lookup) |
| No key for the receiver | Not sent: `EXCHANGE_NOT_ADMITTED` |
| Payload does not open | NACK `ENCRYPTION_FAILED` |

| Message | Retried when | Schedule |
|---|---|---|
| `on_status`, `update`, `confirm` | No acknowledgement (`confirm` while the action is still `requested`) | Kept in the Adapter's Redis, encrypted to this exchange's own key. First retry after 30 s, then doubling up to 1 hour, for 24 hours |
| `cancel` | Never: the user sees `EXCHANGE_UNAVAILABLE` | - |

## Signing and verification

| Module | Path | Steps |
|---|---|---|
| `exchangeCaller` | `/exchange/v1/caller/` | `addRoute`, `sign`, `validateAckSign` |
| `exchangeReceiver` | `/exchange/v1/receiver/` | `validateSign`, `checkCrossNetworkRequester`, `addRoute`, `signAck` |

| Rejected because | Code | HTTP |
|---|---|---|
| No `Authorization` header | `AUT_SIGNATURE_MISSING` | 401 |
| Body changed after signing, wrong key, expired signature | `AUT_SIGNATURE_INVALID` | 401 |
| Sender or key id not in the registry | `AUT_SUBSCRIBER_NOT_FOUND` | 401 |
| Sender not `active` | `AUT_KEY_EXPIRED_OR_REVOKED` | 401 |
| `schemaContext` outside the sender's `federationRole.requester` | `AUT_UNAUTHORIZED_ACTION` | 400 |

The receiver caches registry lookups in Redis (`registry_lookup_*`) for
`cacheTTL`, so a suspension or removal applies within that time.

## Keys

| Item | Value |
|---|---|
| Vault path | `<vaultPath>/<exchangeId>`; `vaultPath` defaults to `secret/data/keys` (KV v2) |
| Fields | `uniqueKeyID`, `signingPublicKey`, `signingPrivateKey`, `encrPublicKey`, `encrPrivateKey` |
| Adapter login | AppRole from `VAULT_ROLE_ID`, `VAULT_SECRET_ID`; read-only policy on its own path |
| Expired token | The Adapter logs in again and retries once |
| Key id in signatures | The keyset's `uniqueKeyID`, `1-<uuid>`: the `osid` of the signing key in our own registry |
| Create keys | `exchange-keygen`: needs `EXCHANGE_ID`, `VAULT_ADDR`, AppRole env; never overwrites; prints the public keys as JSON |

## Exchange settings

| Setting | Where in the config | Upstream default | Exchange value | What it changes |
|---|---|---|---|---|
| `serviceName` | top level | `beckn-adapter` | `bluedots-exchange-adapter` | `service` in the `/health` response |
| `serviceName` | `plugins.otelsetup.config` | `beckn-onix` | `bluedots-exchange-adapter` | `service.name` on metrics and traces |
| `metricNamePrefix` | `plugins.otelsetup.config` | empty | `exchange` | `onix_*` and `beckn_*` metrics are exported as `exchange_*` |
| `namespace` | a module's `payloadStore.config` | `onix` | `exchange` | Redis key prefix `payload:<namespace>:…` |
| `vaultPath` | a module's `keyManager.config` | `secret/data/keys` | `secret/data/keys` | Where keysets are read |
| `disableRemoteRefresh` | `pluginManager.becknConstants` | `false` | `true` | No fetch of upstream protocol constants at startup |

With a setting left out, the Adapter behaves exactly as upstream.

## Working with upstream

- Do not delete, move or rename upstream files. A file we delete conflicts
  every time upstream edits it.
- When a new user-facing name carries Beckn, OAN or ONIX, add a setting with
  upstream's value as the default, and set our value in the exchange config.
- Keep internal names (Go module path, packages, identifiers, comments, log
  text) as upstream has them.
- Put exchange files in their own places: `config/exchange-*.yaml`,
  `deploy/exchange/`, `docs/exchange/`.
- Run `make build test` and `make check-names` before pushing.

## Related

| What | Where |
|---|---|
| Implementation plans per story | [`docs/plans/`](../plans/) |
| Upstream docs | [README.md](../../README.md), [SETUP.md](../../SETUP.md), [CONFIG.md](../../CONFIG.md) |
| The console's Exchange pages | aggregator-dpg `docs/exchange/OPERATOR-CONSOLE.md` |
| Running two exchanges locally | aggregator-dpg `local-setup/exchange-demo/README.md` |
