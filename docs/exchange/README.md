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

`deploy/exchange/docker-compose.yml` runs this Blue Dots instance's exchange,
`exchange-a.local`. A test peer, `exchange-b.local`, starts with
`--profile exchange-peer`. Each exchange has its own front door (TLS), adapter
and registry; they share Vault and a local CA. The registries keep their data
in the Blue Dots Postgres and the adapters cache lookups in the Blue Dots Redis,
so the stack runs through `signals-dpg/local-setup/docker-compose.exchange.yml`
(signals-dpg `LOCAL_SETUP.md` §8), with signals-dpg cloned next to
`bluedots-exchange/`:

```sh
cd <parent>/signals-dpg/local-setup
docker compose -f docker-compose.exchange.yml build exchange-a-adapter
docker compose -f docker-compose.exchange.yml --profile exchange-peer up -d
curl -s localhost:8092/health     # "service":"bluedots-exchange-adapter"
```

| Service | Host port | Purpose |
|---|---|---|
| `exchange-a-adapter`, `exchange-b-adapter` | `8092`, `8093` | Adapters; config `deploy/exchange/config/`. B: `--profile exchange-peer` |
| `exchange-a-edge`, `exchange-b-edge` | `8443`, `8444` | Front doors on `https://exchange-a.local`, `https://exchange-b.local`: the published documents and `/discover` |
| `exchange-registry`, `exchange-b-registry` | `8094`, `8095` | Sunbird RC v2.1.0, databases `registry` and `registry_b`; schemas in `deploy/exchange/registry/schemas/` |
| `exchange-vault` | `8200` | Vault in dev mode (in memory); root token `exchange-local-root` |
| `exchange-vault-init`, `exchange-keygen`, `exchange-certs`, `exchange-registry-dbinit` | - | One-shot: AppRoles, keysets, local CA and certificates, registry databases |
| `exchange-a-handshake`, `exchange-b-handshake` | - | `handshake.py`, run on demand (Handshake) |
| `exchange-stub-upstream` | - | Receives what a receiver forwards, and B's purge (A's too, unless pointed at signals-search); returns 200 |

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

`handshake.py` connects, suspends and removes other exchanges. It is
OpenAgriNet's federation tool, copied with its user-facing names made
configurable, plus Blue Dots commands (`deploy/exchange/federation/`; origin and
changes in `SOURCE`). Run it as the exchange it acts for:

```sh
docker compose -f docker-compose.exchange.yml run --rm exchange-a-handshake <command>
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

| Step | Command (`a` or `b` in the service name) |
|---|---|
| 1 | `register` on A and on B |
| 2 | `publish` on A and on B |
| 3 | On A: `admit --network-id exchange-b.local --direction source --schema-packs all`, then `--direction requester` |
| 4 | On B: the same for `exchange-a.local` |

Every command appends a JSON line (time, command, exchange id, direction,
status before and after, result) to `/var/log/exchange/handshake-<a|b>.log`
in the `exchange-handshake-log` volume.

### Schemas and mappings

Each exchange serves its own item schemas, read from the signals API
(`SIGNALS_API_URL`, `/api/v1/network/schemas`):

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

The mapping is stored in the source agreement (`federationRole.source.schemaMappings`).
Admitting again replaces the entry for a pack named in `--map` and keeps the others.
A pack without an entry is stored as is under the item type of the same name. The
sync job (R1.4) applies the mapping; until then it is recorded only.

The purge calls `DELETE /v1/exchanges/<id>/records` on signals-search with the
`exchange-adapter` service user's API key. B's purge always goes to the stub,
since only one signals-search runs locally. A's purge goes to the stub unless
both variables below are set when the command runs:

| Variable | Value |
|---|---|
| `EXCHANGE_A_SIGNALS_SEARCH_URL` | `http://signals-search-api:3100` (signals-search started with `--profile search`) |
| `EXCHANGE_A_SIGNALS_SEARCH_API_KEY` | The `exchange-adapter` key printed by `pnpm --filter api db:seed:services` in signals-dpg |

With both set and signals-search running, `run.sh` also checks that `remove`
on A deletes B's copies from signals-search.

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
