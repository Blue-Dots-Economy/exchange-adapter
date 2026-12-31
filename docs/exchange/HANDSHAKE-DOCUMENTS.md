# What two exchanges share

Each exchange publishes a signed descriptor, its public key, and its item schemas
over HTTPS. A peer reads them, checks the signature, and on `admit` files the
peer in its own registry. After that the two exchanges exchange signed messages.

## Highlights

| Item | Value |
|---|---|
| Published at | `https://<exchangeId>/.well-known/exchange`, `jwks.json`, `/schemas/...` |
| Signed | The descriptor only: Ed25519 over RFC 8785 (JCS) of every field except `signature`. It lists each schema file with its SHA-256, so the schema files are covered too |
| Key | One Ed25519 key per exchange, held in Vault; it signs the descriptor and every message |
| Trust | `verify` proves origin only. `admit` is the approval and writes the peer into our registry |
| Never shared | Private keys, the registry, Vault, the caller endpoint |

## Published documents

`publish` writes these files into the front door (nginx). Samples are from the
local stack (`exchange-a.local`).

| Path | Signed | Content |
|---|---|---|
| `/.well-known/exchange` | Yes | Descriptor |
| `/.well-known/jwks.json` | No; the descriptor signature binds its key | Public signing key |
| `/schemas/<network>/<domain>/<item_type>/attributes.yaml` | By hash, in the descriptor's `schemas` | Item JSON Schema, as served by signals |
| `/schemas/<network>/<domain>/<item_type>/context.jsonld` | No | JSON-LD context for the schema |

### Descriptor

```json
{
  "version": "1.0",
  "networkId": "exchange-a.local",
  "name": "Exchange A",
  "operator": { "name": "Exchange A" },
  "revision": 1,
  "status": "Active",
  "issuedAt": "2026-12-03T10:58:18Z",
  "operatingProfile": ["BlueDots/v0.1"],
  "schemas": [
    { "itemType": "job_posting_1.0",
      "url": "https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml",
      "sha256": "3b5d…e1f0" },
    { "itemType": "profile_1.0",
      "url": "https://exchange-a.local/schemas/blue_dot/seeker/profile_1.0/attributes.yaml",
      "sha256": "8c21…47aa" }
  ],
  "services": { "discovery": "https://exchange-a.local/discover" },
  "signature": {
    "keyId": "1-1fc2a088-d73e-4787-b50f-f07ed44de1df",
    "algorithm": "Ed25519",
    "value": "w4BnhCGFw0rVDq5LQaHJjwMDR4y-rcKkl7EJ4mKyAf5NCNZBkrU4kxZd5V3I1SZcQstbuY6UT1M2I7RckzwGCw"
  }
}
```

| Field | Required | Rule | Set from |
|---|---|---|---|
| `version` | Yes | `1.0` | Constant |
| `networkId` | Yes | Lowercase DNS name; must equal the host it is fetched from | `EXCHANGE_ID` |
| `name` | Yes | Non-empty | `EXCHANGE_NAME` via our registry entry |
| `operator.name` | Yes | Non-empty | `publish --operator`, else `name` |
| `operator.operatorId` | No | Non-empty if present | Not set by `publish` |
| `revision` | Yes | Positive integer; increases on each `publish` | Previous published revision + 1 |
| `status` | Yes | `Active`, `Suspended`, `Retired`; `admit` accepts `Active` only | `publish --status` |
| `issuedAt` | Yes | UTC `YYYY-MM-DDTHH:MM:SSZ`; at most 300 s ahead of the reader's clock | Publish time |
| `operatingProfile` | Yes | Non-empty list | `publish --operating-profile` |
| `schemas` | Yes | List, may be empty. Each entry: `itemType`; `url`, the `https` URL of `/schemas/<network>/<domain>/<itemType>/attributes.yaml` on `networkId`'s own host; `sha256`, lowercase hex. URLs distinct | The item schemas this exchange serves; `sha256` of the exact bytes written to `attributes.yaml` |
| `services.discovery` | Yes | `https` URL; peers send signed messages here | Registry `baseUrl` + `/discover` |
| `contacts` | No | Object of strings | Not set by `publish` |
| `projectionTtl` | No | Integer ≥ 0 | `publish --projection-ttl`; unused until R1.4 |
| `signature.keyId` | Yes | Must match a `kid` in `jwks.json`; registry key id `1-<uuid>` | Vault `uniqueKeyID` |
| `signature.algorithm` | Yes | `Ed25519` | Constant |
| `signature.value` | Yes | base64url, no padding | Ed25519 over JCS of the other fields |

### jwks.json

```json
{
  "keys": [
    { "kty": "OKP", "crv": "Ed25519",
      "kid": "1-1fc2a088-d73e-4787-b50f-f07ed44de1df",
      "x": "LsCdfXsRyNIaAE04FNcyT3PDeydKmJWVJPR4tjw03DM" }
  ]
}
```

`x` is the raw 32-byte public key, base64url. Duplicate `kid` values are rejected.

### Schema files

The schema pack URLs a peer may agree to are the `url`s in the descriptor's
`schemas`. A file whose SHA-256 differs from its `sha256` has changed since the
descriptor was signed.

`publish` reads each item schema from signals (`GET /api/v1/network/schemas`,
`kind: domain_item_schema`). It writes the schema as `attributes.yaml` (JSON, which is
valid YAML) and writes a `context.jsonld` beside it:

```json
{ "@context": { "@version": 1.1,
  "@vocab": "https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/" } }
```

`register` also writes one `SchemaRegistry` row per schema in our own registry:
`capabilityCode` `bluedots:blue_dot.provider.job_posting_1.0`, `version` `v1.0`.

## Handshake

```mermaid
sequenceDiagram
  participant OA as Operator A
  participant A as Exchange A
  participant B as Exchange B
  Note over A: register, publish
  Note over B: register, publish
  OA->>A: 1. verify / admit B
  A->>B: 2. GET descriptor, jwks
  Note over A: 3. check signature and fields
  Note over A: 4. admit: file B in A's registry
  A->>B: 5. signed discover
  Note over B: 6. look up A in B's registry
```

| Step | What happens |
|---|---|
| 1 | `verify` checks only. `admit --direction source` or `requester` approves one direction per run |
| 2 | Fetched over TLS from `https://exchange-b.local`; documents over 1 MiB are rejected |
| 3 | `networkId` matches the host; fields as in the table above; signature checked against `jwks.json` |
| 4 | Creates or updates B's entry; a lower `revision` than the one held is rejected as a replay |
| 5–6 | B accepts A's messages only after B has admitted A as `requester` |

## What admit stores

B's entry in A's registry after A admits B both ways (registry bookkeeping fields `os*` removed):

```json
{
  "participantId": "exchange-b.local",
  "name": "Exchange B",
  "type": "node", "status": "active", "role": ["network"],
  "baseUrl": "https://exchange-b.local/discover",
  "revision": 1,
  "keys": [{ "osid": "1-a46bd6f5-db8f-45c9-b77e-ea4d4b437baa", "alg": "ed25519",
             "key": "wcWnHzIZfHSqEuUhsvE0AK59FbmjbEH9KrRMSK5kOgc=",
             "status": "active", "validFrom": "2026-12-03T10:58:32Z" }],
  "federationRole": {
    "source": {
      "schemaPacks": ["https://exchange-b.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml", "…"],
      "descriptorRevision": 1, "admittedAt": "2026-12-03T11:01:34Z", "updatedAt": "2026-12-03T11:01:34Z"
    },
    "requester": {
      "schemaPacks": ["https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml", "…"],
      "descriptorRevision": 1, "admittedAt": "2026-12-03T11:01:45Z", "updatedAt": "2026-12-03T11:01:45Z"
    }
  }
}
```

| Field | Meaning |
|---|---|
| `keys[].osid` | The peer's `signature.keyId`; incoming messages are verified with this key |
| `keys[].key` | The peer's public key, standard base64 with padding |
| `federationRole.source.schemaPacks` | The peer's packs we read from it |
| `federationRole.requester.schemaPacks` | Our packs the peer may ask us for; incoming `schemaContext` outside these is rejected |
| `federationRole.source.schemaMappings` | Optional, from `admit --map`: `[{ "schemaPack", "mapTo", "mapping"? }]`, peer pack to our pack. Used by sync from R1.4 |

The peer's documents never change `federationRole`. Only our `admit`, `suspend` and `remove` change it.

## Directions and agreement

`admit` records one direction of an agreement in the registry of the exchange that runs it.
It sends nothing to the peer. Each side runs its own `admit`.

| Direction | Run by | Means | `--schema-packs` must be |
|---|---|---|---|
| `source` | The taker | "I read these packs from the peer" | Packs the peer publishes |
| `requester` | The giver | "The peer may ask me for these packs" | Packs we publish |

A schema pack is one item schema, `…/schemas/<network>/<domain>/<item_type>/attributes.yaml`.
Agreements are per item type, not per domain: a domain with two item types is two packs.
`--schema-packs all` takes every pack published today; a pack added later needs a new `admit`.

### Example: B takes 2 of A's 5 packs

Both commands name A's pack URLs, because A's data is shared:

```bash
# On B (taker)
handshake.py admit --network-id exchange-a.local --direction source \
  --schema-packs https://exchange-a.local/schemas/<net>/<dom1>/<type1>/attributes.yaml,https://exchange-a.local/schemas/<net>/<dom2>/<type2>/attributes.yaml

# On A (giver)
handshake.py admit --network-id exchange-b.local --direction requester \
  --schema-packs <the same 2 A pack URLs>
```

B's own packs play no part in this direction, except as `--map` targets. For A to read from B,
run a second pair: A `source`, B `requester`, naming B's packs.

### Enforcement at the giver

B's sync sends one signed `discover` per source pack, naming it in `context.schemaContext`.
A's adapter checks each request against A's registry (`CheckCrossNetworkRequester`):

| B's request | Result at A |
|---|---|
| B not in A's registry (never admitted, or removed) | `401 AUT_SUBSCRIBER_NOT_FOUND` |
| B admitted only as `source`, not `requester` | `400 AUT_UNAUTHORIZED_ACTION` |
| No `schemaContext` | `400 AUT_UNAUTHORIZED_ACTION` |
| A pack outside A's `requester` list | `400 AUT_UNAUTHORIZED_ACTION` |
| A pack in A's `requester` list | Accepted; signed ACK |

Data flows only for packs on both lists:

| B `source` | A `requester` | Data that flows |
|---|---|---|
| a1, a2 | a1, a2 | a1, a2 |
| a1, a2 | a1, a2, a3 | a1, a2 |
| a1, a2, a3 | a1, a2 | a1, a2; requests for a3 rejected on every sync |
| a1, a2 | Not admitted | None |

### Notification

| Item | Behaviour |
|---|---|
| Notice to the peer on `admit`, `suspend`, `remove` | None; operators agree the packs outside the system |
| What the giver sees | Its adapter logs each request, and each rejection with the pack named |
| Narrow or withdraw | Re-run `admit` with fewer packs, or `suspend` / `remove`; applies within the 60 s registry cache |

## Signed messages

After `admit`, each request and acknowledgement carries an `Authorization` header
signed with the sender's Vault key:

```text
Signature keyId="exchange-a.local|1-1fc2a088-d73e-4787-b50f-f07ed44de1df|ed25519",
  algorithm="ed25519",created="1764759600",expires="1764759630",
  headers="(created) (expires) digest",signature="<base64>"
```

The signature covers `created`, `expires` and a BLAKE2b-512 digest of the body.
An acknowledgement also covers the request's signature (`headers="(created) (expires) digest request-signature"`).
Sample request body: `deploy/exchange/test/discover-a-to-b.json`. Rejection codes:
[README, Signing and verification](README.md#signing-and-verification).

## Never shared

| Item | Where it stays |
|---|---|
| Signing and encryption private keys | Vault, `secret/data/keys/<exchangeId>` |
| Registry (own entry, peers, agreements) | Each exchange's own registry; not served by the front door |
| Caller endpoint `/exchange/v1/caller/` | Not served by the front door |
| Signals data | Sent only as replies to admitted, signed requests |

## Sources

| Topic | Code |
|---|---|
| Descriptor fields and checks | `deploy/exchange/federation/handshake.py` `validate_descriptor`, `cmd_publish` |
| Signing and canonical form | `handshake.py` `canonical`, `sign`, `verify` |
| Fetch and admit | `handshake.py` `Fetcher.fetch`, `peer_record`, `file_peer`, `cmd_admit` |
| Agreement check on requests | `pkg/plugin/implementation/sunbirdRegistry/sunbirdRegistry.go` `CheckCrossNetworkRequester`; `pkg/model/admittednetwork.go` |
| Schema files, mappings | `deploy/exchange/federation/bluedots.py` `write_schemas`, `schema_row`, `parse_maps`, `save_maps` |
| Registry entry shape | `deploy/exchange/registry/schemas/Participant.json` |
| Message signature header | `core/module/handler/step.go`, `pkg/plugin/implementation/signer/signer.go` |
