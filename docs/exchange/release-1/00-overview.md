# Release 1 exchange layer: overview

## Summary

Release 1 connects independent Blue Dots exchanges. Two exchanges agree to trust each other (handshake). One then copies the other's shareable records on a schedule (sync), and its users see those copies next to local records (discover). This page maps the parts; the numbered pages describe each part step by step.

## Highlights

| Item | Description |
|---|---|
| Trust | Every message between exchanges is signed with Ed25519. Private keys stay in Vault; public keys sit in a Sunbird RC registry. |
| Agreement | Each Operator runs `handshake.py` on their side. Traffic flows only after both sides admit each other. |
| Copies | A copied record is a row in the receiver's `items` table, with `item_network` set to the source exchange id and an `expires_at`. |
| Pull, not push | The receiving exchange's Crawler asks the source page by page. The source answers from its own signals-search. |
| Privacy | Only public fields and masks leave an exchange. Age-gated domains share adult profiles only. |

## Pages

| Page | Covers | Stories |
|---|---|---|
| [01 Trust and signing](01-trust-and-signing.md) | Keys, Vault, signing, receiver checks, rejection codes | R1.1 |
| [02 Handshake](02-handshake.md) | `register`, `publish`, `verify`, `admit`, `list`, `refresh`, `suspend`, `remove`; registry data | R1.2, R1.9 |
| [03 Sync](03-sync.md) | Automatic sync, manual trigger, paging, mapping, publish, delete, expiry, failures | R1.3, R1.4, R1.9 |
| [04 Sharing and discover](04-sharing-and-discover.md) | What leaves an exchange, copies in discover, exchange-only domains, portal tags | R1.3, R1.5, R1.6, R1.8 |
| [05 Configuration and deployment](05-configuration-and-deployment.md) | Settings per component, local stack, Helm | R1.7 |

Command reference and sample documents: [../README.md](../README.md) and [../HANDSHAKE-DOCUMENTS.md](../HANDSHAKE-DOCUMENTS.md).

## Architecture

One exchange and its peer. Exchange B has the same parts as A.

```mermaid
flowchart LR
  peer["Exchange B<br/>front door"]
  edge["Front door<br/>nginx, TLS"]
  adapter["Exchange Adapter<br/>receiver, caller, crawler"]
  vault["Vault<br/>signing keys"]
  registry["Registry<br/>Sunbird RC"]
  search["signals-search<br/>sync, publish, discover"]
  db[("Postgres<br/>items")]
  dpg["signals-dpg<br/>API and portal"]
  tool["handshake.py<br/>Operator tool"]

  peer -->|signed discover| edge
  edge --> adapter
  adapter -->|crawl| peer
  adapter --> vault
  adapter --> registry
  adapter --> search
  search --> db
  dpg --> db
  tool --> registry

  classDef ex fill:#dbeafe,stroke:#1e40af
  classDef sig fill:#dcfce7,stroke:#166534
  class edge,adapter,vault,registry,tool ex
  class search,db,dpg sig
```

Blue: exchange layer (`exchange-adapter` repo). Green: Signals stack.

| Component | Role | Code or config |
|---|---|---|
| Front door | Serves the signed documents, schemas and mappings; forwards `/discover` to the receiver | `deploy/exchange/edge/server.conf.template` |
| Exchange Adapter | Verifies incoming calls, signs outgoing ones, runs the sync | `deploy/exchange/config/exchange-a.yaml` |
| Vault | Holds this exchange's keyset; the Adapter reads it through AppRole | `deploy/exchange/vault/init.sh` |
| Registry | This exchange's entry, peers it admitted, their keys and agreements | `deploy/exchange/registry/schemas/` |
| `handshake.py` | Operator commands for the handshake | `deploy/exchange/federation/handshake.py`, `bluedots.py` |
| signals-search | Answers syncs, stores copies, purges, discovers | `signals-search/src/exchange/`, `src/api/exchange_routes.ts` |
| signals-dpg | Discover API over local records and copies; portal | `apps/api/src/routes/v1/network/item/discover.ts` |

## Repositories

| Repository | Branch | Release 1 changes |
|---|---|---|
| `exchange-adapter` | `bluedots-exchange` | Fork of OAN `network-adapter`. Exchange config, `exchangeSync` step, Crawler sync to signals-search, `handshake.py`, local compose. |
| `signals-search` | `bluedots-exchange` | `/v2/discover` (sync and discover), `/v1/publish`, `DELETE /v1/exchanges/:id/records`, masking, expiry |
| `signals-dpg` | `bluedots-exchange` | `items.expires_at`, `system` user, `exchange-adapter` service user, discover over copies, exchange-only domains, portal tags |
| `bluedots-automation` | `feat/exchange-helm-charts` | Helm release `exchange`; exchange settings in the `signals` release |

## End-to-end flow

```mermaid
flowchart LR
  s1["1 Register<br/>both sides"]
  s2["2 Publish<br/>both sides"]
  s3["3 Verify<br/>peer documents"]
  s4["4 Admit<br/>both sides"]
  s5["5 Sync<br/>every 15 min"]
  s6["6 Discover<br/>local and copies"]
  s1 --> s2 --> s3 --> s4 --> s5 --> s6
```

| Step | Who | Result | Page |
|---|---|---|---|
| 1 Register | Each Operator | Own entry, signing key and schema rows in own registry | 02 |
| 2 Publish | Each Operator | Signed descriptor, `jwks.json`, schema list and schemas on the front door | 02 |
| 3 Verify | Each Operator | Peer's documents checked; nothing written | 02 |
| 4 Admit | Each Operator | Peer, its key and one direction (`source` or `requester`) filed in own registry | 02 |
| 5 Sync | Crawler of the receiving exchange | Source's shareable records stored as copies | 03 |
| 6 Discover | Portal user | Copies listed and tagged "from &lt;exchange id&gt;" | 04 |

## Terms

| Term | Meaning | Example |
|---|---|---|
| Exchange id | DNS name of an exchange; also its registry `participantId` | `exchange-b.local` |
| Network id | Id of the Blue Dots network that local records belong to | `blue_dot` |
| Source | Direction: we copy their records | A admits B as `source` |
| Requester | Direction: they may ask us for records | B admits A as `requester` |
| Schema pack | URL of one item schema an exchange serves; the unit of an agreement | `https://exchange-b.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml` |
| Mapping | JSONata file that converts a source's records into our schema | `mappings/exchange-b.local/job_posting_2.0.yaml` |
| Copy | A row in `items` with `item_network` = source exchange id, `created_by` = `system` | `item_network = exchange-b.local` |
| `projectionTtl` | Seconds a receiver keeps a copy without a new sync; set by the source at `publish` | `3600` |
| Adapter key | API key of the `exchange-adapter` service user; the only key signals-search accepts for sync, publish and purge | - |
| Exchange-only domain | A domain of the network this instance does not serve; it shows copies only | `provider` on a seeker-only exchange |
