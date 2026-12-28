# Exchange in the aggregator console: Operator guide

The network admin connects this exchange to another one, answers requests from
other exchanges, and suspends, resumes or removes an agreement on the
**Exchange** pages of the aggregator-dpg console. The aggregator API calls the
Exchange Adapter's Operator APIs (`/exchange/v1/operator/*`); every change is
recorded with the person who made it.

## Highlights

| Item | Detail |
|---|---|
| Where | aggregator console, menu **Exchange** (`/console/exchange`) |
| Who | Users with capability `exchange.operate`. The built-in network admin role has it. With access control off, only the network admin |
| Shown when | The aggregator API has `EXCHANGE_ADAPTER_URL` set |
| Who approves | The exchange that shares its data. A request waits until its network admin approves |
| Adapter access | The aggregator API's Keycloak client-credentials token (client `aggregator-dpg`), and header `x-exchange-actor` with the person's email |
| First step | **Publish** this exchange (panel **This exchange**). **Connect** stays disabled until it is published |

```mermaid
sequenceDiagram
  actor NA as Network admin A
  participant GA as aggregator A
  participant A as Adapter A
  participant B as Adapter B
  participant GB as aggregator B
  actor NB as Network admin B
  NA->>GA: Connect: B's id, packs, mappings
  GA->>A: Operator API call
  A->>B: request (signed)
  Note over B: waits in Requests
  NB->>GB: Approve
  GB->>B: Operator API call
  B->>A: accepted (signed)
  Note over A: B active as a source
```

| Message | Checked by the receiver |
|---|---|
| `request` | Signature against the keys the sender publishes; addressed to this exchange; not expired (7 days) |
| `accepted` | The same, and that it answers a pending request this exchange sent to that sender |

## Tasks

### Publish this exchange

Each exchange publishes its own signed documents before it connects: its
identity, its public key and the packs it offers. The other exchange reads them
to verify every message.

| Step | Console (**Exchange** → **This exchange**) | aggregator API |
|---|---|---|
| 1 | Check **State**: Not registered, Registered, not published, or Published, revision n | `GET /v1/exchange/self` |
| 2 | Set **Projection TTL (seconds)**: how long another exchange keeps a copy (default 7200) | - |
| 3 | **Publish**, confirm. The first time, this also registers this exchange | `POST /v1/exchange/self/publish` `{"projectionTtl"}` |
| 4 | **State** shows the new revision; **Key fingerprint** and **Packs offered** are filled | - |

Publish again after signals' item schemas change (a schema added, or no longer
served). Each publish is recorded with the person who made it
(`GET /v1/exchange/events?exchangeId=<this exchange's id>`).

### Connect to another exchange

You ask; the other exchange's network admin approves.

| Step | Console (**Exchange** → **Connect**) | aggregator API |
|---|---|---|
| 1 | Enter the **Exchange id** → **Check** | `POST /v1/exchange/exchanges/preview` `{"domain"}` |
| 2 | Compare **Key fingerprint (SHA-256)** with the one the other network admin gives you | - |
| 3 | Tick the **Packs to copy** | - |
| 4 | For a pack in a schema this exchange lacks: under **Where each pack goes**, pick **Our schema** and enter the **Mapping file** (https) | - |
| 5 | **Send request**. **Requests** lists it as Sent, Pending | `POST /v1/exchange/exchanges` `{"domain","schemaPacks","mappings"}` |
| 6 | When the other exchange approves, **Exchange** shows it Active | - |

A pack with no matching schema and no mapping is refused at step 5 with `… name
a mapping target`. One request per exchange can be pending at a time.

The other network admin reads their own fingerprint from their published keys:

```sh
curl -sk https://<their exchange id>/.well-known/jwks.json | python3 -c 'import json,sys,base64,hashlib; x=json.load(sys.stdin)["keys"][0]["x"]; print(hashlib.sha256(base64.urlsafe_b64decode(x+"="*(-len(x)%4))).hexdigest())'
```

### Approve or reject a request

| Step | Console (**Exchange** → **Requests**) | aggregator API |
|---|---|---|
| 1 | **Waiting for your approval** shows who asks and for which packs | `GET /v1/exchange/requests` |
| 2 | Untick any pack you do not share | - |
| 3 | **Approve** (or **Approve n of m**), or **Reject** and confirm | `POST /v1/exchange/requests/{requestId}/approve` `{"schemaPacks"}`, or `/reject` |

Approve lets the other exchange read the approved packs and sends it the answer.

### Suspend, resume, remove

| Action | Console (**Exchange** → **Open**) | aggregator API | Effect |
|---|---|---|---|
| Suspend | **Suspend**, confirm | `POST /v1/exchange/exchanges/{id}/suspend` | All traffic with it stops; records copied from it are deleted. The agreement is kept |
| Resume | **Resume** | `POST /v1/exchange/exchanges/{id}/resume` | Traffic resumes; records are copied again at the next sync |
| Remove | **Remove**, confirm | `DELETE /v1/exchange/exchanges/{id}` | Agreement and copied records deleted. Connecting again needs a new request |

The other exchange's Adapter stops or resumes once its cached registry lookup
expires (`cacheTTL`, 60 s by default). The other exchange is not told.

### Change mappings

**Open** → **Change mappings**, set **Our schema** and **Mapping file** per
pack, **Save mappings** (`PUT /v1/exchange/exchanges/{id}/mappings`). The next
sync converts with them.

The Adapter caches a mapping file by its URL for up to 1 hour. To apply an edit
immediately, publish the edited file under a new name and save that URL.

### History

**Open** → **History**: time, action, who (the person, or `<exchange id>
(message)` for a message from the other exchange), status before and after, and
the error of a failed action. API: `GET /v1/exchange/events?exchangeId={id}`.

## API reference

### aggregator API (capability `exchange.operate`)

| Method and path | Result |
|---|---|
| `GET /v1/exchange/exchanges` | Peers: `id`, `name`, `status`, `source`, `requester`, `schemaMappings` |
| `GET /v1/exchange/exchanges/{id}` | One peer, plus `keyFingerprint` and `descriptorRevision` |
| `POST /v1/exchange/exchanges/preview` | The other exchange's verified documents and this exchange's own schemas |
| `POST /v1/exchange/exchanges` | `201`, the outgoing request |
| `POST /v1/exchange/exchanges/{id}/suspend`, `/resume` | `{status, deleted}` |
| `PUT /v1/exchange/exchanges/{id}/mappings` | The peer, with the new mappings |
| `DELETE /v1/exchange/exchanges/{id}` | `{status: "absent", deleted}` |
| `GET /v1/exchange/requests` | Requests; `direction=incoming\|outgoing`, `state` |
| `POST /v1/exchange/requests/{requestId}/approve`, `/reject`, `/resend` | The request |
| `GET /v1/exchange/events` | History; `exchangeId` to filter |
| `GET /v1/exchange/self` | This exchange: `registered`, `published`, `revision`, `issuedAt`, `projectionTtl`, `keyFingerprint`, `schemaPacks` |
| `POST /v1/exchange/self/publish` | Registers the first time, then signs and publishes at the next revision; returns the same view |

The Adapter's Operator APIs are the same paths under `/exchange/v1/operator`,
called only by the aggregator API.

| aggregator error | Meaning |
|---|---|
| `404 NOT_FOUND` | No `exchange.operate`, or no Adapter configured |
| `400`, `404`, `409`, `410` `EXCHANGE_*` | The Adapter refused the change; its message is shown |
| `502 EXCHANGE_PEER_FAILED` | The other exchange's documents could not be fetched or verified |
| `502 EXCHANGE_ADAPTER_AUTH_FAILED` | The Adapter refused the aggregator API's token |
| `502 EXCHANGE_ADAPTER_UNAVAILABLE` | The Adapter did not answer in time, or could not be reached |

A change (connect, approve, suspend, remove, …) is not sent again after a
timeout, because the Adapter may already have applied it. The Adapter finishes a
change and records it even when the caller has gone. After a timeout, reload the
page to see the result.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| No **Exchange** in the menu | The user lacks `exchange.operate`, or `EXCHANGE_ADAPTER_URL` is not set | Assign the capability; set the URL on the aggregator API |
| `EXCHANGE_ADAPTER_AUTH_FAILED` | The Adapter does not accept the token: wrong `issuer`, `jwksUrl` or `clientIds` in its `operatorApi` settings | Match them to the realm and client the aggregator API uses |
| **Connect** is disabled | This exchange is not published | **Publish** in **This exchange** |
| **Check** shows the other exchange could not be verified | Its documents are unreachable or their signature fails | Ask its network admin to **Publish**; check its front door serves `/.well-known/exchange` |
| A request shows a delivery error | The other exchange was unreachable | **Resend** in **Requests** once it is up |
| A request is Expired | Not answered within 7 days | Send a new request |
| A mapping change has no effect | The Adapter still holds the old file for that URL | Save the mapping under a new file name |
| Suspend or remove shows `run the purge again` | signals-search did not delete the copies | Fix the search service, then `exchange-handshake purge --network-id <id>` |
