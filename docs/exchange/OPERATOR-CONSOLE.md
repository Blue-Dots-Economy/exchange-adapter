# Exchange in the aggregator console: Operator guide

The network admin connects this exchange to another one, writes and tests the
mappings, answers requests from other exchanges, and suspends, resumes or removes
an agreement on the **Exchange** pages of the aggregator-dpg console. The aggregator API calls the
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
| First step | None: the `exchange-init` container registered and published this exchange at first start. **This exchange** shows Published. **Connect** is disabled only while it is not published |

```mermaid
sequenceDiagram
  actor NA as Network admin A
  participant GA as aggregator A
  participant A as Adapter A
  participant B as Adapter B
  participant GB as aggregator B
  actor NB as Network admin B
  NA->>GA: Connect: B's id, packs, mappings (written, checked, tested)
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
| `withdrawn` | The same, and that it withdraws a request that sender sent and that is still pending here |

## Tasks

### This exchange

Each exchange publishes its own signed documents before it connects: its
identity, its public keys and the packs it offers. The other exchange reads them
to verify every message. **Exchange** → **This exchange** shows them.

Registering and the first publish are done at first start by the
`exchange-init` container, so a new install is ready to connect. It publishes
once, at revision 1 (projection TTL `EXCHANGE_PROJECTION_TTL`, default 7200), and
does nothing on later starts. To check it:

```sh
docker logs exchange-a-init      # B: exchange-b-init
```

It ends with the publish output, or `<exchange id> is already published at
revision <n>; nothing to do`.

| Part of the panel | Shows |
|---|---|
| **State** | Not registered, Registered, not published, or Published, revision n |
| Name, id, **Issued** | This exchange's name and id; when the current revision was issued |
| **Key fingerprint** | A short code for this exchange's signing key. Another network admin compares it with the code you give them before connecting. It changes only when the key is replaced |
| **Copies kept for** (projection TTL) | How long another exchange may keep its copies of your records. It syncs at least twice in that time, so changes and removals reach it; copies it stops refreshing are deleted when the time runs out |
| **Record types offered** | One pill per pack. Select one to open a table of its fields: **Field**, **Type**, **Required**, **Private**, **Allowed values**, **Format or pattern**; a private field shows **Held back**. Fields are grouped by the schema's sections, then **Other fields** |

Publishing puts this exchange's details (name, signing key, record types
offered and keep time) where other exchanges read them. The **Publish** box says
whether anything is waiting, and **Publish** is enabled only then:

| Waiting | When |
|---|---|
| The first publish | This exchange is not published yet |
| A record type: new, fields changed, or no longer offered | signals serves an item schema the published documents do not list, no longer serves one they list, or serves one whose content changed (compared by SHA-256) |
| A new keep time | **Keep copies for** differs from the published value |
| Changes could not be checked | The Adapter could not read signals; publishing is safe |

| Step | Console (**This exchange** → **Publish**) | aggregator API |
|---|---|---|
| 1 | Optionally change **Keep copies for** (a whole number, in minutes, hours or days) | - |
| 2 | **Publish**, confirm | `POST /v1/exchange/self/publish` `{"projectionTtl"}` (seconds) |
| 3 | **State** shows the next revision and **Everything is published** | `GET /v1/exchange/self` |

If the exchange was never registered (for example `exchange-init` did not
finish), the same **Publish** registers it first. Each publish is recorded with
the person who made it (`GET /v1/exchange/events?exchangeId=<this exchange's id>`).

### Connect to another exchange

You ask; the other exchange's network admin approves.

| Step | Console (**Exchange** → **Connect**) | aggregator API |
|---|---|---|
| 1 | Enter the **Exchange id** → **Check** | `POST /v1/exchange/exchanges/preview` `{"domain"}` |
| 2 | Compare **Key fingerprint** with the one the other network admin gives you | - |
| 3 | Read **Current relationship**, when there is one: **Already connected** with its packs, and **Request pending** with a link to **Requests** | - |
| 4 | Tick the **Packs to copy**. A pack already granted (**Already granted**) or in a pending request (**Request pending**) is ticked and disabled. When none is left, the page says there is nothing new to ask for | - |
| 5 | Under **Where each pack goes**, set **Our schema** per ticked pack (below) | - |
| 6 | **Send request**. **Requests** lists it as Sent, Pending | `POST /v1/exchange/exchanges` `{"domain","schemaPacks","mappings"}` |
| 7 | When the other exchange approves, **Exchange** shows it Active | - |

One request per exchange can be pending at a time; a connect for packs already
granted or while one is pending is refused (409 `EXCHANGE_PACKS_ALREADY_GRANTED`,
`EXCHANGE_REQUEST_PENDING`).

**Our schema** and the mapping, per pack:

| Case | What the page shows | What you do |
|---|---|---|
| This exchange has the same schema | **Not mapped**, with "Same schema here: no mapping needed" | Nothing. Choose one of our schemas instead only to convert into it |
| No matching schema here | "No matching schema here: choose one of ours and add a mapping"; **Send request** stays disabled until one is chosen | Choose **Our schema**, then write the mapping |

When a schema of ours is chosen, a **Mapping** editor opens for the pack. The
mapping is written or pasted there as text, in JSON or YAML (the format is
detected and shown). The mapping is not a URL and no file is placed by hand.

| Button | What it does | aggregator API |
|---|---|---|
| **Format** | Re-indents JSON (JSON only) | - |
| **Check** | Compiles the mapping as a sync would. **The mapping checks (YAML).** or the errors, each as **Line n: message** | `POST /v1/exchange/mappings/check` |
| **Test on a live record** | Runs the mapping on one live record of the other exchange and shows **Input (other exchange)**, **Output (our schema)**, and the errors our schema finds in the output. Needs our schema chosen | `POST /v1/exchange/mappings/test` |
| **Test with your own record** | Paste one record of the other exchange as a JSON object, then **Test with this record**: the same result, for the record you pasted | `POST /v1/exchange/mappings/test` with `sample` |

A pasted record is always used when one is sent. **Test on a live record** needs
this exchange to copy the pack from the other one already; before the first
approval it cannot (409 `EXCHANGE_NO_SAMPLE`), and **Test with your own record**
opens and says so. The repository has a record for the demo mapping:
`deploy/exchange/mappings/exchange-a.local/exchange-b.local/job_posting_2.0_v2.sample.json`.

**Send request** checks the mappings again and refuses a mapping that does not
check (400 `EXCHANGE_MAPPING_INVALID`, the errors listed on the page). Nothing is
saved before that. A mapping that checks is saved on this exchange's front door
as a new file, `mappings/<other exchange id>/<item type>-<UTC time>.<yaml|json>`,
and the request records its URL. Each save is a new file, so a sync reads it at
once and earlier versions stay.

A pack with no matching schema and no mapping target is refused with `… name
a mapping target`.

The other network admin reads their own fingerprint from their published keys:

```sh
curl -sk https://<their exchange id>/.well-known/jwks.json | python3 -c 'import json,sys,base64,hashlib; x=json.load(sys.stdin)["keys"][0]["x"]; print(hashlib.sha256(base64.urlsafe_b64decode(x+"="*(-len(x)%4))).hexdigest())'
```

### Approve or reject a request

| Step | Console (**Exchange** → **Requests**) | aggregator API |
|---|---|---|
| 1 | **Waiting for your approval** shows who asks (**From** the exchange) and **Asks for** which packs | `GET /v1/exchange/requests` |
| 2 | Untick any pack you do not share | - |
| 3 | **Approve** (or **Approve n of m**), or **Reject** and confirm | `POST /v1/exchange/requests/{requestId}/approve` `{"schemaPacks"}`, or `/reject` |

Approve lets the other exchange read the approved packs and sends it the answer.
**All requests** lists every request, sent and received. A request the other
exchange withdrew before you answered shows **Withdrawn by <exchange>** and can no
longer be approved or rejected. A request that was answered or withdrawn while the
page was open shows "This request is no longer pending. Refresh the page."

### Sent requests: edit mappings, withdraw

A request you sent that is still Pending shows two buttons in **Requests**.

| Button | What it does | aggregator API |
|---|---|---|
| **Edit mappings** | Opens the mapping editor for each pack (as in Connect, with Check and Test). Your mappings are your own settings, applied when the other exchange approves; it never sees them. The saved text is not shown: leave a mapping empty to keep it, or write a new one. **Save mappings** | `PUT /v1/exchange/requests/{requestId}/mappings` |
| **Withdraw** | Confirm. The other exchange is told, and can no longer approve or reject it. To ask again, send a new request | `POST /v1/exchange/requests/{requestId}/withdraw` |

**Resend** on a request (a sent request, an answer, or a withdrawal) tries the
delivery again when the other exchange was unreachable.

### Sync now, suspend, resume, remove

| Action | Console (**Exchange** → **Open**) | aggregator API | Effect |
|---|---|---|---|
| Sync now | **Sync now** (active exchanges we copy from) | `POST /v1/exchange/exchanges/{id}/sync` | Copies its records now, without waiting for the next scheduled sync. Recorded in its history |
| Suspend | **Suspend**, confirm | `POST /v1/exchange/exchanges/{id}/suspend` | All traffic with it stops; records copied from it are deleted. The agreement is kept |
| Resume | **Resume** | `POST /v1/exchange/exchanges/{id}/resume` | Traffic resumes; records are copied again at the next sync |
| Remove | **Remove**, confirm | `DELETE /v1/exchange/exchanges/{id}` | Agreement and copied records deleted. Connecting again needs a new request |

**Sync now** returns once the sync has started; copies appear as each page is stored. One sync runs at a time across all exchanges: while one runs, **Sync now** answers that a sync is already running.

The other exchange's Adapter stops or resumes once its cached registry lookup
expires (`cacheTTL`, 60 s by default). The other exchange is not told.

### Schema changes and paused syncs

Before each sync, the Adapter compares the schemas behind every pack we copy
with the last good sync: the other exchange's schema, by the SHA-256 its signed
descriptor lists, and ours, from signals.

| Change | What happens |
|---|---|
| None | The pack syncs |
| An optional field added, on either side | The pack syncs. When no more than 5 % of the run's records fail, the new schemas become the last good ones; History shows **Schema changed** |
| A field the mapping reads removed, renamed or retyped, or a field our schema now requires | The pack is paused before it syncs; History shows **Sync paused** |
| More than 5 % of a run's records fail (skipped by the mapping, or refused by our schema) | The run is not closed and the pack is paused; History shows **Sync paused** |
| A newer version of the pack published by the other exchange | A note on the exchange page and **Schema changed** in History. Moving to it needs a new request |
| The schema file does not match the hash its descriptor lists | The pack is not synced in that run, and is not paused |

A paused pack is not synced, and the run it shares with other packs is not
closed, so no copy is deleted; its copies stay until they expire. The other
packs keep syncing. Without a mapping file a record is copied as it is, so a
field of theirs counts as read when our schema has it.

The exchange page shows a red box per paused pack: why it paused, the fields
removed, retyped, added and now required on each side, **Fix mapping** (to the
mappings), and **Resume sync**
(`POST /v1/exchange/exchanges/{id}/packs/resume`, body `{schemaPack}`). Resume
accepts the schemas it paused on; saving the pack's mappings does the same. The
next sync tests them on its records and pauses the pack again if they still
fail.

### One exchange: summary, data flow, history

**Exchange** → **Open** on an exchange shows, from the top:

| Part | Shows |
|---|---|
| Header | Name, status, id, descriptor revision, key fingerprint; **Sync now**, **Suspend** or **Resume**, and **Remove** |
| Paused syncs | A red box per paused pack, and a note per newer version; nothing when every pack syncs |
| Summary tiles | **We copy** (packs), **They copy** (packs, or None), **Connected since**, **Mappings** (count) |
| **Data flow** | One card per pack we copy: their pack, the mapping file (with **Copy mapping link**, or **No mapping file**), our schema (or **Stored as-is**), and **View** and **Edit** |
| **History** | A timeline, below |

**View** opens the saved mapping text read-only. **Edit** (or **Change mappings**)
opens the mapping editor for every pack, with Check and the two tests
as in Connect. **Save mappings** applies them
(`PUT /v1/exchange/exchanges/{id}/mappings`) and shows "Mappings saved."; the next
sync converts with them.

Text you changed is saved as a new file on this exchange's front door
(`mappings/<exchange id>/<item type>-<UTC time>.<yaml|json>`); text left as it was
read keeps its saved URL, so no new copy is made. A sync reads a new file at once:
no restart, and no waiting for a cache.

### History

On the exchange page, **History**: a timeline with, per event, what happened
(for example Connection requested, Request received, Request approved, Approved
by <exchange>, Request rejected, Rejected by <exchange>, Mappings changed,
Request withdrawn, Withdrawn by <exchange>, Suspended, Resumed, Removed,
Published, Sync started, Schema changed, Sync paused, Sync resumed), who (the
person, `<exchange id> (message)` for a message from the other exchange, or
**Automatic** for what the sync decided), when, the status before and after, and for a failed action a
short message with the error under **Details**. API:
`GET /v1/exchange/events?exchangeId={id}`.

## API reference

### aggregator API (capability `exchange.operate`)

| Method and path | Result |
|---|---|
| `GET /v1/exchange/exchanges` | Peers: `id`, `name`, `status`, `source`, `requester`, `schemaMappings` |
| `GET /v1/exchange/exchanges/{id}` | One peer, plus `keyFingerprint`, `descriptorRevision` and `schemaChecks`: per pack `schemaPack`, `state` (`ok` or `paused`), `reason` (`schema_changed` or `failures`), `diff` (`theirs`, `ours`: `added`, `removed`, `retyped`, `requiredAdded`), `breaking`, `seen`, `failed`, `checkedAt`, `newerPacks` |
| `POST /v1/exchange/exchanges/preview` | The other exchange's verified documents and this exchange's own schemas |
| `POST /v1/exchange/exchanges` | `201`, the outgoing request |
| `POST /v1/exchange/exchanges/{id}/sync` | `202 {status: "started"}`; `409 EXCHANGE_SYNC_RUNNING` while a sync runs; `409` for a suspended exchange or one we copy nothing from |
| `POST /v1/exchange/exchanges/{id}/packs/resume` | Body `{schemaPack}`. The peer; `409 EXCHANGE_CONFLICT` when the pack is not paused |
| `POST /v1/exchange/exchanges/{id}/suspend`, `/resume` | `{status, deleted}` |
| `PUT /v1/exchange/exchanges/{id}/mappings` | The peer, with the new mappings |
| `DELETE /v1/exchange/exchanges/{id}` | `{status: "absent", deleted}` |
| `GET /v1/exchange/requests` | Requests; `direction=incoming\|outgoing`, `state` |
| `POST /v1/exchange/requests/{requestId}/approve`, `/reject`, `/resend`, `/withdraw` | The request |
| `PUT /v1/exchange/requests/{requestId}/mappings` | The pending outgoing request, with the new mappings |
| `GET /v1/exchange/exchanges/{id}/mapping?schemaPack=<pack>` | The saved mapping of one pack, as text (`404` when it has none) |
| `POST /v1/exchange/mappings/check` `{"content"}` | `{valid, format, errors}`; each error has a line and a message |
| `POST /v1/exchange/mappings/test` | A mapping run on one record: `source` (`live` or `sample`), `input`, `output`, `errors` |
| `GET /v1/exchange/schemas?pack=<pack URL>` | One of this exchange's packs as fields |
| `GET /v1/exchange/events` | History; `exchangeId` to filter |
| `GET /v1/exchange/self` | This exchange: `registered`, `published`, `revision`, `issuedAt`, `projectionTtl`, `keyFingerprint`, `schemaPacks`, `unpublished` (`itemType`, `pack`, `change`: `added`, `removed` or `changed`), `changesKnown` |
| `POST /v1/exchange/self/publish` | Signs and publishes at the next revision (registers first when the exchange is not registered); returns the same view |

The Adapter's Operator APIs are the same paths under `/exchange/v1/operator`,
called only by the aggregator API.

| aggregator error | Meaning |
|---|---|
| `404 NOT_FOUND` | No `exchange.operate`, or no Adapter configured |
| `400`, `404`, `409`, `410` `EXCHANGE_*` | The Adapter refused the change; its message is shown. Named ones: `EXCHANGE_MAPPING_INVALID` (400, the errors in `fields.errors`), `EXCHANGE_NO_SAMPLE` (409), `EXCHANGE_PACKS_ALREADY_GRANTED` and `EXCHANGE_REQUEST_PENDING` (409, the packs in `fields.packs`), `EXCHANGE_NOT_PENDING` (409), `EXCHANGE_SYNC_RUNNING` (409) |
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
| **Connect** is disabled | This exchange is not published: `exchange-init` has not finished or failed | `docker logs exchange-a-init` (B: `exchange-b-init`); fix the cause and `docker start -a` it again, or **Publish** in **This exchange** |
| **Check** shows the other exchange could not be verified | Its documents are unreachable or their signature fails | Ask its network admin to **Publish**; check its front door serves `/.well-known/exchange` |
| A request shows a delivery error | The other exchange was unreachable | **Resend** in **Requests** once it is up |
| A request is Expired | Not answered within 7 days | Send a new request |
| **Send request** or **Save mappings** shows `The mapping does not check` | A mapping has errors | Fix the lines listed, **Check** again |
| **Test on a live record** says no live record is available | This exchange does not copy that pack from the other one yet | Paste one record of the other exchange as JSON under **Test with your own record** and **Test with this record** |
| A pack shows **Sync of … is paused** | Its schema changed in a way that breaks the mapping, or too many records failed | Read the fields listed; fix the mapping (**Fix mapping**), or **Resume sync** to accept the change |
| Nothing is copied and the log says `the schema check failed` | The other exchange's descriptor, or our registry, could not be read before the sync | Fix the cause; the next sync checks again. Nothing was deleted |
| Suspend or remove shows `run the purge again` | signals-search did not delete the copies | Fix the search service, then `exchange-handshake purge --network-id <id>` |
