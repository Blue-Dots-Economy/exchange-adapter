# Exchange console: Operator guide

The Exchange console connects this exchange to another one, answers requests
from other exchanges, and suspends, resumes or removes an agreement. The
Adapter serves it; every action goes through the Operator APIs at
`/exchange/v1/operator/*`, and every change is recorded.

## Highlights

| Item | Detail |
|---|---|
| Where | `/exchange/console/` on the Adapter's internal port. Not on the front door |
| Who | Users with realm role `exchange_operator` in this instance's Keycloak |
| Who approves | The exchange that shares its data. A request waits until its Operator approves |
| Scripts still used | `register` and `publish` (this exchange's own entry and documents) |
| History | Every action and every message from another exchange, as a `HandshakeEvent` |

```mermaid
sequenceDiagram
  actor OpA as Operator A (copies)
  participant A as Adapter A
  participant B as Adapter B
  actor OpB as Operator B (shares)
  OpA->>A: Connect: B's id, packs, mappings
  A->>B: request (signed)
  Note over B: waits in Requests
  OpB->>B: Approve all or some packs
  B->>A: accepted (signed)
  Note over A: B active as a source
```

| Message | Checked by the receiver |
|---|---|
| `request` | Signature against the keys the sender publishes; addressed to this exchange; not expired (7 days) |
| `accepted` | The same, and that it answers a pending request this exchange sent to that sender |

## Sign in

| Instance (local) | Console | Sign-in code email |
|---|---|---|
| A | http://localhost:8092/exchange/console/ | http://localhost:8025 |
| B | http://localhost:8093/exchange/console/ | http://localhost:8026 |

Open the console, enter your email, click **Continue**, and type the 6-digit
code from the email. A user without `exchange_operator` sees a message asking
for the role. Use `localhost`, not `127.0.0.1`: Keycloak accepts only the
registered address.

## Tasks

### Connect to another exchange

You ask; the other exchange's Operator approves.

| Step | Console | API |
|---|---|---|
| 1 | **Connect** → enter the exchange id → **Check** | `POST /exchanges/preview` `{"domain"}` |
| 2 | Compare **Key fingerprint** with the one the other Operator gives you | - |
| 3 | Tick the packs to copy | - |
| 4 | For a pack in a schema this exchange lacks: pick **Our schema** and enter the **Mapping file** (https) | - |
| 5 | **Send request**. It shows under **Requests → All requests** as `pending` | `POST /exchanges` `{"domain","schemaPacks","mappings"}` |
| 6 | When the other exchange approves, it shows `active` under **Exchanges** | - |

A pack with no matching schema and no mapping is refused at step 5 with `name a
mapping target`. One request per exchange can be pending at a time.

The other Operator reads their own fingerprint from their published keys
(replace the host with their front door):

```sh
curl -sk https://<their exchange id>/.well-known/jwks.json | python3 -c 'import json,sys,base64,hashlib; x=json.load(sys.stdin)["keys"][0]["x"]; print(hashlib.sha256(base64.urlsafe_b64decode(x+"="*(-len(x)%4))).hexdigest())'
```

### Approve or reject a request

| Step | Console | API |
|---|---|---|
| 1 | **Requests → Waiting for your approval** | `GET /requests?direction=incoming&state=pending` |
| 2 | Untick any pack you do not share | - |
| 3 | **Approve**, or **Reject** and confirm | `POST /requests/{requestId}/approve` `{"schemaPacks"}` or `/reject` |

Approve admits the other exchange to read the approved packs, and sends it the
answer.

### Suspend, resume, remove

| Action | Console (**Exchanges → Open**) | API | Effect |
|---|---|---|---|
| Suspend | **Suspend**, confirm | `POST /exchanges/{id}/suspend` | All traffic with it stops; records copied from it are deleted. The agreement is kept |
| Resume | **Resume** | `POST /exchanges/{id}/resume` | Traffic resumes; records are copied again at the next sync |
| Remove | **Remove**, confirm | `DELETE /exchanges/{id}` | Agreement and copied records deleted. A new connection needs a new request |

The other exchange's Adapter stops or resumes once its cached registry lookup
expires (`cacheTTL`, 60 s by default). The other exchange is not told.

### Change mappings

**Exchanges → Open → Change mappings**, set **Our schema** and **Mapping file**
per pack, **Save mappings** (`PUT /exchanges/{id}/mappings` `{"mappings"}`). The
next sync converts with them.

The Adapter caches a mapping file by its URL for up to 1 hour. To apply an edit
immediately, publish the edited file under a new name and save that URL.

### History

**Exchanges → Open → History**, or `GET /events?exchangeId={id}`: time, action,
who (the Operator, or the other exchange for a message), status before and
after, and the error of a failed action.

## API reference

Base path `/exchange/v1/operator`. Every call needs `Authorization: Bearer
<token>`, issued to client `exchange-console`, with role `exchange_operator`.
Errors are `{"error","message"}`.

| Method and path | Result |
|---|---|
| `GET /exchanges` | Peers: `id`, `name`, `status`, `source`, `requester`, `schemaMappings` |
| `GET /exchanges/{id}` | One peer, plus `keyFingerprint` and `descriptorRevision` |
| `POST /exchanges/preview` | The other exchange's verified documents and this exchange's own schemas |
| `POST /exchanges` | `201`, the outgoing request |
| `POST /exchanges/{id}/suspend`, `/resume` | `{"status","deleted"}` |
| `PUT /exchanges/{id}/mappings` | The peer, with the new mappings |
| `DELETE /exchanges/{id}` | `{"status":"absent","deleted"}` |
| `GET /requests` | Requests; `direction=incoming\|outgoing`, `state=pending\|granted\|denied\|expired` |
| `POST /requests/{requestId}/approve`, `/reject`, `/resend` | The request |
| `GET /events` | History; `exchangeId` to filter |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `401 UNAUTHENTICATED` | No token, expired, or not issued to `exchange-console` | Sign in again |
| `403 FORBIDDEN` | The user lacks `exchange_operator` | Assign the realm role in Keycloak |
| **Check** shows `PEER_UNVERIFIED` | The other exchange's documents are unreachable or their signature fails | Ask its Operator to run `publish`; check its front door serves `/.well-known/exchange` |
| A request shows a delivery error | The other exchange was unreachable | **Resend** in **Requests** once it is up |
| A request is `expired` | Not answered within 7 days | Send a new request |
| A mapping change has no effect | The Adapter still holds the old file for that URL | Save the mapping under a new file name |
| Suspend or remove prints `run the purge again` | signals-search did not delete the copies | Fix the search service, then `exchange-handshake purge --network-id <id>` |

## Local test operator

The realm file `signals-dpg/infra/keycloak/realms/bluedots-realm.json` holds the
role `exchange_operator` and the client `exchange-console`. Keycloak imports
the realm only when it is first created. On an existing local realm, add them
and a test user with the admin API (local admin `admin`/`admin`). On a realm that
already has the role or the client, those two calls answer `already exists`:

```sh
K=http://localhost:8080   # stack B: 8180
T=$(curl -s -d client_id=admin-cli -d username=admin -d password=admin -d grant_type=password \
  $K/realms/master/protocol/openid-connect/token | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])')
R=$K/admin/realms/bluedots; H="Authorization: Bearer $T"
curl -s -X POST -H "$H" -H 'Content-Type: application/json' $R/roles -d '{"name":"exchange_operator"}'
curl -s -X POST -H "$H" -H 'Content-Type: application/json' $R/clients -d '{"clientId":"exchange-console","publicClient":true,"standardFlowEnabled":true,"redirectUris":["http://localhost:8092/exchange/console/*","http://localhost:8093/exchange/console/*"],"webOrigins":["http://localhost:8092","http://localhost:8093"],"attributes":{"pkce.code.challenge.method":"S256"}}'
curl -s -X POST -H "$H" -H 'Content-Type: application/json' $R/users -d '{"username":"operator-a","email":"operator-a@exchange.local","emailVerified":true,"enabled":true,"firstName":"Exchange","lastName":"Operator"}'
U=$(curl -s -H "$H" "$R/users?username=operator-a&exact=true" | python3 -c 'import json,sys;print(json.load(sys.stdin)[0]["id"])')
curl -s -X POST -H "$H" -H 'Content-Type: application/json' $R/users/$U/role-mappings/realm -d "[$(curl -s -H "$H" $R/roles/exchange_operator)]"
```

`deploy/exchange/test/run.sh` calls the APIs with a token per exchange: set
`OPERATOR_TOKEN_A` and `OPERATOR_TOKEN_B`, or a user with a password and a
client that allows the password grant (local only; see the script's header).
