"""Blue Dots commands for handshake.py.

handshake.py (OpenAgriNet's oanfed.py) calls extend() with its command list.
This adds what a Blue Dots exchange needs beside OAN's commands:

    register   our own registry entry, from the keyset in Vault
    remove     delete a peer's entry, then purge its records in signals-search
    list       the peers in our registry

and changes four of OAN's:

    publish    signs with the key from Vault; network id, registry, output and
               revision come from the environment; writes this exchange's item
               schemas, read from signals, under schemas/
    admit      --map records, for a source, how a peer's pack is stored here
    suspend    withdrawing the source direction also purges the peer's records
    every one  appends a line to the handshake log

Environment:

    EXCHANGE_ID               this exchange's id (also read by handshake.py)
    REGISTRY_URL              this exchange's registry
    EXCHANGE_NAME             name in our registry entry (default: EXCHANGE_ID)
    EXCHANGE_BASE_URL         address in our registry entry (default: https://EXCHANGE_ID)
    SIGNALS_API_URL           signals API the item schemas are read from
    VAULT_ADDR, VAULT_PATH    where the keyset is (VAULT_PATH default secret/data/keys)
    VAULT_ROLE_ID, VAULT_SECRET_ID   AppRole allowed to read it
    WELL_KNOWN_OUT            directory .well-known/ is written into
    SIGNALS_SEARCH_URL        signals-search base URL for the purge
    KEYCLOAK_TOKEN_URL        token endpoint of this exchange's Keycloak realm, for the purge
    EXCHANGE_ADAPTER_CLIENT_ID      Keycloak client of the Adapter (default exchange-adapter)
    EXCHANGE_ADAPTER_CLIENT_SECRET  its secret; the purge is sent with its token
    HANDSHAKE_LOG             log file (default /var/log/exchange/handshake.log)
"""

import argparse, importlib, json, os, pathlib, re, sys, tempfile, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone

# handshake.py, as the module that is running: it passes itself to extend(),
# so an error raised here is the class its main() catches.
h = None

LOG_PATH = os.environ.get("HANDSHAKE_LOG", "/var/log/exchange/handshake.log")


def env(name, default=None):
    value = os.environ.get(name, default)
    if value in (None, ""):
        raise h.FederationError(f"{name} is not set")
    return value


def exchange_id():
    return os.environ.get("EXCHANGE_ID") or env("HANDSHAKE_NETWORK_ID")


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --- Vault ----------------------------------------------------------------

def _http_json(method, url, body=None, headers=None, timeout=15):
    # A JSON content type only with a body: signals-search (Fastify) refuses an
    # empty body declared as JSON, which is what a DELETE would send.
    sent = {} if body is None else {"Content-Type": "application/json"}
    request = urllib.request.Request(
        url, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={**sent, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as err:
        return err.code, None
    except Exception as err:
        raise h.FederationError(f"{method} {url}: {err}") from err


def vault_keyset(network_id):
    """This exchange's keyset from Vault, read with its AppRole."""
    addr = env("VAULT_ADDR").rstrip("/")
    status, login = _http_json("POST", f"{addr}/v1/auth/approle/login",
                               {"role_id": env("VAULT_ROLE_ID"), "secret_id": env("VAULT_SECRET_ID")})
    if status != 200:
        raise h.FederationError(f"Vault AppRole login returned {status}")
    token = login["auth"]["client_token"]
    path = os.environ.get("VAULT_PATH", "secret/data/keys").strip("/")
    status, secret = _http_json("GET", f"{addr}/v1/{path}/{network_id}", headers={"X-Vault-Token": token})
    if status != 200:
        raise h.FederationError(f"no keyset for {network_id} in Vault at {path} ({status}); "
                                f"run exchange-keygen first")
    data = secret["data"]["data"]
    if not h.RECORD_ID.fullmatch(data.get("uniqueKeyID", "")):
        raise h.FederationError(f"Vault key id {data.get('uniqueKeyID')!r} is not a registry "
                                f"record id (1-<uuid>); regenerate the keyset")
    return data


# --- item schemas -----------------------------------------------------------

# A network, domain or item type as a URL path and a directory name.
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def network_item_schemas():
    """Every item schema of this exchange's network config, read from signals:
    [{network, domain, item_type, schema, served, age_gated}]. Signals marks each
    `served` (R1.8); an entry without the flag counts as served. `age_gated` is
    the domain's `guardian_consent_required` in the network config, true when
    absent (signals-search's rule for what it shares)."""
    url = env("SIGNALS_API_URL").rstrip("/") + "/api/v1/network/schemas"
    status, body = _http_json("GET", url)
    if status != 200 or not isinstance(body, list):
        raise h.FederationError(f"GET {url} returned {status}")
    gated = {}
    for entry in body:
        if isinstance(entry, dict) and entry.get("kind") == "network_config" and isinstance(entry.get("schema"), dict):
            config = entry["schema"]
            for domain in config.get("domains") or []:
                if isinstance(domain, dict):
                    gated[(entry.get("network") or config.get("id"), domain.get("id"))] = \
                        domain.get("guardian_consent_required", True) is not False
    schemas = []
    for entry in body:
        if not isinstance(entry, dict) or entry.get("kind") != "domain_item_schema":
            continue
        names = [entry.get(k) for k in ("network", "domain", "item_type")]
        if not all(isinstance(n, str) and SEGMENT.fullmatch(n) for n in names):
            raise h.FederationError(f"signals names an item schema {'/'.join(map(str, names))!r} "
                                    f"that cannot be a URL path")
        if not isinstance(entry.get("schema"), dict):
            raise h.FederationError(f"signals item schema {'/'.join(names)} has no schema")
        schemas.append({"network": names[0], "domain": names[1], "item_type": names[2],
                        "schema": entry["schema"], "served": entry.get("served") is not False,
                        "age_gated": gated.get((names[0], names[1]), True)})
    return sorted(schemas, key=lambda s: (s["network"], s["domain"], s["item_type"]))


def signals_schemas():
    """The item schemas this exchange serves: the only ones it advertises (R1.8,
    R1.9 R9-8)."""
    served = [s for s in network_item_schemas() if s["served"]]
    if not served:
        raise h.FederationError("signals serves no item schemas")
    return served


def pack_scope(url):
    """(network, domain, item_type) of a Blue Dots pack URL
    (https://<exchange>/schemas/<network>/<domain>/<item_type>/...), or None."""
    path = urllib.parse.urlsplit(url).path if isinstance(url, str) else ""
    parts = path.split("/schemas/", 1)
    if len(parts) != 2:
        return None
    segments = [p for p in parts[1].split("/") if p]
    if len(segments) < 3 or not all(SEGMENT.fullmatch(p) for p in segments[:3]):
        return None
    return tuple(segments[:3])


def schema_base(network_id, schema):
    return f"https://{network_id}/schemas/{schema['network']}/{schema['domain']}/{schema['item_type']}/"


def pack_url(network_id, schema):
    return schema_base(network_id, schema) + "attributes.yaml"


def schema_row(network_id, schema):
    """The SchemaRegistry row for one item schema: profile_1.0 is version v1.0."""
    item_type = schema["item_type"]
    name, _, version = item_type.rpartition("_")
    if not name or not re.fullmatch(r"[0-9]+\.[0-9]+", version):
        raise h.FederationError(f"item type {item_type!r} does not end in a version like _1.0")
    return {"capabilityCode": f"bluedots:{schema['network']}.{schema['domain']}.{item_type}",
            "name": item_type, "version": f"v{version}", "schemaUrl": pack_url(network_id, schema)}


def write_schemas(out, network_id, schemas):
    """Each item schema as attributes.yaml (JSON is YAML) beside its context.jsonld."""
    for schema in schemas:
        directory = pathlib.Path(out) / "schemas" / schema["network"] / schema["domain"] / schema["item_type"]
        directory.mkdir(parents=True, exist_ok=True)
        h.write_atomically(directory / "attributes.yaml", schema["schema"])
        h.write_atomically(directory / "context.jsonld",
                           {"@context": {"@version": 1.1, "@vocab": schema_base(network_id, schema)}})
        print(f"  schema {pack_url(network_id, schema)}")


# --- the handshake log ----------------------------------------------------

def status_of(registry, network_id):
    try:
        entry = registry.participant(network_id)
    except h.FederationError:
        return None
    return entry.get("status") if entry else "absent"


def logged(command, run):
    """Wrap a command so every run appends one JSON line to the log and stdout."""
    def wrapped(args):
        peer = getattr(args, "network_id", None) if command not in ("publish", "register", "list") else None
        registry = None
        before = after = None
        if peer and command in ("admit", "suspend", "remove"):
            registry = h.open_registry()
            before = status_of(registry, peer)
        line = {"time": now_utc(), "command": command, "exchangeId": peer or exchange_id(),
                "direction": getattr(args, "direction", None)}
        try:
            code = run(args)
            line["result"] = "ok" if not code else f"exit {code}"
            return code
        except h.FederationError as err:
            line["result"] = "error"
            line["error"] = str(err)
            raise
        finally:
            if registry is not None:
                after = status_of(registry, peer)
                line["statusBefore"], line["statusAfter"] = before, after
            write_log(line)
    return wrapped


def write_log(line):
    text = json.dumps({k: v for k, v in line.items() if v is not None})
    print(text)
    try:
        path = pathlib.Path(LOG_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a") as f:
            f.write(text + "\n")
    except OSError as err:
        print(f"handshake: could not write {LOG_PATH}: {err}", file=sys.stderr)


# --- signals-search purge -------------------------------------------------

def adapter_token(timeout=15):
    """The Adapter's Keycloak client-credentials token: signals-search accepts
    the purge from the Adapter's client only, never from an API key."""
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": os.environ.get("EXCHANGE_ADAPTER_CLIENT_ID") or "exchange-adapter",
        "client_secret": env("EXCHANGE_ADAPTER_CLIENT_SECRET"),
    }).encode()
    url = env("KEYCLOAK_TOKEN_URL")
    request = urllib.request.Request(
        url, method="POST", data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            token = json.loads(response.read() or b"{}").get("access_token")
    except Exception as err:
        raise h.FederationError(f"token from {url}: {err}") from err
    if not isinstance(token, str) or not token:
        raise h.FederationError(f"token from {url}: the answer has no access_token")
    return token


def purge(network_id):
    """Delete the records copied from this exchange. The registry change already
    happened, so a failure says to re-run rather than undoing it."""
    base = env("SIGNALS_SEARCH_URL").rstrip("/")
    headers = {"Authorization": f"Bearer {adapter_token()}"}
    status, answer = _http_json("DELETE", f"{base}/v1/exchanges/{network_id}/records", headers=headers)
    if not 200 <= status < 300:
        raise h.FederationError(
            f"purge of {network_id} in signals-search returned {status}; the registry change "
            f"is already made, so re-run the purge with `purge --network-id {network_id}`")
    # Only signals-search answers with what it deleted: anything else (the local
    # stub, a wrong SIGNALS_SEARCH_URL) deleted nothing, whatever its status.
    if not isinstance(answer, dict) or not isinstance(answer.get("deleted"), int):
        raise h.FederationError(
            f"purge of {network_id}: {base} did not answer as signals-search does, so nothing "
            f"was deleted; check SIGNALS_SEARCH_URL, then run `purge --network-id {network_id}`")
    print(f"purged {network_id}'s records in signals-search ({answer['deleted']} deleted)")


# --- commands -------------------------------------------------------------

def cmd_register(args):
    """Create our own entry from the Vault keyset, and the schema packs we publish.
    Create only: an entry that exists is checked, never rewritten."""
    network_id = exchange_id()
    registry = h.Registry(env("REGISTRY_URL"), network_id)
    keyset = vault_keyset(network_id)
    kid = keyset["uniqueKeyID"]
    public = keyset["signingPublicKey"]

    held = registry.participant(network_id)
    if held is None:
        registry.create({
            "participantId": network_id,
            "name": os.environ.get("EXCHANGE_NAME") or network_id,
            "type": "node", "status": "active", "role": ["network"],
            "baseUrl": os.environ.get("EXCHANGE_BASE_URL") or f"https://{network_id}",
            # Sunbird keeps a supplied osid only without its "1-" prefix, and only on
            # create; it prepends its own. So the key lands under kid exactly.
            "keys": [{"osid": kid.removeprefix("1-"), "alg": "ed25519", "key": public,
                      "status": "active", "validFrom": now_utc()},
                     *([{"alg": "x25519", "key": keyset["encrPublicKey"],
                         "status": "active", "validFrom": now_utc()}]
                       if keyset.get("encrPublicKey") else [])],
        })
        print(f"registered {network_id}")
    else:
        print(f"{network_id} is already registered")
        if [k.get("key") for k in h.signing_keys(held.get("keys"))] != [public]:
            # The key store was reset (a new keyset) while the registry kept the
            # old entry: other exchanges hold the old key, so nothing would verify.
            raise h.FederationError(
                f"the registry holds a different signing key for {network_id} than the key "
                f"store does (the key store was reset). Start this exchange afresh: drop the "
                f"registry database and start again, then connect to other exchanges again")
    h.stored_as_written(registry, network_id, kid, public)
    print(f"  signing key id {kid}")

    for row in [schema_row(network_id, s) for s in signals_schemas()]:
        if registry._search("SchemaRegistry", {"capabilityCode": {"eq": row["capabilityCode"]}}):
            print(f"  {row['capabilityCode']}: already present")
            continue
        registry._write("POST", "SchemaRegistry", {**row, "status": "active"})
        print(f"  {row['capabilityCode']}: {row['schemaUrl']}")
    return 0


def sync_schema_rows(registry, network_id, served):
    """Make the registry's SchemaRegistry rows -- what publish lists in the
    descriptor's schemas -- the served item schemas: add the missing ones, set
    served ones active again, set the others inactive (R1.9 R9-2). Only rows of
    Blue Dots item schemas (capabilityCode bluedots:...) are touched."""
    wanted = {row["capabilityCode"]: row for row in (schema_row(network_id, s) for s in served)}
    held = {r.get("capabilityCode"): r for r in registry._search("SchemaRegistry", {})
            if str(r.get("capabilityCode", "")).startswith("bluedots:")}
    for code, row in sorted(wanted.items()):
        current = held.get(code)
        if current is None:
            registry._write("POST", "SchemaRegistry", {**row, "status": "active"})
            print(f"  advertised {row['schemaUrl']}")
        elif current.get("status") != "active" or current.get("schemaUrl") != row["schemaUrl"]:
            body = {k: v for k, v in current.items() if not k.startswith("os")}
            registry._write("PUT", f"SchemaRegistry/{current['osid']}", {**body, **row, "status": "active"})
            print(f"  advertised {row['schemaUrl']}")
    for code, current in sorted(held.items()):
        if code not in wanted and current.get("status") == "active":
            body = {k: v for k, v in current.items() if not k.startswith("os")}
            registry._write("PUT", f"SchemaRegistry/{current['osid']}", {**body, "status": "inactive"})
            print(f"  no longer advertised {current.get('schemaUrl')}")


def cmd_publish(args):
    """OAN's publish, signing with the key from Vault. The key is written to a
    private file in memory only for as long as publish runs."""
    network_id = args.network_id or exchange_id()
    args.network_id = network_id
    args.registry_url = args.registry_url or env("REGISTRY_URL")
    args.out = args.out or env("WELL_KNOWN_OUT")
    if args.revision is None:
        descriptor = pathlib.Path(args.out) / ".well-known" / pathlib.PurePosixPath(h.WELL_KNOWN_DESCRIPTOR).name
        args.revision = h.last_published_revision(descriptor) + 1
    keyset = vault_keyset(network_id)
    schemas = network_item_schemas()
    served = [s for s in schemas if s["served"]]
    if not served:
        raise h.FederationError("signals serves no item schemas")
    # Every item schema of the network is written, so a mapping target that is
    # not served here (an exchange-only domain, R1.8) still resolves; only the
    # served ones are advertised (R1.9 R9-8).
    write_schemas(args.out, network_id, schemas)
    sync_schema_rows(h.Registry(args.registry_url, network_id), network_id, served)
    args.age_gated_domains = sorted({f"{s['network']}/{s['domain']}" for s in served if s["age_gated"]})
    shm = "/dev/shm" if os.path.isdir("/dev/shm") else None
    fd, path = tempfile.mkstemp(prefix="handshake-", suffix=".json", dir=shm)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"signingPrivate": keyset["signingPrivateKey"],
                       "encPublic": keyset.get("encrPublicKey", "")}, f)
        args.keys = path
        return h.cmd_publish(args)
    finally:
        os.unlink(path)


def parse_maps(args):
    """--map entries as schemaMappings, checked against what can be agreed."""
    maps = args.map or []
    if not maps:
        return []
    if args.direction != "source":
        raise h.FederationError("--map applies only to --direction source")
    entries = []
    for values in maps:
        if len(values) not in (2, 3):
            raise h.FederationError("--map takes <peer pack> <our pack> [<mapping url>]")
        entry = {"schemaPack": values[0], "mapTo": values[1]}
        if len(values) == 3:
            if not h._is_https_url(values[2]):
                raise h.FederationError(f"mapping {values[2]!r} is not an https URL")
            entry["mapping"] = values[2]
        entries.append(entry)
    peers = [e["schemaPack"] for e in entries]
    if len(set(peers)) != len(peers):
        raise h.FederationError("--map names the same peer pack twice")

    # The packs this run admits, resolved as admit resolves them.
    _, _, published = h.fetcher_from(args).fetch(args.network_id)
    packs = sorted({p.strip() for p in args.schema_packs.split(",") if p.strip()})
    if packs == ["all"]:
        packs = sorted(published)
    # A target is any item schema of this exchange's network, served or not:
    # copies may land in an exchange-only domain (R1.8, R1.9 R9-3).
    own = exchange_id()
    ours = {pack_url(own, s) for s in network_item_schemas()}
    for e in entries:
        if e["schemaPack"] not in packs:
            raise h.FederationError(f"--map {e['schemaPack']}: not among the packs admitted")
        if e["mapTo"] not in ours:
            raise h.FederationError(f"--map {e['mapTo']}: not an item schema of this exchange's network")
    return entries


def save_maps(network_id, entries):
    """Store the source agreement's schemaMappings: new entries replace those
    for the same pack, others are kept, and those for packs no longer admitted
    are dropped."""
    registry = h.peer_registry(network_id)
    entry = registry.participant(network_id)
    roles = entry.get("federationRole") or {}
    source = roles.get("source") or {}
    held = source.get("schemaMappings") or []
    packs = set(source.get("schemaPacks") or [])
    kept = {m["schemaPack"]: m for m in held if m.get("schemaPack") in packs}
    for m in entries:
        kept[m["schemaPack"]] = m
    mappings = [kept[p] for p in sorted(kept)]
    if mappings == held:
        return
    registry.update({**entry, "federationRole": {**roles, "source": {**source, "schemaMappings": mappings}}})
    for m in mappings:
        print(f"  {m['schemaPack']} -> {m['mapTo']}" + (f" via {m['mapping']}" if "mapping" in m else ""))


def check_source_packs(args, entries):
    """Before admitting a source: each Blue Dots pack must have somewhere to
    land here -- an item schema of this network, or a --map target (R1.9 R9-6) --
    and a pack landing in an age-gated domain needs the source to age-gate its
    own domain too (Q56)."""
    descriptor, _, published = h.fetcher_from(args).fetch(args.network_id)
    packs = sorted({p.strip() for p in args.schema_packs.split(",") if p.strip()})
    if packs == ["all"]:
        packs = sorted(published)
    mapped = {e["schemaPack"]: e["mapTo"] for e in entries}
    schemas = {(s["network"], s["domain"], s["item_type"]): s for s in network_item_schemas()}
    theirs = set(descriptor.get("ageGatedDomains") or [])
    for pack in packs:
        scope = pack_scope(pack)
        if scope is None:
            continue
        target = pack_scope(mapped[pack]) if pack in mapped else scope
        if target not in schemas:
            raise h.FederationError(
                f"{pack}: this exchange's network has no item schema {'/'.join(scope)}; "
                f"name a target with --map")
        if schemas[target]["age_gated"] and f"{scope[0]}/{scope[1]}" not in theirs:
            raise h.FederationError(
                f"{pack}: {target[0]}/{target[1]} is age-gated here, and {args.network_id} does not "
                f"state that it age-gates {scope[0]}/{scope[1]} (ageGatedDomains in its descriptor)")


def published_kids(out):
    """The key ids in our published jwks.json, or none when it is missing."""
    path = pathlib.Path(out) / ".well-known" / "jwks.json"
    if not path.is_file():
        return []
    return [k.get("kid") for k in json.loads(path.read_text()).get("keys", [])]


def cmd_init(args):
    """First start (R2.6): register this exchange, then publish it once. Run by
    the deployment's init container on every start; once a descriptor is
    published with the key in the key store it does nothing more, so a restart
    never raises the revision. A descriptor with another key (the key store was
    reset) is published again.
    Publishing again (a new schema, another projection TTL) is done from the
    aggregator console."""
    cmd_register(args)
    out = env("WELL_KNOWN_OUT")
    descriptor = pathlib.Path(out) / ".well-known" / pathlib.PurePosixPath(h.WELL_KNOWN_DESCRIPTOR).name
    held = h.last_published_revision(descriptor)
    if held > 0:
        if vault_keyset(exchange_id())["uniqueKeyID"] in published_kids(out):
            print(f"{exchange_id()} is already published at revision {held}; nothing to do")
            return None
        # The key store was reset since: the documents name a key nobody holds.
        print(f"{exchange_id()}: the published documents carry another signing key; publishing again")
    ttl = os.environ.get("EXCHANGE_PROJECTION_TTL", "7200").strip()
    return cmd_publish(argparse.Namespace(
        network_id=None, registry_url=None, registry_timeout=30, out=out, revision=None, keys=None,
        operator=os.environ.get("EXCHANGE_OPERATOR", ""),
        operating_profile=os.environ.get("HANDSHAKE_OPERATING_PROFILE", "OAN/v0.1,Beckn/v2"),
        status="Active", projection_ttl=int(ttl) if ttl else None))


def cmd_admit(args):
    """OAN's admit; for a source, also the schemaMappings named by --map, after
    checking that each pack can be stored here."""
    entries = parse_maps(args)
    if args.direction == "source":
        check_source_packs(args, entries)
    code = h.cmd_admit(args)
    if args.direction == "source":
        save_maps(args.network_id, entries)
    return code


def cmd_suspend(args):
    """OAN's suspend; withdrawing source also purges what we copied from them."""
    code = h.cmd_suspend(args)
    if args.direction == "source":
        purge(args.network_id)
    return code


def cmd_remove(args):
    """Delete a peer's entry, then purge its records. Admitting it again later
    starts from nothing."""
    registry = h.peer_registry(args.network_id)
    entry = registry.participant(args.network_id)
    if entry is None:
        raise h.FederationError(f"{args.network_id} is not in our registry")
    status, _ = _http_json("DELETE", f"{registry.url}/api/v1/Participant/{entry['osid']}")
    if status != 200:
        raise h.FederationError(f"registry delete of {args.network_id} returned {status}")
    if registry.participant(args.network_id) is not None:
        raise h.FederationError(f"the registry still holds {args.network_id}")
    print(f"removed {args.network_id}")
    purge(args.network_id)
    return 0


def cmd_purge(args):
    """Delete the records copied from one exchange, again: for a purge that
    failed after remove or suspend had already changed the registry."""
    purge(args.network_id)
    return 0


def cmd_list(args):
    """The peers in our registry, one line each."""
    own = exchange_id()
    registry = h.Registry(env("REGISTRY_URL"), own)
    for entry in sorted(registry._search("Participant", {}), key=lambda e: e.get("participantId", "")):
        if entry.get("participantId") == own:
            continue
        roles = entry.get("federationRole") or {}
        directions = ",".join(d for d in h.DIRECTIONS if d in roles) or "-"
        print(f"{entry['participantId']}\t{entry.get('status')}\t{directions}")
    return 0


# --- wiring ---------------------------------------------------------------

def _optional(parser, *dests):
    for action in parser._actions:
        if action.dest in dests:
            action.required = False
            action.default = None


def extend(commands, module=None):
    """Add the Blue Dots commands to handshake.py's, and adjust OAN's."""
    global h
    h = module or importlib.import_module("handshake")
    choices = commands.choices

    publish = choices["publish"]
    _optional(publish, "network_id", "registry_url", "revision", "out", "keys")
    publish.set_defaults(run=logged("publish", cmd_publish))

    out = os.environ.get("WELL_KNOWN_OUT")
    for name in ("verify", "refresh"):
        choices[name].set_defaults(run=logged(name, choices[name].get_default("run")))

    admit = choices["admit"]
    if out:
        admit.set_defaults(out=out)
    admit.add_argument("--map", action="append", nargs="+", metavar="URL",
                       help="source only, repeatable: <peer pack> <our pack> [<mapping url>]; "
                            "how the peer's records are stored here")
    admit.set_defaults(run=logged("admit", cmd_admit))

    choices["suspend"].set_defaults(run=logged("suspend", cmd_suspend))

    register = commands.add_parser("register", help="create our own entry from the Vault keyset")
    register.set_defaults(run=logged("register", cmd_register))

    init = commands.add_parser("init", help="first start: register, then publish once (init container)")
    init.set_defaults(run=logged("init", cmd_init))

    remove = commands.add_parser("remove", help="delete a peer's entry and purge its records")
    remove.add_argument("--network-id", required=True, help="the peer, by its domain")
    remove.set_defaults(run=logged("remove", cmd_remove))

    purge_cmd = commands.add_parser("purge", help="delete the records copied from a peer, again")
    purge_cmd.add_argument("--network-id", required=True, help="the peer, by its domain")
    purge_cmd.set_defaults(run=logged("purge", cmd_purge))

    list_cmd = commands.add_parser("list", help="the peers in our registry")
    list_cmd.set_defaults(run=cmd_list)
