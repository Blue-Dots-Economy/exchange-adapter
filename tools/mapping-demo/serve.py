#!/usr/bin/env python3
"""Schema mapping tool: compare a source exchange's item schema with a target
exchange's, build the JSONata mapping between them, test it on the source's
records, and save it where the target exchange serves it (R1.9).

    python3 tools/mapping-demo/serve.py [--port 8765]

Local tool for the two-stack setup: listens on 127.0.0.1. Standard library
only, except "Ask Claude", which needs the `anthropic` package and Anthropic
credentials (ANTHROPIC_API_KEY or an `ant auth login` profile).
"""
import argparse, json, pathlib, re, ssl, subprocess, threading, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parent.parent
MAPPINGS = REPO / "deploy" / "exchange" / "mappings"

# The two local stacks. Their exchange ids resolve only inside Docker, so a
# link naming one is fetched through the stack's front door on localhost.
EXCHANGES = {
    "exchange-a.local": {"edge": "https://localhost:8443", "postgres": "signals-postgres",
                         "adapter": "exchange-a-adapter", "adapterUrl": "http://localhost:8092",
                         "portal": "http://localhost:5173"},
    "exchange-b.local": {"edge": "https://localhost:8444", "postgres": "signals-b-postgres",
                         "adapter": "exchange-b-adapter", "adapterUrl": "http://localhost:8093",
                         "portal": "http://localhost:3000"},
}
DEFAULTS = {
    "source": "https://exchange-b.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml",
    "target": "https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml",
}
STATIC = {"/": "index.html", "/index.html": "index.html", "/app.js": "app.js",
          "/jsonata.min.js": "jsonata.min.js", "/js-yaml.min.js": "js-yaml.min.js"}
EXCHANGE_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{0,252}$")
ITEM_TYPE = re.compile(r"^[a-z0-9_]+_\d+(\.\d+)*$")
MAX_BODY = 2 << 20
CLAUDE_MODEL = "claude-opus-5-5"

apply_lock = threading.Lock()
_insecure = ssl.create_default_context()
_insecure.check_hostname = False
_insecure.verify_mode = ssl.CERT_NONE


class Refused(Exception):
    """A request this tool will not carry out; the message goes to the page."""


def local_url(url):
    """A link to a local exchange, rewritten to its front door on localhost."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise Refused("enter an http(s) link")
    stack = EXCHANGES.get(parts.hostname)
    if not stack:
        return url, None
    edge = urllib.parse.urlsplit(stack["edge"])
    # The local front doors use the stacks' own CA, unknown to this machine.
    return urllib.parse.urlunsplit((edge.scheme, edge.netloc, parts.path, parts.query, "")), _insecure


def fetch_text(url, timeout=10):
    target, context = local_url(url)
    try:
        with urllib.request.urlopen(target, timeout=timeout, context=context) as response:
            body = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as err:
        raise Refused(f"{url} answered {err.code}")
    except (urllib.error.URLError, OSError) as err:
        raise Refused(f"could not reach {url}: {getattr(err, 'reason', err)}")
    if len(body) > MAX_BODY:
        raise Refused(f"{url} is larger than {MAX_BODY >> 20} MB")
    return body.decode("utf-8", "replace")


def stack(exchange):
    if exchange not in EXCHANGES:
        raise Refused(f"{exchange} is not one of the local stacks ({', '.join(EXCHANGES)})")
    return EXCHANGES[exchange]


def records(exchange, item_type):
    if not ITEM_TYPE.match(item_type or ""):
        raise Refused(f"not an item type: {item_type!r}")
    sql = ("SELECT json_build_object('item_id', item_id, 'item_state', item_state, "
           "'item_locations', item_locations) FROM items "
           f"WHERE item_type = '{item_type}' AND item_network NOT LIKE '%.%' ORDER BY item_id LIMIT 50")
    out = subprocess.run(["docker", "exec", stack(exchange)["postgres"], "sh", "-c",
                          'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$0"', sql],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise Refused(f"reading {exchange}'s records: {out.stderr.strip()[:300]}")
    return [json.loads(line) for line in out.stdout.splitlines() if line.strip()]


def mapping_path(target, source, item_type):
    for value, pattern, what in ((target, EXCHANGE_ID, "target exchange"), (source, EXCHANGE_ID, "source exchange"),
                                 (item_type, ITEM_TYPE, "item type")):
        if not pattern.match(value or ""):
            raise Refused(f"not a valid {what}: {value!r}")
    rel = f"{target}/{source}/{item_type}.yaml"
    return MAPPINGS / rel, rel


def git(*args):
    return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, timeout=15)


def mapping_state(target, source, item_type):
    path, rel = mapping_path(target, source, item_type)
    repo_rel = str(path.relative_to(REPO))
    committed = git("show", f"HEAD:{repo_rel}")
    return {"path": repo_rel, "text": path.read_text() if path.is_file() else None,
            "committed": committed.stdout if committed.returncode == 0 else None,
            "url": f"https://{target}/mappings/{source}/{item_type}.yaml"}


def save(body):
    target, source, item_type, text = (body.get(k) for k in ("target", "source", "itemType", "mapping"))
    if not isinstance(text, str) or "response:" not in text:
        raise Refused("not a mapping file: no response section")
    path, rel = mapping_path(target, source, item_type)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text.endswith("\n") else text + "\n")
    state = mapping_state(target, source, item_type)
    served = None
    if target in EXCHANGES:
        try:
            served = fetch_text(state["url"]) == path.read_text()
        except Refused:
            served = False
    return {**state, "served": served}


def restore(body):
    state = mapping_state(body.get("target"), body.get("source"), body.get("itemType"))
    if state["committed"] is None:
        raise Refused("this mapping file is not committed, so there is nothing to restore")
    (REPO / state["path"]).write_text(state["committed"])
    return mapping_state(body.get("target"), body.get("source"), body.get("itemType"))


def http_status(method, url, body=None, timeout=10):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status
    except urllib.error.HTTPError as err:
        return err.code
    except (urllib.error.URLError, OSError):
        return None


def wait_for(check, seconds, step=2):
    deadline = time.time() + seconds
    while time.time() < deadline:
        result = check()
        if result:
            return result
        time.sleep(step)
    return None


def sync_lines(container, since):
    out = subprocess.run(["docker", "logs", "--since", since, container], capture_output=True, text=True, timeout=30)
    lines = []
    for raw in (out.stdout + out.stderr).splitlines():
        try:
            message = json.loads(raw).get("message", "")
        except ValueError:
            continue
        if any(k in message for k in ("record rejected", "exchange synced", "sync stopped", "refused the crawl")):
            short = message.split("catalogcrawler: ", 1)[-1]
            lines.append(re.sub(r" (schemaPack|syncRunId)=\S+", "", short))
    return lines


def sync(body):
    """Restart the target's Adapter (it keeps a used mapping for an hour) and
    sync it from the source. For an exchange the target already admits."""
    target, source = stack(body.get("target")), body.get("source")
    if not EXCHANGE_ID.match(source or ""):
        raise Refused(f"not a valid source exchange: {source!r}")
    subprocess.run(["docker", "restart", target["adapter"]], check=True, capture_output=True, timeout=120)
    if not wait_for(lambda: http_status("GET", f"{target['adapterUrl']}/health") == 200, 90):
        raise Refused("the Adapter did not come back after the restart")
    since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not wait_for(lambda: http_status("POST", f"{target['adapterUrl']}/crawl/sync", {"exchangeId": source}) == 202, 90, 5):
        raise Refused("the Adapter did not accept the sync (a sync may still be running)")
    finished = lambda: (lambda ls: ls if any(k in l for l in ls for k in ("exchange synced", "sync stopped")) else None)(
        sync_lines(target["adapter"], since))
    lines = wait_for(finished, 120)
    if not lines:
        raise Refused("no sync result in the Adapter log after 2 minutes; is the source admitted?")
    return {"lines": lines}


# ---- Ask Claude ------------------------------------------------------------

SUGGESTION_SCHEMA = {
    "type": "object",
    "properties": {"suggestions": {"type": "array", "items": {
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "the target field this decides"},
            "source": {"type": ["string", "null"], "description": "source field feeding it, or null to leave it empty"},
            "sub": {"type": ["string", "null"], "description": "sub-field of an object source field, else null"},
            "values": {"type": "array", "items": {
                "type": "object",
                "properties": {"from": {"type": "string"},
                               "to": {"type": "string", "description": "target value as JSON text, or __reject__"}},
                "required": ["from", "to"], "additionalProperties": False}},
            "reason": {"type": "string"},
        },
        "required": ["target", "source", "sub", "values", "reason"], "additionalProperties": False}}},
    "required": ["suggestions"], "additionalProperties": False,
}

SYSTEM = """You help map records between two JSON Schemas of the same kind of item, so that one
exchange can store another exchange's records in its own schema. For each open question you
are given, suggest which source field fills the target field (or none), and for value lists,
which target value each source value becomes. Use "__reject__" for a source value with no
sensible target value: records with it are then rejected rather than stored with a wrong value.
Base suggestions on field names, labels, types and allowed values; give a one-sentence reason."""


def compact_schema(schema):
    props = (schema or {}).get("properties") or {}
    keep = ("title", "type", "enum", "private", "properties", "items")
    return {"required": (schema or {}).get("required", []),
            "properties": {k: {x: v[x] for x in keep if x in v} for k, v in props.items()}}


def ask_claude(body):
    try:
        import anthropic
    except ImportError:
        raise Refused("Ask Claude needs the anthropic package: pip install anthropic")
    question = {"source_schema": compact_schema(body.get("sourceSchema")),
                "target_schema": compact_schema(body.get("targetSchema")),
                "open_questions": body.get("questions") or [],
                "source_values_seen_in_records": body.get("valuesSeen") or {}}
    try:
        client = anthropic.Anthropic()
        response = client.beta.messages.create(
            model=CLAUDE_MODEL,
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=SYSTEM,
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": SUGGESTION_SCHEMA}},
            messages=[{"role": "user", "content": json.dumps(question)}],
        )
    except TypeError as err:
        if "authentication" not in str(err):
            raise
        raise Refused("no Anthropic credentials: set ANTHROPIC_API_KEY or run `ant auth login`, then restart this tool")
    except anthropic.AuthenticationError:
        raise Refused("Anthropic credentials missing or invalid: set ANTHROPIC_API_KEY or run `ant auth login`")
    except anthropic.PermissionDeniedError:
        raise Refused("the Anthropic credentials lack permission for this model")
    except anthropic.RateLimitError:
        raise Refused("rate limited by the Anthropic API; try again shortly")
    except anthropic.APIStatusError as err:
        raise Refused(f"Anthropic API error {err.status_code}: {err.message}")
    except anthropic.APIConnectionError:
        raise Refused("could not reach the Anthropic API")
    if response.stop_reason == "refusal":
        raise Refused("Claude declined this request")
    if response.stop_reason == "max_tokens":
        raise Refused("Claude's answer was cut off; try with fewer open questions")
    text = next((b.text for b in response.content if b.type == "text"), None)
    if text is None:
        raise Refused("Claude returned no answer")
    return json.loads(text)


# ---- HTTP ------------------------------------------------------------------

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(HERE), **kwargs)

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def answer(self, work):
        try:
            self.send_json(200, work())
        except Refused as err:
            self.send_json(400, {"error": str(err)})
        except Exception as err:
            self.send_json(500, {"error": f"{type(err).__name__}: {err}"})

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        routes = {
            "/api/config": lambda: {"defaults": DEFAULTS, "exchanges": {k: {"portal": v["portal"]} for k, v in EXCHANGES.items()},
                                    "model": CLAUDE_MODEL},
            "/api/fetch": lambda: {"text": fetch_text(q.get("url", ""))},
            "/api/records": lambda: {"records": records(q.get("exchange"), q.get("itemType"))},
            "/api/mapping": lambda: mapping_state(q.get("target"), q.get("source"), q.get("itemType")),
        }
        if url.path in routes:
            return self.answer(routes[url.path])
        if url.path in STATIC:
            self.path = "/" + STATIC[url.path]
            return super().do_GET()
        self.send_error(404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            return self.send_json(400, {"error": "missing or too large request body"})
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            return self.send_json(400, {"error": "body is not JSON"})
        routes = {"/api/save": save, "/api/restore": restore, "/api/assist": ask_claude}
        if self.path in routes:
            return self.answer(lambda: routes[self.path](body))
        if self.path == "/api/sync":
            if not apply_lock.acquire(blocking=False):
                return self.send_json(409, {"error": "a sync is already running"})
            try:
                return self.answer(lambda: sync(body))
            finally:
                apply_lock.release()
        self.send_error(404)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"schema mapping tool on http://localhost:{args.port}  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
