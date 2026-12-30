"""Checks for the Blue Dots additions in bluedots.py.

    python3 -m unittest test_bluedots.py

Uses the registry and fetcher stubs of test_handshake.py.
"""

import argparse, pathlib, sys, tempfile, unittest, unittest.mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_handshake as th
import bluedots

o = th.o
bluedots.h = o

PEER_JOB = "https://network-a.example.org/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"
PEER_PROFILE = "https://network-a.example.org/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"
PEER_JOB_V2 = "https://network-a.example.org/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml"
OWN = th.OurRegistry.own_id
OUR_JOB = f"https://{OWN}/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"
OUR_PROFILE = f"https://{OWN}/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"
MAPPING = "https://network-b.example.org/mappings/network-a.example.org/job_posting_1.0.yaml"


def item_schema(domain, item_type, served=True, age_gated=False):
    return {"network": "blue_dot", "domain": domain, "item_type": item_type, "schema": {"type": "object"},
            "served": served, "age_gated": age_gated}


# This exchange's network: it serves seekers; providers are exchange-only (R1.8).
OUR_SCHEMAS = [item_schema("provider", "job_posting_1.0", served=False),
               item_schema("seeker", "profile_1.0")]


class Maps(th.Base):
    """admit --map, against a peer publishing PEER_JOB and PEER_PROFILE."""

    def setUp(self):
        packs, real_open, real_fetcher = th.StubRegistry.schema_packs, o.open_registry, o.fetcher_from
        self.addCleanup(setattr, th.StubRegistry, "schema_packs", packs)
        self.addCleanup(setattr, o, "open_registry", real_open)
        self.addCleanup(setattr, o, "fetcher_from", real_fetcher)
        th.StubRegistry.schema_packs = lambda _self: [PEER_JOB, PEER_PROFILE]
        real_schemas = bluedots.network_item_schemas
        self.addCleanup(setattr, bluedots, "network_item_schemas", real_schemas)
        self.schemas = list(OUR_SCHEMAS)
        bluedots.network_item_schemas = lambda: self.schemas
        patcher = unittest.mock.patch.dict(o.os.environ, {"EXCHANGE_ID": OWN})
        patcher.start()
        self.addCleanup(patcher.stop)
        super().setUp()
        # As test_handshake's Admission: the peer's documents in self.dir,
        # ours in self.dir/own.
        self.ours = th.OurRegistry()
        fetcher = o.Fetcher()
        fetcher._get = lambda _, path: o.json.loads((self.dir / path.lstrip("/")).read_text())
        o.open_registry = lambda: self.ours
        o.fetcher_from = lambda _args: fetcher
        self.publish(revision=1)
        self.ours_dir = self.dir / "own"
        (self.ours_dir / ".well-known").mkdir(parents=True)
        (self.ours_dir / ".well-known" / "schema-packs.json").write_text(
            o.json.dumps({"schemaPacks": [OUR_JOB]}))

    def admit(self, *maps, direction="source", packs="all"):
        return bluedots.cmd_admit(SimpleNamespace(
            network_id=th.NETWORK, direction=direction, schema_packs=packs,
            out=str(self.ours_dir), map=[list(m) for m in maps] or None))

    def mappings(self):
        return self.ours.participant(th.NETWORK)["federationRole"]["source"].get("schemaMappings")

    def test_map_is_stored_with_the_source_agreement(self):
        self.admit((PEER_JOB, OUR_JOB, MAPPING))
        self.assertEqual(self.mappings(),
                         [{"schemaPack": PEER_JOB, "mapTo": OUR_JOB, "mapping": MAPPING}])

    def test_map_without_a_mapping_file(self):
        self.admit((PEER_JOB, OUR_JOB))
        self.assertEqual(self.mappings(), [{"schemaPack": PEER_JOB, "mapTo": OUR_JOB}])

    def test_no_map_stores_nothing(self):
        self.admit()
        self.assertIsNone(self.mappings())

    def test_admitting_again_replaces_one_and_keeps_the_others(self):
        self.admit((PEER_JOB, OUR_JOB, MAPPING), (PEER_PROFILE, OUR_JOB))
        other = MAPPING.replace("job_posting", "job_posting_v2")
        self.admit((PEER_JOB, OUR_JOB, other))
        self.assertEqual(self.mappings(), [
            {"schemaPack": PEER_JOB, "mapTo": OUR_JOB, "mapping": other},
            {"schemaPack": PEER_PROFILE, "mapTo": OUR_JOB}])

    def test_admitting_again_keeps_the_maps_when_none_is_given(self):
        self.admit((PEER_JOB, OUR_JOB, MAPPING))
        self.admit()
        self.assertEqual(len(self.mappings()), 1)

    def test_a_pack_no_longer_admitted_loses_its_map(self):
        self.admit((PEER_JOB, OUR_JOB, MAPPING), (PEER_PROFILE, OUR_JOB))
        self.admit(packs=PEER_PROFILE)
        self.assertEqual(self.mappings(), [{"schemaPack": PEER_PROFILE, "mapTo": OUR_JOB}])

    def test_refused_before_anything_is_written(self):
        cases = [
            ("not among the packs admitted", dict(packs=PEER_PROFILE), (PEER_JOB, OUR_JOB)),
            ("not an item schema of this exchange's network", {}, (PEER_JOB, PEER_PROFILE)),
            ("not an https URL", {}, (PEER_JOB, OUR_JOB, "http://example.org/m.yaml")),
            ("only to --direction source", dict(direction="requester", packs=OUR_JOB), (PEER_JOB, OUR_JOB)),
            ("takes <peer pack>", {}, (PEER_JOB,)),
        ]
        for message, kwargs, m in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(o.FederationError, message):
                    self.admit(m, **kwargs)
                self.assertIsNone(self.ours.participant(th.NETWORK))

    def test_an_exchange_only_target_is_accepted(self):
        # R1.9 R9-3: OUR_JOB is not served here (exchange-only), yet copies may land in it.
        self.admit((PEER_JOB, OUR_JOB, MAPPING))
        self.assertEqual(self.mappings()[0]["mapTo"], OUR_JOB)

    def test_a_pack_of_an_item_type_this_network_lacks_needs_a_map(self):
        # R1.9 R9-6: job_posting_2.0 is not in this network's config.
        self.schemas = OUR_SCHEMAS
        th.StubRegistry.schema_packs = lambda _self: [PEER_JOB_V2]
        self.publish(revision=2)
        with self.assertRaisesRegex(o.FederationError, "has no item schema blue_dot/provider/job_posting_2.0"):
            self.admit()
        self.assertIsNone(self.ours.participant(th.NETWORK))
        self.admit((PEER_JOB_V2, OUR_JOB, MAPPING))
        self.assertEqual(self.mappings(), [{"schemaPack": PEER_JOB_V2, "mapTo": OUR_JOB, "mapping": MAPPING}])

    def test_an_age_gated_target_needs_the_source_to_age_gate_too(self):
        # Q56: seekers are age-gated here; the peer must state it age-gates its seekers.
        self.schemas = [OUR_SCHEMAS[0], item_schema("seeker", "profile_1.0", age_gated=True)]
        with self.assertRaisesRegex(o.FederationError, "age-gated here"):
            self.admit(packs=PEER_PROFILE)
        self.publish(revision=2, age_gated_domains=["blue_dot/seeker"])
        self.admit(packs=PEER_PROFILE)
        self.assertEqual(self.ours.participant(th.NETWORK)["federationRole"]["source"]["schemaPacks"],
                         [PEER_PROFILE])

    def test_same_peer_pack_twice_is_refused(self):
        with self.assertRaisesRegex(o.FederationError, "same peer pack twice"):
            self.admit((PEER_JOB, OUR_JOB), (PEER_JOB, OUR_JOB, MAPPING))


class Schemas(unittest.TestCase):
    SCHEMA = {"network": "blue_dot", "domain": "provider", "item_type": "job_posting_1.0",
              "schema": {"type": "object"}}

    def test_row(self):
        self.assertEqual(bluedots.schema_row("exchange-a.local", self.SCHEMA), {
            "capabilityCode": "bluedots:blue_dot.provider.job_posting_1.0",
            "name": "job_posting_1.0", "version": "v1.0",
            "schemaUrl": "https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"})

    def test_item_type_without_a_version_is_refused(self):
        with self.assertRaisesRegex(o.FederationError, "does not end in a version"):
            bluedots.schema_row("exchange-a.local", {**self.SCHEMA, "item_type": "job_posting"})

    def test_files(self):
        out = pathlib.Path(tempfile.mkdtemp())
        bluedots.write_schemas(out, "exchange-a.local", [self.SCHEMA])
        directory = out / "schemas" / "blue_dot" / "provider" / "job_posting_1.0"
        self.assertEqual(o.json.loads((directory / "attributes.yaml").read_text()), {"type": "object"})
        self.assertEqual(o.json.loads((directory / "context.jsonld").read_text())["@context"]["@vocab"],
                         "https://exchange-a.local/schemas/blue_dot/provider/job_posting_1.0/")

    def test_signals_names_that_are_not_url_paths_are_refused(self):
        real = bluedots._http_json
        bluedots._http_json = lambda *_a, **_k: (200, [
            {"kind": "domain_item_schema", "network": "..", "domain": "d", "item_type": "t_1.0",
             "schema": {}}])
        try:
            with unittest.mock.patch.dict(o.os.environ, {"SIGNALS_API_URL": "http://signals"}):
                with self.assertRaisesRegex(o.FederationError, "cannot be a URL path"):
                    bluedots.signals_schemas()
        finally:
            bluedots._http_json = real


    def test_only_served_item_schemas_are_published(self):
        """An instance publishes only the domains it serves (R1.8): signals
        lists every domain of the network, marking each served or not. An
        entry without the flag (an older signals) counts as served."""
        real = bluedots._http_json
        bluedots._http_json = lambda *_a, **_k: (200, [
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "seeker",
             "item_type": "profile_1.0", "schema": {}, "served": True},
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "provider",
             "item_type": "job_posting_1.0", "schema": {}, "served": False},
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "mentor",
             "item_type": "profile_1.0", "schema": {}}])
        try:
            with unittest.mock.patch.dict(o.os.environ, {"SIGNALS_API_URL": "http://signals"}):
                domains = [s["domain"] for s in bluedots.signals_schemas()]
        finally:
            bluedots._http_json = real
        self.assertEqual(domains, ["mentor", "seeker"])


    def test_the_age_rule_comes_from_the_network_config(self):
        real = bluedots._http_json
        bluedots._http_json = lambda *_a, **_k: (200, [
            {"kind": "network_config", "network": "blue_dot", "schema": {"id": "blue_dot", "domains": [
                {"id": "seeker", "guardian_consent_required": True},
                {"id": "provider", "guardian_consent_required": False}, {"id": "mentor"}]}},
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "seeker",
             "item_type": "profile_1.0", "schema": {}, "served": True},
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "provider",
             "item_type": "job_posting_1.0", "schema": {}, "served": False},
            {"kind": "domain_item_schema", "network": "blue_dot", "domain": "mentor",
             "item_type": "profile_1.0", "schema": {}}])
        try:
            with unittest.mock.patch.dict(o.os.environ, {"SIGNALS_API_URL": "http://signals"}):
                found = {s["domain"]: (s["served"], s["age_gated"]) for s in bluedots.network_item_schemas()}
        finally:
            bluedots._http_json = real
        # A domain the config does not mark is treated as age-gated, as signals-search does.
        self.assertEqual(found, {"seeker": (True, True), "provider": (False, False), "mentor": (True, True)})


class SchemaRows(unittest.TestCase):
    """publish keeps the advertised list (SchemaRegistry rows) equal to the served
    item schemas (R1.9 R9-2, R9-8)."""

    class Rows:
        def __init__(self, rows):
            self.rows = rows
            self.writes = []

        def _search(self, entity, filters):
            return [dict(r) for r in self.rows]

        def _write(self, method, path, body):
            self.writes.append((method, path, body.get("capabilityCode"), body.get("status")))

    def test_rows_follow_what_is_served(self):
        own = "exchange-b.local"
        job2 = item_schema("provider", "job_posting_2.0")
        rows = self.Rows([
            {"osid": "1-a", **bluedots.schema_row(own, item_schema("provider", "job_posting_1.0")), "status": "active"},
            {"osid": "1-b", **bluedots.schema_row(own, item_schema("seeker", "profile_1.0")), "status": "active"},
            {"osid": "1-c", **bluedots.schema_row(own, job2), "status": "inactive"},
            {"osid": "1-x", "capabilityCode": "oan:weather", "schemaUrl": "https://x", "status": "active"},
        ])
        bluedots.sync_schema_rows(rows, own, [job2, item_schema("provider", "job_posting_3.0")])
        self.assertEqual(sorted(rows.writes), sorted([
            ("PUT", "SchemaRegistry/1-c", "bluedots:blue_dot.provider.job_posting_2.0", "active"),
            ("POST", "SchemaRegistry", "bluedots:blue_dot.provider.job_posting_3.0", "active"),
            ("PUT", "SchemaRegistry/1-a", "bluedots:blue_dot.provider.job_posting_1.0", "inactive"),
            ("PUT", "SchemaRegistry/1-b", "bluedots:blue_dot.seeker.profile_1.0", "inactive"),
        ]))

    def test_nothing_is_written_when_the_rows_already_match(self):
        own = "exchange-b.local"
        job = item_schema("provider", "job_posting_1.0")
        rows = self.Rows([{"osid": "1-a", **bluedots.schema_row(own, job), "status": "active"}])
        bluedots.sync_schema_rows(rows, own, [job])
        self.assertEqual(rows.writes, [])

    def test_pack_scope(self):
        self.assertEqual(bluedots.pack_scope(OUR_JOB), ("blue_dot", "provider", "job_posting_1.0"))
        self.assertIsNone(bluedots.pack_scope(th.PEER_PACK))


class Purge(unittest.TestCase):
    """A purge counts only when signals-search says what it deleted, and can be
    run again on its own after remove or suspend changed the registry."""

    def purge_with(self, status, answer):
        env = {"SIGNALS_SEARCH_URL": "http://search"}
        with unittest.mock.patch.dict(bluedots.os.environ, env), \
                unittest.mock.patch.object(bluedots, "adapter_token", return_value="tok"), \
                unittest.mock.patch.object(bluedots, "_http_json", return_value=(status, answer)) as call:
            bluedots.purge("exchange-b.local")
        return call

    def test_a_purge_signals_search_answered(self):
        call = self.purge_with(200, {"deleted": 3})
        self.assertEqual(call.call_args.args[:2], ("DELETE", "http://search/v1/exchanges/exchange-b.local/records"))

    def test_a_purge_carries_the_adapter_token_and_no_api_key(self):
        headers = self.purge_with(200, {"deleted": 0}).call_args.kwargs["headers"]
        self.assertEqual(headers, {"Authorization": "Bearer tok"})

    def test_the_token_is_a_client_credentials_grant_of_the_adapter_client(self):
        env = {"KEYCLOAK_TOKEN_URL": "http://kc/token", "EXCHANGE_ADAPTER_CLIENT_SECRET": "s"}
        answer = unittest.mock.MagicMock()
        answer.__enter__.return_value.read.return_value = b'{"access_token": "abc"}'
        with unittest.mock.patch.dict(bluedots.os.environ, env), \
                unittest.mock.patch.object(bluedots.urllib.request, "urlopen", return_value=answer) as opened:
            self.assertEqual(bluedots.adapter_token(), "abc")
        sent = opened.call_args.args[0]
        self.assertEqual(sent.full_url, "http://kc/token")
        self.assertEqual(
            bluedots.urllib.parse.parse_qs(sent.data.decode()),
            {"grant_type": ["client_credentials"], "client_id": ["exchange-adapter"], "client_secret": ["s"]})

    def test_no_secret_no_purge(self):
        with unittest.mock.patch.dict(bluedots.os.environ, {"KEYCLOAK_TOKEN_URL": "http://kc/token"}, clear=False):
            bluedots.os.environ.pop("EXCHANGE_ADAPTER_CLIENT_SECRET", None)
            with self.assertRaisesRegex(bluedots.h.FederationError, "EXCHANGE_ADAPTER_CLIENT_SECRET is not set"):
                bluedots.adapter_token()

    def test_an_answer_that_is_not_signals_search_fails(self):
        for answer in (None, {}, {"status": "ok"}):
            with self.assertRaisesRegex(bluedots.h.FederationError, "did not answer as signals-search"):
                self.purge_with(200, answer)

    def test_a_failed_purge_names_the_command_to_run_again(self):
        with self.assertRaisesRegex(bluedots.h.FederationError, "purge --network-id exchange-b.local"):
            self.purge_with(503, None)

    def test_purge_is_a_command(self):
        parser = argparse.ArgumentParser()
        commands = parser.add_subparsers(dest="command")
        for name in ("publish", "verify", "refresh", "admit", "suspend"):
            sub = commands.add_parser(name)
            sub.set_defaults(run=lambda args: 0)
        bluedots.extend(commands, th.o)
        args = parser.parse_args(["purge", "--network-id", "exchange-b.local"])
        with unittest.mock.patch.object(bluedots, "purge") as purge:
            self.assertEqual(bluedots.cmd_purge(args), 0)
        purge.assert_called_once_with("exchange-b.local")


class Http(unittest.TestCase):
    """A JSON content type goes only with a body: signals-search refuses an
    empty body declared as JSON, so a purge (DELETE) sent one got a 400."""

    def sent_headers(self, body):
        seen = {}

        class Answer:
            status = 200
            def read(self): return b"{}"
            def __enter__(self): return self
            def __exit__(self, *_): return False

        def fake_urlopen(request, timeout):
            seen.update({k.lower(): v for k, v in request.header_items()})
            return Answer()

        with unittest.mock.patch.object(bluedots.urllib.request, "urlopen", fake_urlopen):
            bluedots._http_json("DELETE" if body is None else "POST", "http://s/x", body, {"x-api-key": "k"})
        return seen

    def test_no_body_sends_no_content_type(self):
        headers = self.sent_headers(None)
        self.assertNotIn("content-type", headers)
        self.assertEqual(headers.get("x-api-key"), "k")

    def test_a_body_is_sent_as_json(self):
        self.assertEqual(self.sent_headers({"a": 1}).get("content-type"), "application/json")


if __name__ == "__main__":
    unittest.main()


class Init(unittest.TestCase):
    """init: register, then publish only when nothing is published yet (R2.6)."""

    def setUp(self):
        self.out = pathlib.Path(tempfile.mkdtemp())
        self.calls = []
        for name in ("cmd_register", "cmd_publish"):
            real = getattr(bluedots, name)
            self.addCleanup(setattr, bluedots, name, real)
        bluedots.cmd_register = lambda _a: self.calls.append("register")
        bluedots.cmd_publish = lambda a: self.calls.append(("publish", a.projection_ttl, a.revision))
        patcher = unittest.mock.patch.dict(o.os.environ, {"EXCHANGE_ID": OWN, "WELL_KNOWN_OUT": str(self.out)})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_first_start_registers_and_publishes(self):
        bluedots.cmd_init(argparse.Namespace())
        self.assertEqual(self.calls, ["register", ("publish", 7200, None)])

    def _published(self, kid):
        well_known = self.out / ".well-known"
        well_known.mkdir(parents=True)
        (well_known / pathlib.PurePosixPath(o.WELL_KNOWN_DESCRIPTOR).name).write_text('{"revision": 3}')
        (well_known / "jwks.json").write_text('{"keys": [{"kid": "%s"}]}' % kid)
        real = o.last_published_revision
        self.addCleanup(setattr, o, "last_published_revision", real)
        o.last_published_revision = lambda _p: 3
        self.addCleanup(setattr, bluedots, "vault_keyset", bluedots.vault_keyset)
        bluedots.vault_keyset = lambda _id: {"uniqueKeyID": "1-current"}

    def test_a_restart_does_not_publish_again(self):
        self._published("1-current")
        bluedots.cmd_init(argparse.Namespace())
        self.assertEqual(self.calls, ["register"])

    def test_documents_with_another_key_are_published_again(self):
        self._published("1-old")
        bluedots.cmd_init(argparse.Namespace())
        self.assertEqual(self.calls, ["register", ("publish", 7200, None)])

    def test_the_projection_ttl_comes_from_the_setting(self):
        with unittest.mock.patch.dict(o.os.environ, {"EXCHANGE_PROJECTION_TTL": "3600"}):
            bluedots.cmd_init(argparse.Namespace())
        self.assertEqual(self.calls[-1], ("publish", 3600, None))


class Register(unittest.TestCase):
    """register files its keys as the Participant schema allows: no use field."""

    def test_the_encryption_key_is_filed_by_alg_without_use(self):
        created = []

        class Registry:
            def __init__(self, *_a):
                pass

            def participant(self, _id):
                return None

            def create(self, record):
                created.append(record)

            def _search(self, *_a):
                return [{}]

        for name, value in (("Registry", Registry), ("stored_as_written", lambda *_a: None)):
            self.addCleanup(setattr, o, name, getattr(o, name))
            setattr(o, name, value)
        for name, value in (("vault_keyset", lambda _id: {"uniqueKeyID": "1-k", "signingPublicKey": "sig",
                                                            "encrPublicKey": "enc"}),
                            ("signals_schemas", lambda: [])):
            self.addCleanup(setattr, bluedots, name, getattr(bluedots, name))
            setattr(bluedots, name, value)
        with unittest.mock.patch.dict(o.os.environ, {"EXCHANGE_ID": OWN, "REGISTRY_URL": "http://registry"}):
            bluedots.cmd_register(argparse.Namespace())
        keys = created[0]["keys"]
        self.assertEqual([k["alg"] for k in keys], ["ed25519", "x25519"])
        self.assertFalse([k for k in keys if "use" in k])

    def _register_with_held(self, held_key):
        class Registry:
            def __init__(self, *_a):
                pass

            def participant(self, _id):
                return {"participantId": OWN, "keys": [{"osid": "k", "alg": "ed25519", "key": held_key}]}

            def _search(self, *_a):
                return [{}]

        for name, value in (("Registry", Registry), ("stored_as_written", lambda *_a: None)):
            self.addCleanup(setattr, o, name, getattr(o, name))
            setattr(o, name, value)
        for name, value in (("vault_keyset", lambda _id: {"uniqueKeyID": "1-k", "signingPublicKey": "sig"}),
                            ("signals_schemas", lambda: [])):
            self.addCleanup(setattr, bluedots, name, getattr(bluedots, name))
            setattr(bluedots, name, value)
        with unittest.mock.patch.dict(o.os.environ, {"EXCHANGE_ID": OWN, "REGISTRY_URL": "http://registry"}):
            return bluedots.cmd_register(argparse.Namespace())

    def test_a_registered_entry_with_the_same_key_is_kept(self):
        self.assertEqual(self._register_with_held("sig"), 0)

    def test_a_registered_entry_with_another_key_says_the_key_store_was_reset(self):
        with self.assertRaises(o.FederationError) as caught:
            self._register_with_held("old-sig")
        self.assertIn("key store was reset", str(caught.exception))

