"""Checks for the Blue Dots additions in bluedots.py.

    python3 -m unittest test_bluedots.py

Uses the registry and fetcher stubs of test_handshake.py.
"""

import pathlib, sys, tempfile, unittest, unittest.mock
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import test_handshake as th
import bluedots

o = th.o
bluedots.h = o

PEER_JOB = "https://network-a.example.org/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml"
PEER_PROFILE = "https://network-a.example.org/schemas/blue_dot/seeker/profile_1.0/attributes.yaml"
OUR_JOB = th.OUR_PACK
MAPPING = "https://network-b.example.org/mappings/network-a.example.org/job_posting_1.0.yaml"


class Maps(th.Base):
    """admit --map, against a peer publishing PEER_JOB and PEER_PROFILE."""

    def setUp(self):
        packs, real_open, real_fetcher = th.StubRegistry.schema_packs, o.open_registry, o.fetcher_from
        self.addCleanup(setattr, th.StubRegistry, "schema_packs", packs)
        self.addCleanup(setattr, o, "open_registry", real_open)
        self.addCleanup(setattr, o, "fetcher_from", real_fetcher)
        th.StubRegistry.schema_packs = lambda _self: [PEER_JOB, PEER_PROFILE]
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
            ("does not publish it", {}, (PEER_JOB, PEER_PROFILE)),
            ("not an https URL", {}, (PEER_JOB, OUR_JOB, "http://example.org/m.yaml")),
            ("only to --direction source", dict(direction="requester", packs=OUR_JOB), (PEER_JOB, OUR_JOB)),
            ("takes <peer pack>", {}, (PEER_JOB,)),
        ]
        for message, kwargs, m in cases:
            with self.subTest(message):
                with self.assertRaisesRegex(o.FederationError, message):
                    self.admit(m, **kwargs)
                self.assertIsNone(self.ours.participant(th.NETWORK))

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
