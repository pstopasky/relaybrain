"""KV-V2 statistics door (`POST /knowledge/stats`) unit, contract, security and isolation tests."""
import json
import pathlib
import secrets
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.testclient import TestClient

from relaybrain import stats_door
from relaybrain.control import Control, Scope, StoreUnavailable
from relaybrain.drivers import fabric
from relaybrain.drivers.fabric import CATEGORIES, KnowledgeFabricDriver, note_ref
from relaybrain.http import application
from relaybrain.security import Guardian
from relaybrain.service import Service
from test_vault_notes import (
    AGENT,
    DOCS,
    GROUP_DIR,
    GX,
    GX_NAME,
    HUBS,
    MAP,
    MEMBER,
    OTHER,
    OTHER_DIR,
    OUTSIDER,
    OWNER,
    OWNER_DIR,
    PX,
    PX_NAME,
    PY,
    SUBS,
    Broker,
    fm,
    moc_fm,
)

GY = "44444444-5555-4666-8777-888888888888"
GY_NAME = "Group Hidden"
GY_DIR = "knowledge/groups/" + GY + "/"


def sample_broker_stats(**overrides):
    data = {
        "generated_at": "2026-11-16T16:10:00Z",
        "search_mode_default": "hybrid",
        "provenance": "live",
        "notes": {
            "by_source": {"relayhall": 12, "nim-archive": 8, "content-engine": 5, "documents": 4},
            "shared": 20,
            "public": 3,
            "groups": 6,
            "projects": 9,
            "users_total": 14,
            "total": 52,
        },
        "vectors": {
            "ledger_notes": {"kf_shared": 20, "kf_public": 3},
            "ledger_chunks": {"kf_shared": 80, "kf_public": 9},
            "live": {
                "service": "kf-rag",
                "collections": [
                    {"name": "kf_shared", "points_count": 80},
                    {"name": "kf_public", "points_count": 9},
                ],
            },
            "by_tier": {
                "kf_shared": {"notes": 20, "chunks": 80, "live_points": 80},
                "kf_public": {"notes": 3, "chunks": 9, "live_points": 9},
                "kf_groups": {"notes": 6, "chunks": 18, "live_points": 18},
                "kf_projects": {"notes": 9, "chunks": 27, "live_points": 27},
                "kf_sources": {"notes": 4, "chunks": 12, "live_points": 12},
                "users_total": {"notes": 14, "chunks": 42, "live_points": 42},
            },
        },
        "ingestion": {
            "content_engine": {"reports_total": 5, "last_poll_age_s": 120.5, "success": True},
            "documents": {"snapshots_total": 4, "needs_ocr": 1, "last_run_age_s": 45, "success": True},
            "rag_indexer": {"last_run_age_s": 15, "notes_changed": 3, "notes_skipped": 49, "success": True},
        },
        "sync": {"couchdb_up": True, "daemon_up": True, "couchdb_vault_size_bytes": 1048576},
        "storage": {"fs_total_bytes": 10000, "fs_free_bytes": 2500, "mounted": True},
        "git_snapshot": {"last_age_s": 60, "local_bare_ok": True, "gitea_ok": True},
        "backup": {"last_run_age_s": 3600, "success": True, "size_bytes": 524288},
        "restore_test": {"last_run_age_s": 7200, "success": True, "doc_count": 52},
        "privacy_canary": {"shared_leaks": 0, "rag_shared_leaks": 0, "last_run_age_s": 300},
        "vault_health": {
            "notes_total": 52,
            "orphans": 2,
            "edges": 41,
            "broken_links": 1,
            "missing_frontmatter": 0,
            "duplicates": 0,
            "stale_notes": 3,
            "total_issues": 4,
            "freshness_errors": 1,
            "freshness_warnings": 2,
        },
        "retrieval_eval": {
            "evaluated_at": "2026-07-21T02:00:00Z",
            "report": "/internal/should/never/appear/eval.md",
            "hybrid": {"mrr": 0.752, "recall_at_5": 0.914, "paraphrase_recall_at_5": 0.88},
            "lexical_baseline": {"mrr": 0.51, "recall_at_5": 0.70, "paraphrase_recall_at_5": 0.62},
        },
        "notes_over_time": [
            {"date": "2026-11-15", "notes": 50, "orphans": 3},
            {"date": "2026-11-16", "notes": 52, "orphans": 2},
        ],
    }
    data.update(overrides)
    return data


class StatsBroker(Broker):
    def __init__(self):
        super().__init__()
        self.stats_status = 200
        self.stats_payload = sample_broker_stats()
        self.stats_error = None
        self.stats_gate = None

    def __call__(self, method, target, body, timeout):
        if target == "/v0/stats":
            self.calls.append(("stats", None))
            if self.stats_gate is not None:
                self.stats_gate.wait(5)
            if self.stats_error is not None:
                raise self.stats_error
            return self.stats_status, self.stats_payload
        return super().__call__(method, target, body, timeout)


class FakeNativeStore:
    """In-memory shadow-PG document stand-in matching governor_native.NativeStore.document_digestion_counts."""

    def __init__(self, store_map):
        self.deployment = "synthetic"
        self.store_map = dict(store_map)
        self.rows = []
        self.error = None

    def add_doc(self, kind, stable_id, owner_account, digestion_state, *,
                review_paused=False, released_sha256=None, tombstoned=False, erased=False, erasure_open=False):
        self.rows.append({
            "compartment_id": self.store_map[(kind, stable_id)],
            "owner_account": owner_account,
            "digestion_state": digestion_state,
            "review_paused": review_paused,
            "released_sha256": released_sha256,
            "tombstoned": tombstoned,
            "erased": erased,
            "erasure_open": erasure_open,
        })

    def document_digestion_counts(self, *, admitted_targets=None, owner_account=None, include_paused_others=True):
        if self.error is not None:
            raise self.error
        if admitted_targets is not None:
            store_cids = {self.store_map[pair] for pair in admitted_targets if pair in self.store_map}
            if not store_cids:
                return {"working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
        else:
            store_cids = None
        counts = {"working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
        for row in self.rows:
            if row["tombstoned"] or row["erased"] or row["erasure_open"]:
                continue
            if store_cids is not None and row["compartment_id"] not in store_cids:
                continue
            is_paused_or_quarantined = row["review_paused"] or row["digestion_state"] == "quarantined"
            if not include_paused_others and is_paused_or_quarantined and row["owner_account"] != owner_account:
                continue
            if row["review_paused"] or (row["digestion_state"] == "quarantined" and row["released_sha256"] is None):
                counts["reviewPaused"] += 1
            elif row["digestion_state"] == "queued" or (row["digestion_state"] == "quarantined" and row["released_sha256"] is not None):
                counts["working"] += 1
            elif row["digestion_state"] == "done":
                counts["digested"] += 1
            elif str(row["digestion_state"]).startswith("absent:"):
                counts["failed"] += 1
        return counts


class StatsDoorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.c = Control(root / "control.db")
        self.key, self.secret = Ed25519PrivateKey.generate(), secrets.token_urlsafe(32)
        for name, account in SUBS.items():
            self.c.bind("sub-" + name, account, "fixture")
        self.personal = {
            OWNER: self.c.ensure("synthetic", "personal", OWNER, "Owner", "fixture", owner=OWNER)["id"],
            OTHER: self.c.ensure("synthetic", "personal", OTHER, "Other", "fixture", owner=OTHER)["id"],
        }
        self.px = self.c.ensure("synthetic", "project", PX, PX_NAME, "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", MEMBER, "read", "project")])["id"]
        self.py = self.c.ensure("synthetic", "project", PY, "Project Y", "fixture",
                                grants=[("user", OWNER, "read", "project"), ("user", AGENT, "read", "project")])["id"]
        self.gx = "88888888-9999-4aaa-8bbb-cccccccccccc"
        self.gy = "99999999-aaaa-4bbb-8ccc-dddddddddddd"
        with self.c.connect() as conn:
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gx, "synthetic", "group", GX, GX_NAME))
            conn.execute("INSERT INTO compartments VALUES(?,?,?,?,?,'active')",
                         (self.gy, "synthetic", "group", GY, GY_NAME))
            for subj in (OWNER, MEMBER):
                conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gx, subj))
            conn.execute("INSERT INTO grants VALUES(?,'user',?,'read','group-member')", (self.gy, AGENT))

        self.broker = StatsBroker()
        b = self.broker
        b.add("knowledge/shared/open.md", fm("Open") + "[[doc--a1b2c3d4]] [[pub-intro]]\n")
        b.add("knowledge/shared/orphan.md", fm("Orphan") + "[[py-secret]] [[gy-secret]]\n")
        b.add("knowledge/public/pub-intro.md", fm("Public Intro") + "public\n")
        b.add(HUBS + "moc-open.md", moc_fm("Open MOC") + "[[open]] [[px-note]]\n")
        b.add(HUBS + "hub-topic.md", '---\ntitle: "Topic Secrets"\ntype: hub\n---\n\n[[open]]\n')
        b.add(DOCS + "doc--a1b2c3d4.md", fm("Shared Doc") + "doc\n")
        b.add("knowledge/projects/px/px-note.md", fm("PX Note", "relayhall_project: " + PX + "\n") + "[[open]]\n")
        b.add("knowledge/projects/py/py-secret.md", fm("PY Secret", "relayhall_project: " + PY + "\n") + "[[orphan]]\n")
        b.add(GROUP_DIR + "gx-note.md", fm("GX Note") + "[[open]]\n")
        b.add(GY_DIR + "gy-secret.md", fm("GY Secret") + "[[orphan]]\n")
        b.add(OWNER_DIR + "owner-priv.md", fm("Owner Private") + "priv\n")
        b.add(OTHER_DIR + "other-priv.md", fm("Other Private") + "other priv\n")

        self.driver = KnowledgeFabricDriver.from_config(self.c, "synthetic", {
            "broker_url": "http://broker.invalid:8940",
            "credential_file": "/nonexistent/kf-credential",
            "identity_map": MAP,
            "notes": True,
        }, transport=self.broker)
        fixed_now = float(int(time.time()))
        self.driver.index_keeper._clock = lambda: fixed_now
        self.assertTrue(self.driver.index_keeper.refresh_once())
        self.g = Guardian(self.c, {"test": self.key.public_key()}, "synthetic-core", "synthetic-source", self.secret)
        self.s = Service(self.g, root / "cas", [self.driver], ["relaybrain:note", *CATEGORIES])

        store_map = {
            ("base", "shared"): "10000000-0000-4000-8000-000000000001",
            ("base", "public"): "10000000-0000-4000-8000-000000000002",
            ("base", "kf:shared"): "10000000-0000-4000-8000-000000000001",
            ("base", "kf:public"): "10000000-0000-4000-8000-000000000002",
            ("project", PX): "20000000-0000-4000-8000-000000000001",
            ("project", PY): "20000000-0000-4000-8000-000000000002",
            ("group", GX): "30000000-0000-4000-8000-000000000001",
            ("group", GY): "30000000-0000-4000-8000-000000000002",
            ("personal", OWNER): "40000000-0000-4000-8000-000000000001",
            ("personal", OTHER): "40000000-0000-4000-8000-000000000002",
        }
        self.native = FakeNativeStore(store_map)
        self.native.add_doc("base", "shared", OWNER, "done")
        self.native.add_doc("base", "shared", OWNER, "queued")
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=True)
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=False, released_sha256="a" * 64)
        self.native.add_doc("project", PX, MEMBER, "absent:parser_rejected")
        self.native.add_doc("project", PY, AGENT, "done")
        self.native.add_doc("group", GY, AGENT, "queued")
        self.native.add_doc("personal", OTHER, OTHER, "done")
        self.native.add_doc("base", "shared", OWNER, "done", tombstoned=True)
        self.native.add_doc("base", "shared", OWNER, "done", erased=True)
        self.native.add_doc("base", "shared", OWNER, "queued", erasure_open=True)

        self.gov = SimpleNamespace(deployment="synthetic", native=self.native)
        self.client = TestClient(application(self.s, self.gov))

    def tearDown(self):
        self.driver.close()
        self.tmp.cleanup()

    def assertion(self, who, *, typ="rh-knowledge-assertion+jwt", adm=None, exp_delta=30, key=None):
        now = int(time.time())
        claims = {
            "iss": "synthetic-core",
            "aud": "synthetic-source",
            "act": "relayhall-core",
            "sub": "sub-" + who,
            "grp": [],
            "iat": now,
            "nbf": now - 10,
            "exp": now + exp_delta,
            "jti": secrets.token_hex(12),
        }
        if adm is not None:
            claims["adm"] = adm
        return jwt.encode(claims, key or self.key, algorithm="EdDSA", headers={"kid": "test", "typ": typ})

    def post_stats(self, body, *, status=200, token=None):
        resp = self.client.post(
            "/knowledge/stats",
            json=body,
            headers={"Authorization": "Bearer " + (self.secret if token is None else token)},
        )
        self.assertEqual(resp.status_code, status, resp.text)
        return resp.json()

    def test_channel_auth_http_methods_and_request_validation(self):
        self.assertEqual(self.client.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate"}).status_code, 401)
        self.assertEqual(self.post_stats({"protocol_version": 2, "audience": "estate"}, token="wrong-secret", status=401),
                         {"error": "refused"})
        self.assertEqual(self.client.get("/knowledge/stats", headers={"Authorization": "Bearer " + self.secret}).status_code, 405)

        oversize = b'{"protocol_version":2,"audience":"estate","pad":"' + (b"x" * 70000) + b'"}'
        r_big = self.client.post("/knowledge/stats", content=oversize, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_big.status_code, 413)

        bad_json = self.client.post("/knowledge/stats", content=b"not-json{", headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(bad_json.status_code, 400)

        for bad in (
            {},
            {"protocol_version": 1, "audience": "estate"},
            {"protocol_version": "2", "audience": "estate"},
            {"protocol_version": True, "audience": "estate"},
            {"protocol_version": 2, "audience": "all"},
            {"protocol_version": 2, "audience": "estate", "extra": 1},
            {"protocol_version": 2, "audience": "own"},
            {"protocol_version": 2, "audience": "own", "assertion": "", "filter": {"version": 2, "kinds": ["docs"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 1, "kinds": ["docs"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 2, "kinds": ["docs"], "categories": ["unknown:cat"]}},
            {"protocol_version": 2, "audience": "own", "assertion": self.assertion("outsider"),
             "filter": {"version": 2, "kinds": ["docs"]}, "extra": 1},
        ):
            with self.subTest(bad=bad):
                self.assertEqual(self.post_stats(bad, status=400), {"error": "invalid_request"})

    def test_shared_estate_bearer_cannot_request_object_identities(self):
        from relaybrain import processing_status

        item_id = "11111111-1111-4111-8111-111111111111"
        dep = "22222222-2222-4222-8222-222222222222"
        base = {"protocol_version": 2, "audience": "estate", "stats_version": 3, "processing": True}
        with tempfile.TemporaryDirectory() as directory:
            cas = pathlib.Path(directory) / "cas"
            sidecar = processing_status.build_snapshot(
                [], [(None, 1, 1, 0), ("relayhall:task", 1, 1, 0)], processing_status.Throughput(),
                deployment_id=dep, now=time.time(),
            )
            # A shared-channel client must receive no IDs even if a writer supplies unexpected fields.
            sidecar.update(items=[{"id": item_id, "kind": "task"}], itemsTruncated=True)
            processing_status.write_atomic(processing_status.default_path(cas), sidecar)
            source = SimpleNamespace(cas=cas, deployment=SimpleNamespace(id=dep))
            with mock.patch.object(stats_door, "_native_pg_stats_source", return_value=source), \
                    mock.patch.object(stats_door, "_native_estate_stats_v3",
                                      return_value=({"available": True}, {"available": False})):
                ordinary = self.client.post("/knowledge/stats", json=base,
                                            headers={"Authorization": "Bearer " + self.secret})
                preview = self.client.post("/knowledge/stats", json={**base, "processing_board_items": True},
                                           headers={"Authorization": "Bearer " + self.secret})
            self.assertEqual((ordinary.status_code, preview.status_code), (200, 200))
            self.assertEqual(ordinary.json(), preview.json())
            self.assertNotIn(item_id, preview.text)
            self.assertEqual(preview.json()["processing"]["items"], [])
            self.assertFalse(preview.json()["processing"]["itemsTruncated"])

    def test_estate_green_whitelist_nullable_rag_down_and_ttl_cache(self):
        fake_clock = [100.0]
        self.driver._stats_clock = lambda: fake_clock[0]

        res = self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual(res["protocol_version"], 2)
        self.assertEqual(res["audience"], "estate")
        b = res["broker"]
        self.assertTrue(b["reachable"])
        self.assertEqual(b["asOf"], "2026-11-16T16:10:00Z")
        self.assertEqual(b["vaultNotes"]["total"], 52)
        self.assertEqual(b["vaultNotes"]["bySource"], {"relayhall": 12, "nim-archive": 8, "content-engine": 5, "documents": 4})
        self.assertEqual(b["vaultNotes"]["byTier"], {"shared": 20, "public": 3, "groups": 6, "projects": 9, "personal": 14})
        self.assertEqual(b["vectors"]["ledgerNotes"], 23)
        self.assertEqual(b["vectors"]["ledgerChunks"], 89)
        self.assertEqual(b["vectors"]["livePoints"], 89)
        self.assertEqual(b["vectors"]["byTier"]["kf_shared"], {"notes": 20, "chunks": 80, "livePoints": 80})
        self.assertEqual(b["retrievalEval"], {"hybridMrr": 0.752, "recallAt5": 0.914, "evalDate": "2026-07-21"})
        self.assertNotIn("report", json.dumps(res))
        self.assertEqual(b["storage"], {"usedBytes": 7500, "totalBytes": 10000, "usedPercent": 75.0})
        self.assertEqual(b["sync"], {"ok": True, "couchdbUp": True, "daemonUp": True, "couchdbVaultSizeBytes": 1048576})
        self.assertTrue(b["gitSnapshot"]["ok"])
        self.assertTrue(b["backup"]["ok"])
        self.assertTrue(b["restoreTest"]["ok"])
        self.assertEqual(b["privacyCanary"]["clean"], True)
        self.assertEqual([p["id"] for p in b["pipelines"]], ["content-engine", "documents", "rag-indexer"])
        self.assertEqual(b["vaultHealth"], {
            "brokenLinks": 1, "missingFrontmatter": 0, "staleNotes": 3,
            "duplicates": 0, "notesScanned": 52, "orphans": 2, "wikilinkEdges": 41,
        })
        self.assertEqual(len(b["notesOverTime"]), 2)
        self.assertEqual(res["digestion"], {"available": True, "working": 3, "digested": 3, "reviewPaused": 1, "failed": 1})

        # Within 30s TTL: zero extra /v0/stats calls even under concurrency.
        fake_clock[0] += 15.0
        self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual([c for c in self.broker.calls if c[0] == "stats"], [("stats", None)])

        # Past 30s TTL with kf-rag error: refreshes once and yields livePoints=None without leaking error path or faking zero.
        fake_clock[0] += 20.0
        self.broker.stats_payload = sample_broker_stats(
            vectors={
                "ledger_notes": {"kf_shared": 20},
                "ledger_chunks": {"kf_shared": 80},
                "live": {"error": "connect /run/kf-rag/socket.sock refused"},
                "by_tier": {"kf_shared": {"notes": 20, "chunks": 80, "live_points": None}},
            }
        )
        res2 = self.post_stats({"protocol_version": 2, "audience": "estate"})
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "stats"]), 2)
        self.assertIsNone(res2["broker"]["vectors"]["livePoints"])
        self.assertIsNone(res2["broker"]["vectors"]["byTier"]["kf_shared"]["livePoints"])
        self.assertNotIn("/run/kf-rag", json.dumps(res2))

        # Concurrent requests at cold cache share a single broker /v0/stats round-trip under lock.
        self.driver._stats_cache = None
        self.broker.calls.clear()
        gate = threading.Event()
        self.broker.stats_gate = gate
        results = []

        def worker():
            results.append(self.post_stats({"protocol_version": 2, "audience": "estate"}))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        time.sleep(0.05)
        gate.set()
        for t in threads:
            t.join(timeout=5)
        self.broker.stats_gate = None
        self.assertEqual(len(results), 4)
        self.assertEqual(len([c for c in self.broker.calls if c[0] == "stats"]), 1)

    def test_estate_prometheus_integer_gauges_and_null_subcheck_contract(self):
        for val, expected in (
            (True, True),
            (False, False),
            (1, True),
            (0, False),
            (1.0, True),
            (0.0, False),
            (None, None),
            (2, None),
            (-1, None),
            (0.5, None),
            (float("nan"), None),
            (float("inf"), None),
            ("true", None),
            ("1", None),
        ):
            self.assertIs(stats_door._opt_bool(val), expected, repr(val))
        self.assertRaises(stats_door.StatsContract, stats_door._opt_bool, "bad/file.md")

        # Live Prometheus integer gauges (1/0, 1.0/0.0) normalize to native bools and "ok"/"error" pipelines.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            sync={"couchdb_up": 1, "daemon_up": 1, "couchdb_vault_size_bytes": 353280440},
            git_snapshot={"last_age_s": 1525, "local_bare_ok": 1, "gitea_ok": 1},
            backup={"last_run_age_s": 54158, "success": 1},
            restore_test={"last_run_age_s": 127545, "success": 0},
            privacy_canary={"shared_leaks": 0, "rag_shared_leaks": 0, "last_run_age_s": 300},
            ingestion={
                "content_engine": {"reports_total": 5, "last_poll_age_s": 120.5, "success": 1},
                "documents": {"snapshots_total": 4, "last_run_age_s": 45, "success": 0},
                "rag_indexer": {"last_run_age_s": 15, "notes_changed": 3, "success": 1.0},
                "custom_sync": {"last_run_age_s": 20, "items": 2, "success": 0.0},
            },
        )
        res = self.post_stats({"protocol_version": 2, "audience": "estate"})
        b = res["broker"]
        self.assertEqual(b["sync"], {"ok": True, "couchdbUp": True, "daemonUp": True, "couchdbVaultSizeBytes": 353280440})
        self.assertIs(b["sync"]["ok"], True)
        self.assertIs(b["sync"]["couchdbUp"], True)
        self.assertIs(b["sync"]["daemonUp"], True)
        self.assertEqual(b["gitSnapshot"], {"ok": True, "ageSeconds": 1525, "lastAt": None})
        self.assertIs(b["gitSnapshot"]["ok"], True)
        self.assertEqual(b["backup"], {"ok": True, "ageSeconds": 54158, "lastAt": None})
        self.assertIs(b["backup"]["ok"], True)
        self.assertEqual(b["restoreTest"], {"ok": False, "ageSeconds": 127545, "lastAt": None})
        self.assertIs(b["restoreTest"]["ok"], False)
        self.assertEqual(b["privacyCanary"], {"clean": True, "ageSeconds": 300, "lastAt": None})
        self.assertIs(b["privacyCanary"]["clean"], True)
        self.assertEqual(
            [(p["id"], p["status"]) for p in b["pipelines"]],
            [
                ("content-engine", "ok"),
                ("documents", "error"),
                ("rag-indexer", "ok"),
                ("custom-sync", "error"),
            ],
        )

        # Mixed 1/0 sub-checks yield False (never None) when both gauges are binary.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            sync={"couchdb_up": 1, "daemon_up": 0, "couchdb_vault_size_bytes": 128},
            git_snapshot={"last_age_s": 30, "local_bare_ok": 1, "gitea_ok": 0},
            privacy_canary={"shared_leaks": 1, "rag_shared_leaks": 0, "last_run_age_s": 60},
        )
        mixed = self.post_stats({"protocol_version": 2, "audience": "estate"})["broker"]
        self.assertEqual(mixed["sync"], {"ok": False, "couchdbUp": True, "daemonUp": False, "couchdbVaultSizeBytes": 128})
        self.assertIs(mixed["sync"]["ok"], False)
        self.assertIs(mixed["gitSnapshot"]["ok"], False)
        self.assertIs(mixed["privacyCanary"]["clean"], False)

        # Missing or non-binary values (None, 2, -1, "1") collapse whole sub-checks to None (never {"ok": None}).
        for bad_sync, bad_git, bad_bk, bad_rt, bad_pc, bad_succ in (
            (
                {"couchdb_up": None, "daemon_up": 1, "couchdb_vault_size_bytes": 10},
                {"last_age_s": 10, "local_bare_ok": 1, "gitea_ok": None},
                {"last_run_age_s": 20, "success": None},
                {"last_run_age_s": 30, "success": None},
                {"shared_leaks": None, "rag_shared_leaks": 0, "last_run_age_s": 40},
                None,
            ),
            (
                {"couchdb_up": 2, "daemon_up": 1, "couchdb_vault_size_bytes": 10},
                {"last_age_s": 10, "local_bare_ok": 2, "gitea_ok": 1},
                {"last_run_age_s": 20, "success": 2},
                {"last_run_age_s": 30, "success": -1},
                {"shared_leaks": -1, "rag_shared_leaks": 0, "last_run_age_s": 40},
                2,
            ),
            (
                {},
                {},
                {"last_run_age_s": 20, "success": "1"},
                {"last_run_age_s": 30, "success": float("nan")},
                {},
                -1,
            ),
        ):
            with self.subTest(bad_succ=bad_succ):
                self.driver._stats_cache = None
                self.broker.stats_payload = sample_broker_stats(
                    sync=bad_sync,
                    git_snapshot=bad_git,
                    backup=bad_bk,
                    restore_test=bad_rt,
                    privacy_canary=bad_pc,
                    ingestion={
                        "content_engine": {"reports_total": 5, "last_poll_age_s": 10, "success": bad_succ},
                        "extra_pipe": {"last_run_age_s": 10, "items": 1, "success": bad_succ},
                    },
                )
                null_b = self.post_stats({"protocol_version": 2, "audience": "estate"})["broker"]
                self.assertIsNone(null_b["sync"])
                self.assertIsNone(null_b["gitSnapshot"])
                self.assertIsNone(null_b["backup"])
                self.assertIsNone(null_b["restoreTest"])
                self.assertIsNone(null_b["privacyCanary"])
                self.assertEqual(
                    [(p["id"], p["status"]) for p in null_b["pipelines"]],
                    [("content-engine", "unknown"), ("extra-pipe", "unknown")],
                )

        # Unsafe paths inside an otherwise-None sub-check still fail closed.
        self.driver._stats_cache = None
        self.broker.stats_payload = sample_broker_stats(
            backup={"last_run_age_s": 10, "success": None, "last_at": "bad/file.md"},
        )
        self.assertEqual(self.post_stats({"protocol_version": 2, "audience": "estate"}, status=503), {"error": "unavailable"})

    def test_estate_broker_down_timeout_and_pg_unavailable_never_fake_zeros(self):
        for err_mode in ("http500", "store_unavailable", "timeout"):
            self.driver._stats_cache = None
            if err_mode == "http500":
                self.broker.stats_status, self.broker.stats_error = 500, None
            elif err_mode == "store_unavailable":
                self.broker.stats_status, self.broker.stats_error = 200, StoreUnavailable("down")
            else:
                self.broker.stats_status, self.broker.stats_error = 200, TimeoutError("timed out")
            with self.subTest(err_mode=err_mode):
                res = self.post_stats({"protocol_version": 2, "audience": "estate"})
                self.assertEqual(res["broker"], {"reachable": False})
                self.assertEqual(res["digestion"], {"available": True, "working": 3, "digested": 3, "reviewPaused": 1, "failed": 1})

        # No kf driver -> broker reachable=false; unconfigured or failing PG -> digestion available=false.
        no_kf_svc = Service(self.g, pathlib.Path(self.tmp.name) / "cas", [], ["relaybrain:note"])
        self.native.error = StoreUnavailable("pg down")
        client_down = TestClient(application(no_kf_svc, self.gov))
        r = client_down.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate"},
                             headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json(), {
            "protocol_version": 2,
            "audience": "estate",
            "broker": {"reachable": False},
            "digestion": {"available": False},
        })

    def test_fail_closed_when_path_separator_or_md_appears_in_stats(self):
        bad_payloads = [
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"knowledge/shared/x": 1}}),
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"secret.md": 1}}),
            sample_broker_stats(notes={**sample_broker_stats()["notes"], "by_source": {"ok": "bad/file.md"}}),
            sample_broker_stats(ingestion={"pipe/sub": {"success": True}}),
            sample_broker_stats(notes_over_time=[{"date": "2026/11/16", "notes": 1, "orphans": 0}]),
            sample_broker_stats(notes_over_time=[{"date": "2026-02-30", "notes": 1, "orphans": 0}]),
            sample_broker_stats(retrieval_eval={"evaluated_at": "notes/eval.md", "hybrid": {"mrr": 0.5, "recall_at_5": 0.5}}),
        ]
        for idx, payload in enumerate(bad_payloads):
            with self.subTest(idx=idx):
                self.driver._stats_cache = None
                self.broker.stats_payload = payload
                res = self.post_stats({"protocol_version": 2, "audience": "estate"}, status=503)
                self.assertEqual(res, {"error": "unavailable"})
                self.assertNotIn(".md", json.dumps(res))

        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"ok": "a/b"}, is_own=False)
        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"ok": "note.MD"}, is_own=False)
        self.assertRaises(stats_door.StatsContract, stats_door._check_safe_output, {"broker": {"reachable": False}}, is_own=True)

    def test_own_audience_isolation_auth_zero_broker_calls_and_paused_concealment(self):
        self.broker.calls.clear()
        other_key = Ed25519PrivateKey.generate()
        for bad_tok in (
            "not-a-jwt",
            self.assertion("outsider", key=other_key),
            self.assertion("outsider", typ="rh-knowledge-write-assertion+jwt"),
            self.assertion("outsider", exp_delta=-30),
        ):
            self.assertEqual(
                self.post_stats({
                    "protocol_version": 2,
                    "audience": "own",
                    "assertion": bad_tok,
                    "filter": {"version": 2, "kinds": ["docs"]},
                }, status=403),
                {"error": "refused"},
            )
        unknown_sub = jwt.encode(
            {"iss": "synthetic-core", "aud": "synthetic-source", "act": "relayhall-core", "sub": "missing-sub",
             "grp": [], "iat": int(time.time()), "nbf": int(time.time()) - 10, "exp": int(time.time()) + 30,
             "jti": secrets.token_hex(12)},
            self.key, algorithm="EdDSA", headers={"kid": "test", "typ": "rh-knowledge-assertion+jwt"},
        )
        self.assertEqual(
            self.post_stats({
                "protocol_version": 2, "audience": "own",
                "assertion": unknown_sub, "filter": {"version": 2, "kinds": ["docs"]},
            }, status=403),
            {"error": "refused"},
        )

        # Outsider: reads shared (open, orphan, moc-open, hub-topic), public (pub-intro), sources (doc--a1b2c3d4).
        # Never sees px-note, py-secret, gx-note, gy-secret, owner-priv, other-priv.
        # Digestion for outsider sees shared done (1) + shared released/queued (1) = working 1, digested 1;
        # Owner's review_paused doc in shared is CONCEALED from outsider!
        out_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual([c for c in self.broker.calls if c[0] == "stats"], [])
        self.assertEqual(set(out_res), {"protocol_version", "audience", "indexComplete", "indexUpdatedAt", "readable", "digestion"})
        self.assertTrue(out_res["indexComplete"])
        self.assertRegex(out_res["indexUpdatedAt"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(out_res["readable"], {
            "notes": 6,
            "mocs": 2,
            "documents": 1,
            "wikilinkEdges": 4,
            "orphans": 1,
            "byTier": {"shared": 4, "public": 1, "groups": 0, "projects": 0, "personal": 0, "sources": 1},
        })
        self.assertEqual(out_res["digestion"], {"available": True, "working": 1, "digested": 1, "reviewPaused": 0, "failed": 0})

        # Member: also sees PX (px-note + failed doc) and GX (gx-note). Still conceals Owner's review_paused in shared!
        mem_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("member"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(mem_res["readable"], {
            "notes": 8,
            "mocs": 2,
            "documents": 1,
            "wikilinkEdges": 7,
            "orphans": 1,
            "byTier": {"shared": 4, "public": 1, "groups": 1, "projects": 1, "personal": 0, "sources": 1},
        })
        self.assertEqual(mem_res["digestion"], {"available": True, "working": 1, "digested": 1, "reviewPaused": 0, "failed": 1})

        # Owner: sees shared + own personal + PX (failed) + PY (done) + GX + own reviewPaused; never OTHER's personal or GY!
        own_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("owner"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(own_res["readable"]["byTier"]["personal"], 1)
        self.assertEqual(own_res["digestion"], {"available": True, "working": 2, "digested": 2, "reviewPaused": 1, "failed": 1})

        # Admin assertion sees paused and released docs too, without widening compartment scope.
        adm_out_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider", adm=True),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(adm_out_res["digestion"], {"available": True, "working": 2, "digested": 1, "reviewPaused": 1, "failed": 0})

        # Incomplete K1-only index returns indexComplete=False, indexUpdatedAt=None, readable=None (never fake zeros).
        self.broker.k1w = False
        self.assertTrue(self.driver.index_keeper.refresh_once())
        inc_res = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertFalse(inc_res["indexComplete"])
        self.assertIsNone(inc_res["indexUpdatedAt"])
        self.assertIsNone(inc_res["readable"])
        self.assertTrue(inc_res["digestion"]["available"])

        # Unavailable PG yields digestion: {available: False}.
        self.native.error = StoreUnavailable("down")
        no_pg = self.post_stats({
            "protocol_version": 2, "audience": "own",
            "assertion": self.assertion("outsider"),
            "filter": {"version": 2, "kinds": ["docs"]},
        })
        self.assertEqual(no_pg["digestion"], {"available": False})

    def test_own_stats_byte_identical_with_hidden_project_and_hidden_group_mutations(self):
        def snapshot(who):
            return json.dumps(
                self.post_stats({
                    "protocol_version": 2,
                    "audience": "own",
                    "assertion": self.assertion(who),
                    "filter": {"version": 2, "kinds": ["docs"]},
                }),
                sort_keys=True,
                separators=(",", ":"),
            )

        before_outsider = snapshot("outsider")
        before_member = snapshot("member")

        # Add dense notes, docs, MOCs, hubs, wikilinks AND PG documents inside hidden PY, hidden GY, and OTHER personal.
        b = self.broker
        for i in range(10):
            b.add(f"knowledge/projects/py/py-hid-{i}.md",
                  fm(f"PY {i}", "relayhall_project: " + PY + "\n") + "[[open]] [[orphan]]\n")
            b.add(f"{GY_DIR}gy-hid-{i}.md",
                  fm(f"GY {i}") + "[[open]] [[orphan]]\n")
        b.add(DOCS + "py-doc--12345678.md", fm("PY Doc", "relayhall_project: " + PY + "\n") + "[[orphan]]\n")
        b.add(HUBS + "moc-py-hid.md", moc_fm("PY Map", "relayhall-project-id: " + PY + "\n") + "[[open]] [[orphan]]\n")
        b.add(GY_DIR + "hub-gy-hid.md", '---\ntitle: "GY Hub"\ntype: hub\n---\n\n[[open]] [[orphan]]\n')
        self.assertTrue(self.driver.index_keeper.refresh_once())

        for state in ("queued", "done", "absent:bad_pdf"):
            self.native.add_doc("project", PY, AGENT, state)
            self.native.add_doc("group", GY, AGENT, state)
            self.native.add_doc("personal", OTHER, OTHER, state)
        # Also add a paused upload by OWNER in shared: concealed from non-owner outsider and member!
        self.native.add_doc("base", "shared", OWNER, "quarantined", review_paused=True)

        self.assertEqual(snapshot("outsider"), before_outsider)
        self.assertEqual(snapshot("member"), before_member)


if __name__ == "__main__":
    unittest.main()


class StatsV2AndProdRegressionTests(StatsDoorTests):
    """E1120 & E1122: Paulina's production config shape (legacy v1 /knowledge/stats without stats_version) remains
    BYTE-IDENTICAL; stats_version=2 returns native PG stats and validates bounds."""

    def test_paulina_prod_config_shape_estate_and_own_are_byte_identical(self):
        # Paulina PROD config shape: kf driver + native governor (documents) + legacy stats requests (no stats_version)
        estate_req = {"protocol_version": 2, "audience": "estate"}
        expected_estate = {
            "protocol_version": 2,
            "audience": "estate",
            "broker": stats_door._shape_broker_stats(sample_broker_stats()),
            "digestion": {"available": True, "working": 3, "digested": 3, "reviewPaused": 1, "failed": 1},
        }
        r_est = self.client.post("/knowledge/stats", json=estate_req, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_est.status_code, 200)
        self.assertEqual(
            r_est.content,
            json.dumps(expected_estate, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"),
        )
        self.assertNotIn("stats_version", r_est.json())
        self.assertNotIn("nativeStore", r_est.json())

        own_req = {
            "protocol_version": 2,
            "audience": "own",
            "assertion": self.assertion("owner"),
            "filter": {"version": 2, "kinds": ["docs"]},
        }
        r_own = self.client.post("/knowledge/stats", json=own_req, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_own.status_code, 200)
        own_body = r_own.json()
        self.assertEqual(own_body["protocol_version"], 2)
        self.assertEqual(own_body["audience"], "own")
        self.assertNotIn("stats_version", own_body)
        self.assertIn("indexComplete", own_body)
        self.assertIn("readable", own_body)
        self.assertIn("digestion", own_body)

    def test_stats_version_validation_and_v2_on_legacy_fallback(self):
        for bad_sv in (1, 4, "2", True, None):
            r = self.client.post(
                "/knowledge/stats",
                json={"protocol_version": 2, "audience": "estate", "stats_version": bad_sv},
                headers={"Authorization": "Bearer " + self.secret},
            )
            self.assertEqual(r.status_code, 400, f"bad stats_version={bad_sv!r}")
            self.assertEqual(r.json(), {"error": "invalid_request"})

        r_est2 = self.client.post(
            "/knowledge/stats",
            json={"protocol_version": 2, "audience": "estate", "stats_version": 2},
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_est2.status_code, 200)
        body = r_est2.json()
        self.assertEqual(body["stats_version"], 2)
        self.assertEqual(body["nativeStore"], {"available": False})
        self.assertEqual(body["digestion"]["digested"], 3)

        r_own2 = self.client.post(
            "/knowledge/stats",
            json={
                "protocol_version": 2,
                "audience": "own",
                "stats_version": 2,
                "assertion": self.assertion("owner"),
                "filter": {"version": 2, "kinds": ["docs"]},
            },
            headers={"Authorization": "Bearer " + self.secret},
        )
        self.assertEqual(r_own2.status_code, 200)
        self.assertEqual(r_own2.json()["stats_version"], 2)
        self.assertTrue(r_own2.json()["indexComplete"])


# ---- E1126: the stats_version 2 wire contract agreed with Core (board #482/#483) ----------------------------------------
# Clean-room E1126 FAIL 1: Core 3e669ad4 answered 502 SOURCE_PROTOCOL_ERROR on the Overview because its validator
# expected `broker` + `native` while RelayBrain's v2 estate answer carries `nativeStore` (and own v2 `readable.byTier` is
# a note-type map). Ruling #482: RelayBrain's v2 shape is the contract, byte for byte; Core's adapter accepts it. These
# tests pin that shape so neither side drifts again, and apply Core's generic fail-closed text rules
# (KnowledgeContentStatistics.ts hasUnsafeStatsText: no '/', '\\', '.md', control character or > 128 characters in any key
# or string, depth <= 12; MAX_RESPONSE_BYTES 256 KiB) to the REAL bytes the door emits.
import datetime as _dt
import re as _re
import uuid as _uuid

V2_ESTATE_KEYS = {"protocol_version", "stats_version", "audience", "nativeStore", "digestion"}
V2_NATIVE_STORE_KEYS = {"available", "asOf", "notes", "mocs", "documents", "wikilinkEdges", "compartments", "vectors"}
V2_VECTOR_KEYS = {"activeGeneration", "dimensions", "metric", "indexed", "projectionsCount", "coverageRatio"}
V2_DIGESTION_KEYS = {"available", "working", "digested", "reviewPaused", "failed"}
V2_OWN_KEYS = {"protocol_version", "stats_version", "audience", "indexComplete", "indexUpdatedAt", "readable", "digestion"}
V2_READABLE_KEYS = {"notes", "mocs", "documents", "wikilinkEdges", "orphans", "byTier"}
_CORE_SLUG = _re.compile(r"^[a-z0-9_-]{1,64}$", _re.I)
_CORE_CONTROL = _re.compile(r"[\x00-\x1f\x7f]")
_ISO_Z = _re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def core_unsafe_text(value, depth=0):
    """Python mirror of Core's hasUnsafeStatsText (KnowledgeContentStatistics.ts)."""
    def bad(text):
        return len(text) > 128 or "/" in text or "\\" in text or ".md" in text.lower() or bool(_CORE_CONTROL.search(text))
    if depth > 12:
        return True
    if isinstance(value, str):
        return bad(value)
    if isinstance(value, list):
        return any(core_unsafe_text(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return any(bad(k) or core_unsafe_text(v, depth + 1) for k, v in value.items())
    return False


def _nonneg_int(value):
    return type(value) is int and 0 <= value <= 1_000_000_000


def validate_v2_digestion(d):
    assert isinstance(d, dict) and type(d.get("available")) is bool, d
    if not d["available"]:
        assert d == {"available": False}, d
        return
    assert set(d) == V2_DIGESTION_KEYS, d
    assert all(_nonneg_int(d[k]) for k in V2_DIGESTION_KEYS - {"available"}), d


def validate_v2_estate(body):
    """The agreed stats_version 2 estate contract (#483); raises AssertionError on any drift."""
    assert set(body) == V2_ESTATE_KEYS, sorted(body)
    assert body["protocol_version"] == 2 and body["stats_version"] == 2 and body["audience"] == "estate"
    assert "broker" not in body and "native" not in body
    ns = body["nativeStore"]
    assert isinstance(ns, dict) and type(ns.get("available")) is bool
    if not ns["available"]:
        assert ns == {"available": False}, ns
    else:
        assert set(ns) == V2_NATIVE_STORE_KEYS, sorted(ns)
        assert ns["asOf"] is None or _ISO_Z.fullmatch(ns["asOf"]), ns["asOf"]
        assert all(_nonneg_int(ns[k]) for k in ("notes", "mocs", "documents", "wikilinkEdges", "compartments")), ns
        v = ns["vectors"]
        assert set(v) == V2_VECTOR_KEYS, sorted(v)
        assert type(v["activeGeneration"]) is bool and type(v["indexed"]) is bool
        assert v["dimensions"] is None or _nonneg_int(v["dimensions"])
        assert v["metric"] is None or (isinstance(v["metric"], str) and _CORE_SLUG.fullmatch(v["metric"]))
        assert _nonneg_int(v["projectionsCount"])
        assert type(v["coverageRatio"]) in (int, float) and 0 <= v["coverageRatio"] <= 1
        assert round(float(v["coverageRatio"]), 4) == float(v["coverageRatio"])
    validate_v2_digestion(body["digestion"])
    assert not core_unsafe_text(body)


def validate_v2_own(body):
    """The agreed stats_version 2 own contract (#483)."""
    assert set(body) == V2_OWN_KEYS, sorted(body)
    assert body["protocol_version"] == 2 and body["stats_version"] == 2 and body["audience"] == "own"
    assert "broker" not in body
    assert type(body["indexComplete"]) is bool
    assert body["indexUpdatedAt"] is None or _ISO_Z.fullmatch(body["indexUpdatedAt"]), body["indexUpdatedAt"]
    r = body["readable"]
    if not body["indexComplete"]:
        assert r is None
    else:
        assert set(r) == V2_READABLE_KEYS, sorted(r)
        assert all(_nonneg_int(r[k]) for k in V2_READABLE_KEYS - {"byTier"}), r
        assert isinstance(r["byTier"], dict) and len(r["byTier"]) <= 64
        assert all(_CORE_SLUG.fullmatch(k) and _nonneg_int(n) for k, n in r["byTier"].items()), r["byTier"]
    validate_v2_digestion(body["digestion"])
    assert not core_unsafe_text(body)


class _AuditGuardian:
    def __init__(self, sub="sub-owner", compartments=()):
        self.audits, self.bound = [], []
        self.sub, self.compartments = sub, tuple(compartments)

    def bind_response(self, payload):
        self.bound.append(payload)

    def audit(self, *args):
        self.audits.append(args[:3])

    def verify(self, assertion, tool="get"):
        if assertion != "signed":
            from relaybrain.control import Denied
            raise Denied()
        return {"sub": self.sub, "adm": False}

    def scope(self, a, tool):
        return SimpleNamespace(compartment_ids=frozenset(self.compartments), principal_id="acct")


def _native_source(chain="cccccccc-cccc-4ccc-8ccc-cccccccccccc"):
    return SimpleNamespace(checkout=lambda: None, deployment=SimpleNamespace(id="dddddddd-dddd-4ddd-8ddd-dddddddddddd"),
                           chain=chain, repository=object())


class StatsV2ContractTests(unittest.TestCase):
    """E1126 FAIL 1: the exact stats_version 2 JSON the native PostgreSQL store emits, pinned to the Core contract."""

    ESTATE_ROW = {
        "as_of": _dt.datetime(2026, 11, 29, 3, 30, 55, tzinfo=_dt.timezone.utc),
        "notes_total": 4, "mocs_total": 1, "documents_total": 2, "links_total": 3, "compartments_total": 9,
        "active_generation_id": _uuid.UUID("12345678-1234-4234-8234-123456789abc"), "vector_dimensions": 1024,
        "vector_metric": "cosine", "vector_indexed": True, "vectors_count": 12, "vector_coverage_ratio": 0.75,
        "digestion_working": 1, "digestion_digested": 2, "digestion_paused": 0, "digestion_failed": 0,
    }
    KEYWORD_ONLY_ROW = dict(ESTATE_ROW, active_generation_id=None, vector_dimensions=None, vector_metric=None,
                            vector_indexed=False, vectors_count=0, vector_coverage_ratio=0.0)
    OWN_ROW = {
        "index_updated_at": _dt.datetime(2026, 11, 29, 3, 20, 1, tzinfo=_dt.timezone.utc),
        "notes_count": 5, "mocs_count": 1, "documents_count": 2, "wikilink_edges_count": 3, "orphans_count": 1,
        "tier_counts": {"note": 2, "moc": 1, "document": 2},
        "digestion_working": 0, "digestion_digested": 2, "digestion_paused": 0, "digestion_failed": 0,
    }

    def _estate(self, row):
        guardian = _AuditGuardian()
        service = SimpleNamespace(source=_native_source(), guardian=guardian, drivers=())
        with mock.patch.object(stats_door, "_run_pg_stats", return_value=dict(row)) as run:
            status, body = stats_door.handle(service, SimpleNamespace(native=None),
                                             {"protocol_version": 2, "audience": "estate", "stats_version": 2})
        self.assertEqual(status, 200, body)
        self.assertEqual(run.call_args.args[1], stats_door._ESTATE_STATS_CAP_SQL)
        self.assertEqual(guardian.audits, [("get", "allow", "allowed")])
        wire = json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.assertEqual(guardian.bound[0], wire)       # the audited bytes are the bytes on the wire
        return body, wire

    def test_estate_v2_exact_json_with_active_generation(self):
        body, wire = self._estate(self.ESTATE_ROW)
        validate_v2_estate(body)
        self.assertEqual(body, {
            "protocol_version": 2, "stats_version": 2, "audience": "estate",
            "nativeStore": {
                "available": True, "asOf": "2026-11-29T03:30:55Z", "notes": 4, "mocs": 1, "documents": 2,
                "wikilinkEdges": 3, "compartments": 9,
                "vectors": {"activeGeneration": True, "dimensions": 1024, "metric": "cosine", "indexed": True,
                            "projectionsCount": 12, "coverageRatio": 0.75},
            },
            "digestion": {"available": True, "working": 1, "digested": 2, "reviewPaused": 0, "failed": 0},
        })
        self.assertLess(len(wire), stats_door.MAX_RESPONSE_BYTES)

    def test_estate_v2_keyword_only_clean_room_shape_is_valid_and_about_401_bytes(self):
        """The acceptance run (--keyword-only, no generation) logged `POST /knowledge/stats` 200 with 401 bytes."""
        body, wire = self._estate(self.KEYWORD_ONLY_ROW)
        validate_v2_estate(body)
        self.assertEqual(body["nativeStore"]["vectors"], {"activeGeneration": False, "dimensions": None, "metric": None,
                                                          "indexed": False, "projectionsCount": 0, "coverageRatio": 0.0})
        self.assertTrue(300 <= len(wire) <= 450, len(wire))

    def test_estate_v2_without_pg_source_is_valid(self):
        service = SimpleNamespace(guardian=_AuditGuardian(), drivers=())
        status, body = stats_door.handle(service, SimpleNamespace(native=None),
                                         {"protocol_version": 2, "audience": "estate", "stats_version": 2})
        self.assertEqual(status, 200)
        validate_v2_estate(body)
        self.assertEqual(body["nativeStore"], {"available": False})
        self.assertEqual(body["digestion"], {"available": False})

    def _own(self, row, compartments):
        guardian = _AuditGuardian(compartments=compartments)
        service = SimpleNamespace(source=_native_source(), guardian=guardian, drivers=(), categories=frozenset())
        req = {"protocol_version": 2, "audience": "own", "stats_version": 2, "assertion": "signed",
               "filter": {"version": 2, "kinds": ["docs"]}}
        with mock.patch.object(stats_door, "_run_pg_stats", return_value=dict(row)) as run:
            status, body = stats_door.handle(service, SimpleNamespace(native=None), req)
        self.assertEqual(status, 200, body)
        return body, run

    def test_own_v2_exact_json_note_type_by_tier(self):
        body, run = self._own(self.OWN_ROW, ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"])
        validate_v2_own(body)
        self.assertEqual(run.call_args.args[1], stats_door._OWN_STATS_CAP_SQL)
        self.assertEqual(body, {
            "protocol_version": 2, "stats_version": 2, "audience": "own", "indexComplete": True,
            "indexUpdatedAt": "2026-11-29T03:20:01Z",
            "readable": {"notes": 5, "mocs": 1, "documents": 2, "wikilinkEdges": 3, "orphans": 1,
                         "byTier": {"note": 2, "moc": 1, "document": 2}},
            "digestion": {"available": True, "working": 0, "digested": 2, "reviewPaused": 0, "failed": 0},
        })

    def test_own_v2_zero_compartments_is_valid_with_empty_by_tier(self):
        body, run = self._own(self.OWN_ROW, [])
        validate_v2_own(body)
        run.assert_not_called()
        self.assertEqual(body["readable"]["byTier"], {})
        self.assertEqual(body["readable"]["notes"], 0)

    def test_contract_mirror_refuses_the_shapes_core_must_refuse(self):
        good, _ = self._estate(self.ESTATE_ROW)
        for mutate in (
            lambda b: b.update(broker={"reachable": False, "asOf": None}),
            lambda b: b.update(native={"available": False}),
            lambda b: b["nativeStore"].update(extra=1),
            lambda b: b["nativeStore"]["vectors"].update(activeGeneration="12345678-1234-4234-8234-123456789abc"),
            lambda b: b["nativeStore"].update(asOf="knowledge/private/x.md"),
            lambda b: b["digestion"].update(working=-1),
        ):
            bad = json.loads(json.dumps(good))
            mutate(bad)
            with self.assertRaises(AssertionError):
                validate_v2_estate(bad)
        own, _ = self._own(self.OWN_ROW, ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"])
        bad = json.loads(json.dumps(own))
        bad["readable"]["byTier"]["notes/private"] = 1
        with self.assertRaises(AssertionError):
            validate_v2_own(bad)


class StatsV2LegacyFallbackContractTests(StatsDoorTests):
    """The v2 answers of a deployment WITHOUT a PostgreSQL source (vault fallback) satisfy the same contract; the v1
    (no stats_version) PROD answer never carries a v2 key (E1122 byte-identity is pinned above)."""

    def test_vault_fallback_v2_estate_and_own_satisfy_the_contract(self):
        r_est = self.client.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate", "stats_version": 2},
                                 headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_est.status_code, 200)
        validate_v2_estate(r_est.json())
        r_own = self.client.post("/knowledge/stats", json={
            "protocol_version": 2, "audience": "own", "stats_version": 2, "assertion": self.assertion("owner"),
            "filter": {"version": 2, "kinds": ["docs"]}}, headers={"Authorization": "Bearer " + self.secret})
        self.assertEqual(r_own.status_code, 200)
        validate_v2_own(r_own.json())
        r_v1 = self.client.post("/knowledge/stats", json={"protocol_version": 2, "audience": "estate"},
                                headers={"Authorization": "Bearer " + self.secret})
        self.assertFalse({"stats_version", "nativeStore"} & set(r_v1.json()))
        self.assertIn("broker", r_v1.json())


class KfPgSourceOverviewPreservedTests(StatsDoorTests):
    """Item 14: Paulina's PROD Knowledge Fabric pg-source runs on PostgreSQL (`source.checkout` exists) WITH a `kf`
    driver (`drivers: [lexical, kf]`). Even with `stats_version: 2`, it must NOT answer from `_native_estate_stats_v2`
    or `_native_own_stats_v2`, so Core falls back to v1 broker stats and keeps the exact KF Overview."""

    def test_kf_pg_source_keeps_broker_estate_and_kf_own_shape_under_v1_and_v2(self):
        pg_source = _native_source()
        pg_source.drivers = self.s.drivers
        pg_source.categories = self.s.categories
        pg_source.checkout = lambda: (_ for _ in ()).throw(AssertionError("native PG stats SQL must not run on KF"))
        adapter = SimpleNamespace(
            source=pg_source,
            drivers=self.s.drivers,
            categories=self.s.categories,
            control=self.c,
            guardian=self.s.guardian,
        )

        with mock.patch.object(stats_door, "_native_estate_stats_v2",
                               side_effect=AssertionError("native estate stats must not run on KF")), \
                mock.patch.object(stats_door, "_native_own_stats_v2",
                                  side_effect=AssertionError("native own stats must not run on KF")):
            st_v1, body_v1 = stats_door.handle(adapter, self.gov, {"protocol_version": 2, "audience": "estate"})
            self.assertEqual(st_v1, 200)
            self.assertIn("broker", body_v1)
            self.assertEqual(body_v1["broker"]["vaultNotes"]["total"], sample_broker_stats()["notes"]["total"])

            st_v2, body_v2 = stats_door.handle(adapter, self.gov,
                                               {"protocol_version": 2, "audience": "estate", "stats_version": 2})
            self.assertEqual(st_v2, 200)
            validate_v2_estate(body_v2)
            # Core KnowledgeContentStatistics.ts falls back to v1 when nativeStore.available === false
            self.assertEqual(body_v2["nativeStore"], {"available": False})
            self.assertEqual(body_v2["digestion"]["digested"], 3)

            own_v2_req = {
                "protocol_version": 2,
                "audience": "own",
                "stats_version": 2,
                "assertion": self.assertion("owner"),
                "filter": {"version": 2, "kinds": ["docs"]},
            }
            st_own2, body_own2 = stats_door.handle(adapter, self.gov, own_v2_req)
            self.assertEqual(st_own2, 200)
            validate_v2_own(body_own2)
            self.assertEqual(set(body_own2["readable"]["byTier"]),
                             {"shared", "public", "groups", "projects", "personal", "sources"})


import datetime as _v3_dt
import uuid as _v3_uuid


class StatsV3UnitTests(unittest.TestCase):
    ESTATE_V3_ROW = {
        "as_of": _v3_dt.datetime(2026, 12, 8, 12, 0, 0, tzinfo=_v3_dt.timezone.utc),
        "notes_total": 10, "mocs_total": 2, "documents_total": 3, "links_total": 7,
        "orphans_total": 4, "compartments_total": 5,
        "by_tier": {"projects": 8, "personal": 3, "shared": 2},
        "by_note_type": {"note": 8, "moc": 2, "document": 3},
        "cas_objects": 12, "cas_bytes": 65536,
        "active_generation_id": _v3_uuid.UUID("3cc9226f-c865-5065-97a4-57b33a4bcedd"),
        "vector_dimensions": 1024, "vector_metric": "cosine", "vector_indexed": True,
        "vector_model_id": "gpustack/bge-m3-GGUF",
        "vector_indexed_items": 12, "vector_chunks": 48, "vectors_count": 48,
        "vector_coverage_ratio": 0.9231,
        "digestion_working": 0, "digestion_digested": 3, "digestion_paused": 0, "digestion_failed": 0,
    }
    GROWTH_ROW = {
        "prior_baseline_notes": 7, "prior_baseline_documents": 1, "prior_baseline_total": 8,
        "buckets": [
            {"bucket_date": "2026-12-07", "new_notes": 2, "new_documents": 1, "new_total": 3},
            {"bucket_date": "2026-12-08", "new_notes": 1, "new_documents": 1, "new_total": 2},
        ],
        "compartments_facet": [{"id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "label": "RelayHall / Core", "kind": "project", "count": 9}],
        "types_facet": [{"key": "note", "label": "note", "count": 8}],
        "authors_facet": [{"key": "acct-1", "display_name": "acct-1", "count": 9}],
    }
    OWN_V3_ROW = {
        "index_updated_at": _v3_dt.datetime(2026, 12, 8, 12, 0, 0, tzinfo=_v3_dt.timezone.utc),
        "notes_count": 6, "mocs_count": 1, "documents_count": 2, "wikilink_edges_count": 3,
        "orphans_count": 2, "compartments_count": 2,
        "by_tier": {"projects": 5, "personal": 3},
        "by_note_type": {"note": 5, "moc": 1, "document": 2},
        "digestion_working": 0, "digestion_digested": 2, "digestion_paused": 0, "digestion_failed": 0,
    }

    def test_estate_v3_fills_native_kpis_sanitizes_model_and_computes_cumulative_growth(self):
        guardian = _AuditGuardian()
        service = SimpleNamespace(source=_native_source(), guardian=guardian, drivers=(), categories=frozenset())
        req = {
            "protocol_version": 2, "audience": "estate", "stats_version": 3,
            "growth": {"granularity": "week", "windowDays": 30},
        }
        with mock.patch.object(stats_door, "_run_pg_stats_v3", return_value=(dict(self.ESTATE_V3_ROW), dict(self.GROWTH_ROW))):
            status, body = stats_door.handle(service, SimpleNamespace(native=None), req)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["stats_version"], 3)
        ns = body["nativeStore"]
        self.assertEqual(ns["orphans"], 4)
        self.assertEqual(ns["byTier"], {"projects": 8, "personal": 3, "shared": 2})
        self.assertEqual(ns["byNoteType"], {"note": 8, "moc": 2, "document": 3})
        self.assertEqual(ns["storage"], {"casObjects": 12, "casBytes": 65536})
        self.assertEqual(ns["vectors"]["activeGeneration"], "3cc9226f")
        self.assertEqual(ns["vectors"]["modelId"], "bge-m3-GGUF")
        self.assertEqual(ns["vectors"]["indexedItems"], 12)
        self.assertEqual(ns["vectors"]["chunks"], 48)
        g = ns["growth"]
        self.assertEqual((g["granularity"], g["windowDays"], g["priorBaselineTotal"]), ("week", 30, 8))
        self.assertEqual(g["buckets"][0]["cumulativeTotal"], 11)
        self.assertEqual(g["buckets"][1]["cumulativeTotal"], 13)
        self.assertEqual(g["facets"]["compartments"][0]["label"], "RelayHall   Core")

    def test_own_v3_omits_estate_keys_and_forbids_unsafe_growth_params(self):
        guardian = _AuditGuardian(compartments=["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"])
        service = SimpleNamespace(source=_native_source(), guardian=guardian, drivers=(), categories=frozenset())
        req = {
            "protocol_version": 2, "audience": "own", "stats_version": 3, "assertion": "signed",
            "filter": {"version": 2, "kinds": ["docs"]},
        }
        with mock.patch.object(stats_door, "_run_pg_stats_v3", return_value=(dict(self.OWN_V3_ROW), dict(self.GROWTH_ROW))):
            status, body = stats_door.handle(service, SimpleNamespace(native=None), req)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["stats_version"], 3)
        self.assertEqual(body["readable"]["compartments"], 2)
        self.assertEqual(body["readable"]["byTier"], {"projects": 5, "personal": 3})
        self.assertEqual(body["readable"]["byNoteType"], {"note": 5, "moc": 1, "document": 2})
        self.assertNotIn("storage", body["readable"])
        self.assertNotIn("vectors", body["readable"])

        for bad_growth in (
            {"granularity": "hour"},
            {"windowDays": 14},
            {"compartment": "not-a-uuid"},
            {"author": "a/b"},
            {"unknown": 1},
        ):
            bad_req = dict(req, growth=bad_growth)
            st_bad, _ = stats_door.handle(service, SimpleNamespace(native=None), bad_req)
            self.assertEqual(st_bad, 400, bad_growth)
