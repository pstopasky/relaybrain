"""The ingest daemon's processing snapshot (processing_status.py) and the estate statistics block built from it
(stats_door.processing_block). No database: the snapshot is built from query-shaped rows and read back from a file."""
from __future__ import annotations

import datetime
import json
import tempfile
import unittest
import uuid
from pathlib import Path

from relaybrain import processing_status as ps
from relaybrain import runtime_pg_ingest, stats_door
from relaybrain.ingest import CycleResult

REPORT = str(uuid.UUID(int=5))
HEX = "ab" * 16
NOW = 1_800_000_000.0
DEPLOYMENT = str(uuid.UUID(int=20))


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


def at(seconds_ago=0):
    return datetime.datetime.fromtimestamp(NOW - seconds_ago, datetime.timezone.utc)


class Classify(unittest.TestCase):
    def test_references_map_to_kind_category_and_an_id_without_a_path(self):
        self.assertEqual(ps.classify("relayhall/report/" + REPORT), ("report", "relayhall:report", REPORT))
        self.assertEqual(ps.classify("relayhall/task/" + REPORT), ("task", "relayhall:task", REPORT))
        self.assertEqual(ps.classify("note/" + HEX), ("note", "relaybrain:note", HEX))
        self.assertEqual(ps.classify("doc/" + HEX), ("document", "relaybrain:document", HEX))
        self.assertEqual(ps.classify("doc/" + HEX + ".text"), ("document", "relaybrain:document-text", HEX))
        for ref in ("relayhall/report/x", "note/zz", "doc/" + HEX + ".pdf", "codemap/a/b", None):
            self.assertIsNone(ps.classify(ref))


class Snapshot(unittest.TestCase):
    def snapshot(self, queue=(), inventory=(), throughput=None, cadence=None):
        return ps.build_snapshot(list(queue), list(inventory), throughput or ps.Throughput(clock=Clock()), deployment_id=DEPLOYMENT,
                                 now=NOW, board_cadence=cadence)

    def test_an_empty_queue_is_idle_with_no_eta(self):
        doc = self.snapshot(queue=[{"pipeline": "board", "queued": 0, "running": 0, "retrying": 0, "failed": 0, "done": 30}])
        self.assertEqual((doc["state"], doc["pending"], doc["etaSeconds"]), ("idle", 0, 0))
        self.assertEqual([p["name"] for p in doc["pipelines"]], ["board", "notes", "documents"])
        self.assertEqual(doc["pipelines"][0]["done"], 30)

    def test_pending_work_gives_an_eta_from_measured_throughput_and_the_board_cadence(self):
        tp = ps.Throughput(clock=Clock())
        tp.record("board", 10, 5.0)                       # 0.5 s an item measured
        doc = self.snapshot(queue=[{"pipeline": "board", "queued": 25, "running": 0, "retrying": 0},
                                   {"pipeline": "documents", "queued": 1, "running": 1, "retrying": 0}],
                            throughput=tp, cadence={"batch": 10, "poll_seconds": 60})
        board, documents = doc["pipelines"][0], doc["pipelines"][2]
        self.assertEqual(board["etaSeconds"], 13 + 2 * 60)  # 25 x 0.5 s of work, plus two more 60 s passes
        self.assertEqual(documents["etaSeconds"], 120)     # 2 x the 60 s default: nothing measured yet
        self.assertEqual((doc["state"], doc["pending"], doc["etaSeconds"]), ("working", 27, 133))
        self.assertEqual(board["completedLastHour"], 10)

    def test_throughput_forgets_passes_older_than_its_window(self):
        clock = Clock()
        tp = ps.Throughput(clock=clock)
        tp.record("notes", 4, 1.0)
        clock.t += ps.WINDOW_SECONDS + 1
        self.assertEqual((tp.completed("notes"), tp.seconds_per_item("notes")), (0, ps.DEFAULT_SECONDS_PER_ITEM["notes"]))

    def test_inventory_counts_by_category_and_merges_a_document_with_its_text(self):
        doc = self.snapshot(inventory=[
            {"ref": "relayhall/report/" + REPORT, "publication_version": 2, "created_at": at(10), "chunks": 3, "vectors": 3},
            {"ref": "doc/" + HEX, "publication_version": 1, "created_at": at(50), "chunks": 0, "vectors": 0},
            {"ref": "doc/" + HEX + ".text", "publication_version": 1, "created_at": at(40), "chunks": 5, "vectors": 4},
            {"ref": "codemap/repo/x", "publication_version": 1, "created_at": at(1), "chunks": 1, "vectors": 1},
        ])
        inv = doc["inventory"]
        self.assertEqual((inv["items"], inv["chunks"], inv["vectors"]), (2, 8, 7))
        self.assertEqual({c["category"]: c["items"] for c in inv["byCategory"]},
                         {"relayhall:report": 1, "relaybrain:document": 1, "relaybrain:document-text": 1})
        self.assertEqual([(i["kind"], i["id"], i["chunks"], i["vectors"]) for i in doc["items"]],
                         [("report", REPORT, 3, 3)])
        self.assertNotIn(HEX, json.dumps(doc))
        self.assertNotIn("/", json.dumps(doc["items"]))


class Block(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cas = Path(self.tmp.name) / "cas"
        self.cas.mkdir()

    def write(self, document):
        ps.write_atomic(ps.default_path(self.cas), document)

    def good(self):
        return ps.build_snapshot(
            [{"pipeline": "board", "queued": 2, "running": 0, "retrying": 0}],
            [{"ref": "relayhall/report/" + REPORT, "publication_version": 1, "created_at": at(5),
              "chunks": 1, "vectors": 1}],
            ps.Throughput(clock=Clock()),
            deployment_id=DEPLOYMENT, now=NOW,
        )

    def test_a_fresh_snapshot_is_shaped_for_the_estate_view(self):
        self.write(self.good())
        block = stats_door.processing_block(self.cas, DEPLOYMENT, now=at(-10))
        self.assertEqual((block["available"], block["stale"], block["state"], block["pending"]), (True, False, "working", 2))
        self.assertEqual(block["items"], [])
        self.assertNotIn(REPORT, json.dumps(block))
        preview = stats_door.processing_block(self.cas, DEPLOYMENT, board_items=True, now=at(-10))
        self.assertEqual([item["id"] for item in preview["items"]], [REPORT])
        self.assertFalse(preview["itemsTruncated"])
        stats_door._check_safe_output(preview)

    def test_stale_missing_and_invalid(self):
        self.assertEqual(stats_door.processing_block(self.cas, DEPLOYMENT), {"available": False, "reason": "missing"})
        self.assertEqual(stats_door.processing_block(None, DEPLOYMENT), {"available": False, "reason": "unsupported"})
        self.write(self.good())
        stale = stats_door.processing_block(self.cas, DEPLOYMENT, board_items=True, now=at(-120))
        self.assertTrue(stale["stale"])
        self.assertEqual(stale["items"], [])
        self.assertEqual(stats_door.processing_block(self.cas, REPORT, now=at(-1)),
                         {"available": False, "reason": "invalid"})
        for change in ({"schema": 1}, {"state": "busy"}, {"items": [{"kind": "task", "id": REPORT + "\n"}]},
                       {"items": [{"kind": "note", "id": HEX}]}, {"pending": -1}, {"pending": 2**53},
                       {"pipelines": []}, {"inventory": {"byCategory": [{"category": "relayhall:restricted"}]}},
                       {"updatedAt": "2025-01-01"}):
            doc = self.good()
            doc.update(change)
            self.write(doc)
            with self.subTest(change=change):
                self.assertEqual(stats_door.processing_block(self.cas, DEPLOYMENT, board_items=True, now=at(-1)),
                                 {"available": False, "reason": "invalid"})

    def test_oversize_and_deep_json_are_unavailable(self):
        path = ps.default_path(self.cas)
        path.parent.mkdir()
        for invalid in (b" " * (stats_door.PROCESSING_MAX_BYTES + 1), b"[" * 3000 + b"]" * 3000):
            path.write_bytes(invalid)
            self.assertEqual(stats_door.processing_block(self.cas, DEPLOYMENT, now=at(-1)),
                             {"available": False, "reason": "invalid"})

    def test_only_estate_v3_with_processing_can_request_board_preview(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch

        service = SimpleNamespace(guardian=Mock())
        request = {"protocol_version": 2, "audience": "estate", "stats_version": 3}
        with patch.object(stats_door, "_native_pg_stats_source", return_value=None):
            code, body = stats_door.handle(service, None, request)
            self.assertEqual(code, 200)
            self.assertNotIn("processing", body)
            code, body = stats_door.handle(service, None, {**request, "processing": True,
                                                          "processing_board_items": True})
            self.assertEqual((code, body["processing"]), (200, {"available": False, "reason": "unsupported"}))
            for invalid in ({"processing_board_items": True}, {"processing": 1},
                            {"audience": "own", "processing": True}, {"stats_version": 2, "processing": True}):
                self.assertEqual(stats_door.handle(service, None, {**request, **invalid})[0], 400)


class DaemonHooks(unittest.TestCase):
    def test_finished_items_per_pipeline(self):
        self.assertEqual(runtime_pg_ingest.finished_items("board", CycleResult(outcomes=[("a", "published"), ("b", "unchanged")])), 2)
        self.assertEqual(runtime_pg_ingest.finished_items("notes", {"completed": 18, "indexed": 3}), 3)
        self.assertEqual(runtime_pg_ingest.finished_items(
            "documents", {"outcomes": [("d", "done"), ("e", "deferred"), ("f", "fanout:2"), ("g", "retry:X")]}), 2)
        self.assertEqual(runtime_pg_ingest.finished_items("board", None), 0)

    def test_a_failed_write_is_logged_and_never_stops_the_daemon(self):
        class Broken:
            def write(self, force=False):
                raise PermissionError("denied")
        lines = []
        runtime_pg_ingest.write_processing_status(Broken(), log=lines.append)
        self.assertEqual(lines, ["relaybrain-pg-ingest: processing status not written (PermissionError)\n"])


if __name__ == "__main__":
    unittest.main()
