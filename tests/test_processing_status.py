"""The ingest daemon's processing snapshot (processing_status.py) and the estate statistics block built from it
(stats_door.processing_block). No database: the snapshot is built from query-shaped rows and read back from a file."""
from __future__ import annotations

import datetime
from contextlib import nullcontext
import sys
import threading
from types import SimpleNamespace
from unittest import mock
import json
import tempfile
import unittest
import uuid
from pathlib import Path

from relaybrain import processing_status as ps
from relaybrain import runtime_pg_ingest, stats_door
from relaybrain.ingest import CycleResult

REPORT = str(uuid.UUID(int=5))
NOW = 1_800_000_000.0
DEPLOYMENT = str(uuid.UUID(int=20))


class Clock:
    def __init__(self, t=NOW):
        self.t = t

    def __call__(self):
        return self.t


def at(seconds_ago=0):
    return datetime.datetime.fromtimestamp(NOW - seconds_ago, datetime.timezone.utc)


class Snapshot(unittest.TestCase):
    def snapshot(self, queue=(), inventory=(), throughput=None, cadence=None):
        return ps.build_snapshot(list(queue), list(inventory) or [(None, 0, 0, 0)],
                                 throughput or ps.Throughput(clock=Clock()), deployment_id=DEPLOYMENT,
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
        self.assertEqual(tp.summary("notes"), (0, ps.DEFAULT_SECONDS_PER_ITEM["notes"]))

    def test_inventory_contains_aggregate_totals_and_category_dimensions(self):
        doc = self.snapshot(inventory=[
            (None, 2, 8, 7),
            ("relayhall:report", 1, 3, 3),
            ("relaybrain:document", 1, 0, 0),
            ("relaybrain:document-text", 1, 5, 4),
        ])
        inv = doc["inventory"]
        self.assertEqual((inv["items"], inv["chunks"], inv["vectors"]), (2, 8, 7))
        self.assertEqual({c["category"]: c["items"] for c in inv["byCategory"]},
                         {"relayhall:report": 1, "relaybrain:document": 1, "relaybrain:document-text": 1})
        self.assertNotIn("items", doc)
        self.assertNotIn("itemsTruncated", doc)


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
            [(None, 1, 1, 1), ("relayhall:report", 1, 1, 1)],
            ps.Throughput(clock=Clock()),
            deployment_id=DEPLOYMENT, now=NOW,
        )

    def test_a_fresh_snapshot_is_shaped_for_the_estate_view(self):
        self.write(self.good())
        block = stats_door.processing_block(self.cas, DEPLOYMENT, now=at(-10))
        self.assertEqual((block["available"], block["stale"], block["state"], block["pending"]), (True, False, "working", 2))
        self.assertEqual(block["items"], [])
        self.assertNotIn(REPORT, json.dumps(block))
        self.assertFalse(block["itemsTruncated"])
        stats_door._check_safe_output(block)

    def test_stale_missing_and_invalid(self):
        self.assertEqual(stats_door.processing_block(self.cas, DEPLOYMENT), {"available": False, "reason": "missing"})
        self.assertEqual(stats_door.processing_block(None, DEPLOYMENT), {"available": False, "reason": "unsupported"})
        self.write(self.good())
        stale = stats_door.processing_block(self.cas, DEPLOYMENT, now=at(-120))
        self.assertTrue(stale["stale"])
        self.assertEqual(stale["items"], [])
        self.assertEqual(stats_door.processing_block(self.cas, REPORT, now=at(-1)),
                         {"available": False, "reason": "invalid"})
        for change in ({"schema": 2}, {"state": "busy"}, {"pending": -1}, {"pending": 2**53},
                       {"pipelines": []}, {"inventory": {"byCategory": [{"category": "relayhall:restricted"}]}},
                       {"updatedAt": "2025-01-01"}):
            doc = self.good()
            doc.update(change)
            self.write(doc)
            with self.subTest(change=change):
                self.assertEqual(stats_door.processing_block(self.cas, DEPLOYMENT, now=at(-1)),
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

    def test_default_and_s3_only_do_not_start_a_sampler_or_connect(self):
        for cfg in (SimpleNamespace(processing_status=False, cas="/unused"), SimpleNamespace(processing_status=True, cas=None)):
            connect = mock.Mock()
            result = runtime_pg_ingest.start_processing_status(cfg, connect, object(), threading.Event())
            self.assertIsNone(result)
            connect.assert_not_called()

    def test_slow_status_connection_leaves_productive_daemon_cycles_running(self):
        cfg = SimpleNamespace(processing_status=True, cas="/synthetic-cas", poll_seconds=0,
                              deployment=SimpleNamespace(id=DEPLOYMENT), conninfo="synthetic")
        ingest_conn = mock.Mock()
        entered, release, closed = threading.Event(), threading.Event(), threading.Event()
        handlers = {}
        passes = []

        def connect(_conninfo, *, autocommit, connect_timeout=None):
            if connect_timeout is None:
                return ingest_conn
            self.assertNotEqual(threading.current_thread(), threading.main_thread())
            entered.set()
            try:
                if not release.wait(3):
                    raise TimeoutError()
                raise OSError("private diagnostic")
            finally:
                closed.set()

        def cycle():
            self.assertTrue(entered.wait(3))
            passes.append("document")
            if len(passes) == 3:
                handlers[runtime_pg_ingest.signal.SIGTERM](None, None)
            return {"outcomes": [("synthetic", "done")]}

        worker = SimpleNamespace(cycle=cycle, board_ingest=None, notes_indexer=None)
        try:
            with mock.patch.dict(sys.modules, {"psycopg": SimpleNamespace(connect=connect)}), \
                    mock.patch.object(runtime_pg_ingest, "load_ingest_config", return_value=cfg), \
                    mock.patch.object(runtime_pg_ingest, "build_worker", return_value=worker), \
                    mock.patch.object(runtime_pg_ingest.signal, "signal", side_effect=handlers.__setitem__):
                self.assertEqual(runtime_pg_ingest.main(["--config", "synthetic"]), 0)
            self.assertEqual(len(passes), 3)
            ingest_conn.close.assert_called_once()
            self.assertFalse(closed.is_set())
        finally:
            release.set()
        self.assertTrue(closed.wait(3))


class Sampler(unittest.TestCase):
    def test_productive_load_never_advances_the_five_and_thirty_second_schedules(self):
        clock = Clock(0.0)
        commands = []

        class Connection:
            def transaction(self):
                return nullcontext()

            def cursor(self):
                return nullcontext(self)

            def execute(self, sql, params=None):
                commands.append((clock.t, sql, params))
                if sql == ps.QUEUE_SQL:
                    return SimpleNamespace(fetchall=lambda: [("board", 25, 0, 1, 0, 0, None)])
                if sql == ps.INVENTORY_SQL:
                    return SimpleNamespace(fetchall=lambda: [(None, 1, 1, 0), ("relayhall:report", 1, 1, 0)])
                return None

        with tempfile.TemporaryDirectory() as directory:
            status = ps.ProcessingStatus(Connection, DEPLOYMENT, Path(directory) / "status.json",
                                         clock=clock, wall_clock=lambda: NOW)
            for i in range(121):
                clock.t = i / 2
                status.record("board", 1, 0.1)
                status.write()
            disk = json.loads(status.path.read_text())
        self.assertEqual([t for t, sql, _ in commands if sql == ps.QUEUE_SQL], list(range(0, 61, 5)))
        self.assertEqual([t for t, sql, _ in commands if sql == ps.INVENTORY_SQL], [0, 30, 60])
        self.assertEqual([sql for _, sql, _ in commands].count("SET TRANSACTION READ ONLY"), 13)
        self.assertEqual(disk["pipelines"][0]["completedLastHour"], 121)
        self.assertEqual(disk["inventory"]["items"], 1)
        self.assertNotIn("items", disk)

    def test_failed_inventory_does_not_retry_early_or_refresh_the_snapshot(self):
        connect = mock.Mock(side_effect=OSError("private diagnostic"))
        clock = Clock(0.0)
        with tempfile.TemporaryDirectory() as directory:
            status = ps.ProcessingStatus(connect, DEPLOYMENT, Path(directory) / "status.json", clock=clock)
            with self.assertRaises(OSError):
                status.write()
            for tick in range(1, 30):
                clock.t = tick
                self.assertIsNone(status.write())
            connect.assert_called_once()
            self.assertFalse(status.path.exists())
            clock.t = 30
            with self.assertRaises(OSError):
                status.write()
            self.assertEqual(connect.call_count, 2)


if __name__ == "__main__":
    unittest.main()
