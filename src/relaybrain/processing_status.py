"""Privacy-safe estate processing telemetry from a separate, optional read-only sampler."""
from __future__ import annotations

import collections
import datetime
import json
import math
import os
import tempfile
import threading
import time
from pathlib import Path

SCHEMA = 3
PIPELINES = ("board", "notes", "documents")
DEFAULT_SECONDS_PER_ITEM = {"board": 2.0, "notes": 2.0, "documents": 60.0}
WINDOW_SECONDS = 3600.0
WRITE_EVERY_SECONDS = 5.0
INVENTORY_EVERY_SECONDS = 30.0

CATEGORIES = frozenset({
    "relayhall:report", "relayhall:task", "relaybrain:note", "relaybrain:document",
    "relaybrain:document-text", "relaybrain:document-transcript",
})

# A job lacking a deployment in its effect kind cannot be attributed to an estate.
# Notes throughput comes from the local worker's indexed count instead.
QUEUE_SQL = """WITH scoped AS (
 SELECT CASE WHEN starts_with(effect_kind,%s) THEN 'board' ELSE 'documents' END AS pipeline,
 id,created_at FROM rb_jobs.outbox
 WHERE starts_with(effect_kind,%s) OR starts_with(effect_kind,%s)
)
SELECT pipeline,
 count(*) FILTER (WHERE j.state='ready' AND j.next_attempt_at<=clock_timestamp()) AS queued,
 count(*) FILTER (WHERE j.state='ready' AND j.next_attempt_at>clock_timestamp()) AS retrying,
 count(*) FILTER (WHERE j.state='leased') AS running,
 count(*) FILTER (WHERE j.state='dead') AS failed,
 count(*) FILTER (WHERE j.state='done') AS done,
 min(o.created_at) FILTER (WHERE j.state IN ('ready','leased')) AS oldest_pending
FROM scoped o JOIN rb_jobs.jobs j ON o.id=j.outbox_id GROUP BY 1"""
QUEUE_FIELDS = ("pipeline", "queued", "retrying", "running", "failed", "done", "oldest_pending")

# Count only current heads and active projections. Return one total row and at most six category
# rows. Reference identities stay in PostgreSQL, including the doc ID needed to merge derivatives.
INVENTORY_SQL = r"""WITH live AS (
 SELECT h.deployment_id,r.id,
  CASE
   WHEN h.ref ~ '^relayhall/report/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN 'relayhall:report'
   WHEN h.ref ~ '^relayhall/task/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' THEN 'relayhall:task'
   WHEN h.ref ~ '^note/[0-9a-f]{32}$' THEN 'relaybrain:note'
   WHEN h.ref ~ '^doc/[0-9a-f]{32}$' THEN 'relaybrain:document'
   WHEN h.ref ~ '^doc/[0-9a-f]{32}[.]text$' THEN 'relaybrain:document-text'
   WHEN h.ref ~ '^doc/[0-9a-f]{32}[.]transcript$' THEN 'relaybrain:document-transcript'
  END AS category,split_part(h.ref,'.',1) AS logical_ref
 FROM rb_publication.heads h JOIN rb_content.revisions r
 ON (r.deployment_id,r.ref,r.publication_version)=(h.deployment_id,h.ref,h.publication_version)
 WHERE h.deployment_id=%s AND NOT h.tombstoned
 AND (starts_with(h.ref,'relayhall/') OR starts_with(h.ref,'note/') OR starts_with(h.ref,'doc/'))
), classified AS MATERIALIZED (
 SELECT deployment_id,id,category,logical_ref FROM live WHERE category IS NOT NULL
), chunks AS (
 SELECT c.revision_id,count(DISTINCT c.ordinal) AS n
 FROM classified l JOIN rb_model.chunks c ON (c.deployment_id,c.revision_id)=(l.deployment_id,l.id)
 GROUP BY c.revision_id
), vectors AS (
 SELECT p.revision_id,count(*) AS n FROM classified l
 JOIN rb_model.generation_heads g ON g.deployment_id=l.deployment_id
 JOIN rb_model.projections p
 ON (p.deployment_id,p.generation_id,p.revision_id)=(g.deployment_id,g.generation_id,l.id)
 WHERE p.embedding IS NOT NULL
 GROUP BY p.revision_id
)
SELECT l.category,count(DISTINCT l.logical_ref) AS items,coalesce(sum(c.n),0)::bigint AS chunks,
 coalesce(sum(v.n),0)::bigint AS vectors
FROM classified l LEFT JOIN chunks c ON c.revision_id=l.id LEFT JOIN vectors v ON v.revision_id=l.id
GROUP BY GROUPING SETS ((),(l.category))
ORDER BY l.category NULLS FIRST LIMIT 7"""


def _iso(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        value = datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_path(cas_root) -> Path | None:
    return None if cas_root is None else Path(cas_root).parent / "status" / "processing.json"


class Throughput:
    """One rolling bucket per second and pipeline. Producers never acquire a database lock."""

    def __init__(self, window: float = WINDOW_SECONDS, clock=time.monotonic):
        self.window, self.clock = window, clock
        self.samples = {p: collections.deque(maxlen=math.ceil(window) + 1) for p in PIPELINES}
        self.lock = threading.Lock()

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        if pipeline not in self.samples or items <= 0 or not math.isfinite(seconds) or seconds < 0:
            return
        second = int(self.clock())
        with self.lock:
            samples = self.samples[pipeline]
            if samples and samples[-1][0] == second:
                _, count, spent = samples.pop()
                items, seconds = items + count, seconds + spent
            samples.append((second, items, seconds))

    def summary(self, pipeline: str) -> tuple[int, float]:
        cutoff = int(self.clock() - self.window)
        with self.lock:
            samples = self.samples[pipeline]
            while samples and samples[0][0] < cutoff:
                samples.popleft()
            active = tuple(samples)
        items = sum(n for _, n, _ in active)
        if items == 0:
            return 0, DEFAULT_SECONDS_PER_ITEM[pipeline]
        return items, max(sum(s for _, _, s in active) / items, 0.05)


def eta_seconds(pending: int, seconds_per_item: float, *, batch: int | None = None,
                poll_seconds: float | None = None) -> int:
    """Estimate work time plus the waits needed between scheduled batches."""
    if pending <= 0:
        return 0
    eta = pending * seconds_per_item
    if batch and poll_seconds and pending > batch:
        eta += (math.ceil(pending / batch) - 1) * poll_seconds
    return int(math.ceil(eta))


def build_snapshot(queue_rows, inventory_rows, throughput: Throughput, *, deployment_id: str, now: float,
                   board_cadence=None) -> dict:
    by_name = {r["pipeline"]: r for r in queue_rows}
    pipelines, total_eta, total_pending = [], 0, 0
    for name in PIPELINES:
        row = by_name.get(name) or {}
        queued, running, retrying = int(row.get("queued") or 0), int(row.get("running") or 0), int(row.get("retrying") or 0)
        pending = queued + running + retrying
        completed, spi = throughput.summary(name)
        cadence = board_cadence if name == "board" else None
        eta = eta_seconds(pending, spi, **(cadence or {}))
        total_eta = max(total_eta, eta)
        total_pending += pending
        pipelines.append({
            "name": name, "queued": queued, "running": running, "retrying": retrying,
            "failed": int(row.get("failed") or 0), "done": int(row.get("done") or 0),
            "oldestPendingAt": _iso(row.get("oldest_pending")),
            "completedLastHour": completed, "secondsPerItem": round(spi, 2), "etaSeconds": eta,
        })
    if (not inventory_rows or len(inventory_rows) > len(CATEGORIES) + 1 or inventory_rows[0][0] is not None
            or any(row[0] not in CATEGORIES for row in inventory_rows[1:])):
        raise ValueError("processing inventory shape")
    _, items, chunks, vectors = inventory_rows[0]
    categories = [{"category": k, "items": i, "chunks": c, "vectors": v} for k, i, c, v in inventory_rows[1:]]
    return {
        "schema": SCHEMA, "deployment": deployment_id, "updatedAt": _iso(now),
        "state": "working" if total_pending else "idle", "pending": total_pending,
        "etaSeconds": total_eta, "pipelines": pipelines,
        "inventory": {"items": items, "chunks": chunks, "vectors": vectors, "byCategory": categories},
    }


def write_atomic(path: Path, document: dict) -> None:
    path.parent.mkdir(mode=0o750, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".processing-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(document, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o640)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


class ProcessingStatus:
    """An independently timed sampler with one optional, read-only connection."""

    def __init__(self, connect, deployment_id: str, path, *, clock=time.monotonic, wall_clock=time.time,
                 board_cadence=None):
        self.connect, self.deployment_id, self.path = connect, str(deployment_id), Path(path)
        self.clock, self.wall_clock = clock, wall_clock
        self.throughput = Throughput(clock=clock)
        self.next_at = self.next_inventory_at = 0.0
        self.connection = self.inventory = None
        self.board_cadence = board_cadence

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        self.throughput.record(pipeline, items, seconds)

    def write(self) -> dict | None:
        tick = self.clock()
        if tick < self.next_at:
            return None
        self.next_at = tick + WRITE_EVERY_SECONDS
        refresh = tick >= self.next_inventory_at
        if refresh:
            self.next_inventory_at = tick + INVENTORY_EVERY_SECONDS
            self.inventory = None
        if self.inventory is None and not refresh:
            return None
        if self.connection is None:
            self.connection = self.connect()
        dep = self.deployment_id
        board, documents = f"ingest/{dep}/", f"documents/digest/{dep}/"
        with self.connection.transaction(), self.connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute("SET LOCAL statement_timeout = '750ms'")
            cursor.execute("SET LOCAL lock_timeout = '150ms'")
            rows = cursor.execute(QUEUE_SQL, (board, board, documents)).fetchall()
            queue = [dict(zip(QUEUE_FIELDS, row, strict=True)) for row in rows]
            inventory = cursor.execute(INVENTORY_SQL, (dep,)).fetchall() if refresh else self.inventory
        result = build_snapshot(queue, inventory, self.throughput, deployment_id=dep, now=self.wall_clock(),
                                board_cadence=self.board_cadence)
        self.inventory = inventory
        write_atomic(self.path, result)
        return result

    def _close_connection(self) -> None:
        if self.connection is not None:
            try:
                self.connection.close()
            except Exception:
                pass
            self.connection = None

    def run(self, stop, log) -> None:
        try:
            while not stop.is_set():
                try:
                    self.write()
                except Exception as error:
                    self._close_connection()
                    log("relaybrain-pg-ingest: processing status not written (%s)\n" % type(error).__name__)
                stop.wait(max(0.0, self.next_at - self.clock()))
        finally:
            self._close_connection()
