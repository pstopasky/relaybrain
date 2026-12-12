"""The ingest daemon's processing snapshot: what is queued, running, retrying and failed per pipeline, how fast the
daemon has been finishing work, when the queue should be empty, and what the store holds (relaybrain-pg-ingest).

The ingest login can read the job queue (rb_jobs), the revisions and the chunk and vector rows; the API's login can
read none of them directly. So the daemon writes a small JSON snapshot beside the CAS root (`<data>/status/
processing.json`, replaced atomically) and the statistics door reads that file for the estate view
(stats_door.processing_block). The snapshot carries counts, timings and optional Board identities only: no title, no
reference path, no content, no credential.

Pipelines are named by the job's effect kind: `ingest/...` is the RelayHall Reports and Tasks source (`board`),
`notes/...` the native note index (`notes`), `documents/...` document digestion (`documents`).
"""
from __future__ import annotations

import collections
import datetime
import json
import math
import os
import re
import tempfile
import time
from pathlib import Path

SCHEMA = 2
PIPELINES = ("board", "notes", "documents")
DEFAULT_SECONDS_PER_ITEM = {"board": 2.0, "notes": 2.0, "documents": 60.0}
WINDOW_SECONDS = 3600.0
MAX_ITEMS = 100
CATEGORIES = frozenset({
    "relayhall:report", "relayhall:task", "relaybrain:note", "relaybrain:document",
    "relaybrain:document-text", "relaybrain:document-transcript",
})
WRITE_EVERY_SECONDS = 5.0

# Queue records without a deployment in their effect kind cannot be attributed safely. The note
# worker's completed throughput is still measured locally, inside this deployment.
QUEUE_SQL = (
    "WITH scoped AS ("
    " SELECT CASE WHEN starts_with(effect_kind,%s) THEN 'board' ELSE 'documents' END AS pipeline,"
    " id,created_at FROM rb_jobs.outbox"
    " WHERE starts_with(effect_kind,%s) OR starts_with(effect_kind,%s)"
    ") SELECT pipeline,"
    " count(*) FILTER (WHERE j.state='ready' AND j.next_attempt_at<=clock_timestamp()) AS queued,"
    " count(*) FILTER (WHERE j.state='ready' AND j.next_attempt_at>clock_timestamp()) AS retrying,"
    " count(*) FILTER (WHERE j.state='leased') AS running,"
    " count(*) FILTER (WHERE j.state='dead') AS failed,"
    " count(*) FILTER (WHERE j.state='done') AS done,"
    " min(o.created_at) FILTER (WHERE j.state IN ('ready','leased')) AS oldest_pending"
    " FROM scoped o JOIN rb_jobs.jobs j ON o.id=j.outbox_id GROUP BY 1"
)

# Use only current live heads and the active model generation. Tombstones also have revision
# rows, so finding the highest revision alone would count deleted or withdrawn items.
INVENTORY_SQL = (
    "SELECT h.ref,h.publication_version,r.created_at,"
    " (SELECT count(DISTINCT c.ordinal) FROM rb_model.chunks c"
    " WHERE c.deployment_id=h.deployment_id AND c.revision_id=r.id) AS chunks,"
    " (SELECT count(*) FROM rb_model.projections p"
    " JOIN rb_model.generation_heads g ON g.deployment_id=p.deployment_id AND g.generation_id=p.generation_id"
    " WHERE p.deployment_id=h.deployment_id AND p.revision_id=r.id AND p.embedding IS NOT NULL) AS vectors"
    " FROM rb_publication.heads h JOIN rb_content.revisions r"
    " ON (r.deployment_id,r.ref,r.publication_version)=(h.deployment_id,h.ref,h.publication_version)"
    " WHERE h.deployment_id=%s AND NOT h.tombstoned"
    " AND (starts_with(h.ref,'relayhall/') OR starts_with(h.ref,'note/') OR starts_with(h.ref,'doc/'))"
    " ORDER BY r.created_at DESC, h.ref"
)

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HEX32 = re.compile(r"[0-9a-f]{32}")


def classify(ref: str):
    """(kind, category, id) of a store reference, or None for a reference this snapshot does not name. The id never
    carries a path separator (the statistics door refuses any '/')."""
    if not isinstance(ref, str):
        return None
    for prefix, kind, category in (("relayhall/report/", "report", "relayhall:report"),
                                   ("relayhall/task/", "task", "relayhall:task")):
        if ref.startswith(prefix) and _UUID.fullmatch(ref[len(prefix):]):
            return kind, category, ref[len(prefix):]
    if ref.startswith("note/") and _HEX32.fullmatch(ref[5:]):
        return "note", "relaybrain:note", ref[5:]
    if ref.startswith("doc/"):
        rest = ref[4:]
        for suffix, category in ((".text", "relaybrain:document-text"),
                                 (".transcript", "relaybrain:document-transcript")):
            if rest.endswith(suffix):
                core = rest[:-len(suffix)]
                return ("document", category, core) if _HEX32.fullmatch(core) else None
        return ("document", "relaybrain:document", rest) if _HEX32.fullmatch(rest) else None
    return None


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
    """Rolling record of finished items per pipeline: (wall time, items, seconds spent) over the last hour."""

    def __init__(self, window: float = WINDOW_SECONDS, clock=time.time):
        self.window, self.clock = window, clock
        self.passes = {p: collections.deque() for p in PIPELINES}

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        if pipeline in self.passes and items > 0 and seconds >= 0:
            self.passes[pipeline].append((self.clock(), int(items), float(seconds)))
            self._trim(pipeline)

    def _trim(self, pipeline):
        cutoff = self.clock() - self.window
        q = self.passes[pipeline]
        while q and q[0][0] < cutoff:
            q.popleft()

    def completed(self, pipeline: str) -> int:
        self._trim(pipeline)
        return sum(n for _, n, _ in self.passes[pipeline])

    def seconds_per_item(self, pipeline: str) -> float:
        self._trim(pipeline)
        items = sum(n for _, n, _ in self.passes[pipeline])
        spent = sum(s for _, _, s in self.passes[pipeline])
        if items <= 0:
            return DEFAULT_SECONDS_PER_ITEM[pipeline]
        return max(spent / items, 0.05)


def eta_seconds(pipeline: str, pending: int, seconds_per_item: float, *, batch: int | None = None,
                poll_seconds: float | None = None) -> int:
    """Seconds until a pipeline's pending items are done: work time, plus the passes a batched source must wait for."""
    if pending <= 0:
        return 0
    eta = pending * seconds_per_item
    if batch and poll_seconds and pending > batch:
        eta += (math.ceil(pending / batch) - 1) * poll_seconds
    return int(math.ceil(eta))


def build_snapshot(queue_rows, inventory_rows, throughput: Throughput, *, deployment_id: str, now: float,
                   board_cadence=None) -> dict:
    """The snapshot document from the two queries' rows (dicts) and the daemon's throughput record."""
    by_name = {r["pipeline"]: r for r in queue_rows}
    pipelines, total_eta, total_pending = [], 0, 0
    for name in PIPELINES:
        row = by_name.get(name) or {}
        queued, running, retrying = int(row.get("queued") or 0), int(row.get("running") or 0), int(row.get("retrying") or 0)
        pending = queued + running + retrying
        spi = throughput.seconds_per_item(name)
        cadence = board_cadence if name == "board" else None
        eta = eta_seconds(name, pending, spi, **(cadence or {}))
        total_eta = max(total_eta, eta)       # the pipelines run in one daemon loop, interleaved: the slowest bounds it
        total_pending += pending
        pipelines.append({
            "name": name, "queued": queued, "running": running, "retrying": retrying,
            "failed": int(row.get("failed") or 0), "done": int(row.get("done") or 0),
            "oldestPendingAt": _iso(row.get("oldest_pending")),
            "completedLastHour": throughput.completed(name),
            "secondsPerItem": round(spi, 2), "etaSeconds": eta,
        })
    categories, logical_items, board_items = {}, set(), []
    total_chunks, total_vectors = 0, 0
    for row in inventory_rows:
        named = classify(row["ref"])
        if named is None:
            continue
        kind, category, ident = named
        logical_items.add((kind, ident))
        chunks, vectors = int(row.get("chunks") or 0), int(row.get("vectors") or 0)
        counts = categories.setdefault(category, {"category": category, "items": 0, "chunks": 0, "vectors": 0})
        counts["items"] += 1
        counts["chunks"] += chunks
        counts["vectors"] += vectors
        total_chunks += chunks
        total_vectors += vectors
        if kind in ("report", "task") and len(board_items) < MAX_ITEMS:
            board_items.append({"kind": kind, "id": ident, "version": int(row["publication_version"]),
                                "updatedAt": _iso(row["created_at"]), "chunks": chunks, "vectors": vectors})
    return {
        "schema": SCHEMA,
        "deployment": deployment_id,
        "updatedAt": _iso(now),
        "state": "working" if total_pending else "idle",
        "pending": total_pending,
        "etaSeconds": total_eta,
        "pipelines": pipelines,
        "inventory": {"items": len(logical_items), "chunks": total_chunks, "vectors": total_vectors,
                      "byCategory": sorted(categories.values(), key=lambda c: c["category"])},
        "items": board_items,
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
    """Owned by the ingest daemon: records pass timings and writes the snapshot every few seconds. The inventory
    (one row per reference) is re-read at most every INVENTORY_EVERY seconds, or at once after a pass finished work."""

    INVENTORY_EVERY = 30.0

    def __init__(self, connection, deployment_id: str, path, *, clock=time.time, every: float = WRITE_EVERY_SECONDS):
        self.connection, self.deployment_id, self.path = connection, deployment_id, Path(path)
        self.clock, self.every = clock, every
        self.throughput = Throughput(clock=clock)
        self.next_at = 0.0
        self.inventory_rows, self.inventory_at = [], None
        self.board_cadence = None

    def record(self, pipeline: str, items: int, seconds: float) -> None:
        self.throughput.record(pipeline, items, seconds)

    def due(self) -> bool:
        return self.clock() >= self.next_at

    def write(self, *, force: bool = False) -> dict | None:
        if not force and not self.due():
            return None
        now = self.clock()
        self.next_at = now + self.every
        refresh = force or self.inventory_at is None or now - self.inventory_at >= self.INVENTORY_EVERY
        from psycopg.rows import dict_row
        with self.connection.transaction():
            with self.connection.cursor(row_factory=dict_row) as cursor:
                cursor.execute("SELECT set_config('statement_timeout','4000',true)")
                dep = str(self.deployment_id)
                board = f"ingest/{dep}/"
                documents = f"documents/digest/{dep}/"
                queue_rows = cursor.execute(QUEUE_SQL, (board, board, documents)).fetchall()
                if refresh:
                    self.inventory_rows = cursor.execute(INVENTORY_SQL, (dep,)).fetchall()
                    self.inventory_at = now
        document = build_snapshot(queue_rows, self.inventory_rows, self.throughput, deployment_id=dep, now=now,
                                  board_cadence=self.board_cadence)
        write_atomic(self.path, document)
        return document
