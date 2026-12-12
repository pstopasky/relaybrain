"""PostgreSQL ingest & post-commit document digestion daemon (relaybrain-pg-ingest)."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time

from . import digester, ingest
from .foundation.postgres.deployment_config import ConfigRefused, load_ingest_config
from .foundation.postgres.readiness import reason_of

EXIT_VERDICT = 3
EXIT_CONNECTION_LOST = 4


def build_worker(cfg, connection, *, digester_client=None, context=None, cas_backend=None, s3_backend_factory=None) -> ingest.DocumentDigestWorker:
    """The production document-digest worker of one configuration on one connection.

    With an `embedding` block the worker carries the S2 embedding pipeline (publication.Pipeline over the CAS root, vector
    blobs in the same root, the model profile's input templates, the configured secret files and CA): derived text is
    chunked, keyword-indexed and embedded under every write target in its publishing transaction (design 7.5). Without
    one, a deployment that has a write target refuses to publish derived text (ingest.EmbeddingNotConfigured) instead of
    leaving it unembedded; with no write target there is nothing to embed into and the text is keyword-indexed."""
    from .foundation import blobstore, cas_backend as cas_mod, embedder, embedding_models
    from .foundation.postgres import publication, reembedding

    if cas_backend is None and getattr(cfg, "s3", None) is not None:
        factory = s3_backend_factory or cas_mod.S3CasBackend
        cas_backend = factory(cfg.s3)
        cas_backend.verify_r_d()
    writer = blobstore.CasWriter(cfg.cas, cas_backend=cas_backend)
    pipeline = None
    if cfg.embedding is not None:
        pipeline = publication.Pipeline(
            connection,
            cfg.deployment.id,
            cas_writer=writer,
            blobs=reembedding.CasBlobs(writer),
            templates=embedding_models.PROFILES[cfg.embedding.model].templates,
            resolve_secret=cfg.embedding.resolve_secret,
            context=context if context is not None else embedder.tls_context(ca_file=cfg.embedding.ca_file),
        )
    if digester_client is None:
        digester_client = digester.DigesterClient(cfg.digester_socket, expected_supervisor_uid=cfg.digester_uid)
    settings = ingest.DocumentsDigestSettings(
        ocr=cfg.documents.ocr,
        digest_timeout_seconds=float(cfg.documents.digest_timeout_seconds),
        min_free_bytes=int(cfg.documents.min_free_bytes),
    )
    local_asr_endpoint = getattr(cfg.documents, "asr_endpoint", None) or os.environ.get("RB_LOCAL_ASR_ENDPOINT") or None
    local_asr_model = getattr(cfg.documents, "asr_model", None) or os.environ.get("RB_LOCAL_ASR_MODEL") or None
    asr_ca_file = getattr(cfg.documents, "asr_ca_file", None) or os.environ.get("RB_ASR_CA_FILE") or None
    tx_state_path = getattr(cfg.documents, "transcription_state_file", None)
    if tx_state_path is None and cfg.cas is not None:
        tx_state_path = Path(cfg.cas).parent / "transcription-quota.json"
    quota_state = ingest.StateFile(tx_state_path) if tx_state_path is not None else None
    def _resolve_doc_secret(ref: str) -> str:
        if getattr(cfg.documents, "secret_files", None) and ref in cfg.documents.secret_files:
            return cfg.documents.resolve_secret(ref)
        if cfg.embedding is not None:
            return cfg.embedding.resolve_secret(ref)
        raise ConfigRefused("no secret_files entry for secret reference")

    has_secrets = bool(getattr(cfg.documents, "secret_files", None)) or cfg.embedding is not None
    resolve_asr_secret = _resolve_doc_secret if has_secrets else None
    ocr_cfg = None
    if cfg.documents.ocr and cfg.documents.ocr_provider in ("local", "external"):
        from . import ocr_vision_client as ov_mod
        ocr_cfg = ov_mod.OcrVisionConfig(
            provider=cfg.documents.ocr_provider,
            endpoint=cfg.documents.ocr_endpoint,
            model=cfg.documents.ocr_model,
            mode=cfg.documents.ocr_mode,
            egress_rule=cfg.documents.ocr_egress_rule,
            secret_ref=cfg.documents.ocr_secret_ref,
            ca_file=cfg.documents.ocr_ca_file,
            timeout_seconds=min(float(cfg.documents.digest_timeout_seconds), ov_mod.OCR_VISION_DEFAULT_TIMEOUT_SECONDS),
        )
    vision_cfg = None
    if cfg.documents.vision_enabled and cfg.documents.vision_provider in ("local", "external"):
        from . import ocr_vision_client as ov_mod
        vision_cfg = ov_mod.OcrVisionConfig(
            provider=cfg.documents.vision_provider,
            endpoint=cfg.documents.vision_endpoint,
            model=cfg.documents.vision_model,
            mode="openai-vision",
            egress_rule=cfg.documents.vision_egress_rule,
            secret_ref=cfg.documents.vision_secret_ref,
            ca_file=cfg.documents.vision_ca_file,
            timeout_seconds=min(float(cfg.documents.digest_timeout_seconds), ov_mod.OCR_VISION_DEFAULT_TIMEOUT_SECONDS),
            max_tokens=int(cfg.documents.vision_max_tokens),
            prompt=cfg.documents.vision_prompt,
        )
    worker = ingest.DocumentDigestWorker(
        connection,
        cfg.deployment.id,
        cas_root=cfg.cas,
        cas_backend=cas_backend,
        digester_client=digester_client,
        pipeline=pipeline,
        config=settings,
        local_asr_endpoint=local_asr_endpoint,
        local_asr_model=local_asr_model,
        asr_ca_file=asr_ca_file,
        resolve_asr_secret=resolve_asr_secret,
        transcription_quota_state=quota_state,
        external_daily_spend_cap_microusd=cfg.documents.external_daily_spend_cap_microusd,
        ocr_config=ocr_cfg,
        vision_config=vision_cfg,
        resolve_ocr_vision_secret=resolve_asr_secret,
        ocr_max_pages=int(cfg.documents.ocr_max_pages),
        ocr_microusd_per_page=int(cfg.documents.ocr_microusd_per_page),
        vision_microusd_per_image=int(cfg.documents.vision_microusd_per_image),
    )
    worker.cas_writer = writer
    # E1126 / Item 13: the governor's 'notes/index' outbox is consumed here, on the same connection and login
    # (relaybrain_ingest), so a committed native note reaches rb_lexical.lexical_chunks and (when embedding is active)
    # rb_model.projections within one poll.
    worker.notes_indexer = ingest.NoteIndexWorker(
        connection, cfg.deployment.id, cas_root=cfg.cas, cas_backend=cas_backend, pipeline=pipeline,
    )
    worker.board_ingest = build_board_ingest(cfg, connection, pipeline)
    return worker


class BoardIngestWorker(ingest.IngestWorker):
    def resync(self, stamp: str) -> int:
        from .connectors import relayhall

        listed, _ = self.source.changes({})
        changes = {(item.kind, item.id): item.marker for item in listed}
        # A disappeared ID is re-fetched, never assumed deleted from a paginated listing. Read only this
        # deployment's live Board heads. A 404 becomes a tombstone; a source failure retains its retry.
        def existing(tx):
            cursor = tx.execute(
                "SELECT ref FROM rb_publication.heads WHERE deployment_id=%s AND NOT tombstoned"
                " AND (starts_with(ref,'relayhall/task/') OR starts_with(ref,'relayhall/report/'))",
                (self.pipeline.deployment_id,),
            )
            return list(iter(cursor.fetchone, None))

        prefixes = {prefix: kind for kind, prefix in relayhall.REF_PREFIX.items() if kind in self.source.kinds}
        for row in self._tx(existing):
            ref = row["ref"]
            for prefix, kind in prefixes.items():
                if ref.startswith(prefix):
                    changes.setdefault((kind, ref[len(prefix):]), "recheck")
                    break
        return self.enqueue([
            relayhall.Change(kind, ident, f"{marker}#resync:{stamp}")
            for (kind, ident), marker in changes.items()
        ])


def build_board_ingest(cfg, connection, pipeline, *, context=None) -> ingest.IngestWorker | None:
    """The RelayHall Reports and Tasks source (connectors/relayhall.py) under ingest.IngestWorker, when the configuration
    has a `relayhall_source` block; None otherwise. It shares the document worker's connection, login and pipeline, so
    its jobs ('ingest/<deployment>/...') and publications are fenced exactly like every other ingest write."""
    source_cfg = getattr(cfg, "relayhall_source", None)
    if source_cfg is None:
        return None
    if pipeline is None:
        raise ConfigRefused("relayhall_source requires the embedding pipeline")
    import socket
    import ssl
    from .connectors import relayhall
    if context is None and source_cfg.base_url.startswith("https:"):
        context = ssl.create_default_context(cafile=source_cfg.ca_file)
    client = relayhall.RelayHallClient(
        source_cfg.base_url, credential_ref=source_cfg.credential_ref, resolve_secret=source_cfg.resolve_secret,
        context=context, plain_http_hosts=source_cfg.plain_http_hosts,
    )
    projects = relayhall.ProjectMap([relayhall.Project(*p) for p in source_cfg.projects])
    policy = relayhall.Policy(shared_visibilities=source_cfg.shared_visibilities, private_markers=source_cfg.private_markers)
    source = relayhall.RelayHallSource(client, projects, policy, kinds=source_cfg.kinds, require_publication=True)
    owner = ("relaybrain-pg-ingest/relayhall/%s/%d" % (socket.gethostname(), os.getpid()))[:120]
    board = BoardIngestWorker(connection, pipeline, source, ingest.StateFile(source_cfg.state_file), owner=owner)
    board.poll_seconds = source_cfg.poll_seconds
    board.batch = source_cfg.batch
    board.next_at = 0.0
    board.resync_seconds = source_cfg.resync_seconds
    board.next_resync_at = 0.0
    return board


def run_board_ingest(worker, now: float, log=None, *, wall_clock=None) -> ingest.CycleResult | None:
    """One Reports and Tasks pass when its cadence is due. A source or publication refusal is logged by class (never
    the core's text or the credential) and never stops document digestion; a lost connection propagates so the daemon
    exits EXIT_CONNECTION_LOST and is restarted.

    On its own, slower cadence (and on the first pass after a start) the pass first re-enqueues every item the core
    lists, under a marker that names the resync, so an item refused while its project Compartment was not yet active
    (published before the lifecycle snapshot reached the store) is published once it is, without waiting for an
    upstream edit. An unchanged item answers `unchanged` and writes nothing."""
    board = getattr(worker, "board_ingest", None)
    if board is None or now < board.next_at:
        return None
    write = log or sys.stderr.write
    board.next_at = now + board.poll_seconds
    resynced = 0
    try:
        board.source.check_publication_contract()
        if getattr(board, "resync_seconds", 0) and now >= getattr(board, "next_resync_at", 0.0):
            resynced = board.resync((wall_clock or _utc_stamp)())
            board.next_resync_at = now + board.resync_seconds
        result = board.cycle(limit=board.batch)
    except Exception as error:
        if reason_of(error) in ("connection", "closed"):
            raise
        write("relaybrain-pg-ingest: relayhall source refused this pass (%s)\n" % type(error).__name__)
        return None
    result.enqueued += resynced
    if result.enqueued or result.outcomes or result.failed:
        actions = {}
        for _, action in result.outcomes:
            outcome = action.partition(":")[0]
            actions[outcome] = actions.get(outcome, 0) + 1
        write("relaybrain-pg-ingest: relayhall source seen=%d enqueued=%d outcomes=%s failed=%s\n"
              % (result.seen, result.enqueued, json.dumps(actions, sort_keys=True),
                 json.dumps(sorted({name for _, name in result.failed}))))
    return result


def _utc_stamp() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def build_processing_status(cfg, connection, worker):
    """The processing snapshot writer (processing_status.py) beside the CAS root, or None for an S3-only store."""
    from . import processing_status
    path = processing_status.default_path(cfg.cas)
    if path is None:
        return None
    status = processing_status.ProcessingStatus(connection, cfg.deployment.id, path)
    board = getattr(worker, "board_ingest", None)
    if board is not None:
        status.board_cadence = {"batch": board.batch, "poll_seconds": board.poll_seconds}
    return status


_NOT_FINISHED = ("deferred", "noop", "LeaseLost")


def finished_items(pipeline: str, result) -> int:
    """How many items one pass of a pipeline finished (published, indexed, refused for good, or failed for now)."""
    if result is None:
        return 0
    if pipeline == "board":
        return len(getattr(result, "outcomes", ()) or ())
    if not isinstance(result, dict):
        return 0
    if pipeline == "notes":
        return int(result.get("indexed") or 0)
    outcomes = result.get("outcomes") or []
    return sum(1 for _, o in outcomes if not (o in _NOT_FINISHED or str(o).startswith("fanout:")))


def record_pass(status, pipeline: str, result, started: float) -> int:
    finished = finished_items(pipeline, result)
    if status is not None and finished:
        status.record(pipeline, finished, time.monotonic() - started)
    return finished


def write_processing_status(status, *, force: bool = False, log=None) -> None:
    """Write the snapshot when due; a refusal is logged by class and never stops the daemon (a lost connection does)."""
    if status is None:
        return
    try:
        status.write(force=force)
    except Exception as error:
        if reason_of(error) in ("connection", "closed"):
            raise
        (log or sys.stderr.write)("relaybrain-pg-ingest: processing status not written (%s)\n" % type(error).__name__)


def run_notes_index(worker, log=None) -> dict | None:
    """One note-indexing pass (E1126). A refusal other than a lost connection is logged and never stops document
    digestion; a lost connection propagates so the daemon exits EXIT_CONNECTION_LOST and is restarted."""
    indexer = getattr(worker, "notes_indexer", None)
    if indexer is None:
        return None
    try:
        return indexer.cycle()
    except Exception as error:
        if reason_of(error) in ("connection", "closed"):
            raise
        (log or sys.stderr.write)(f"relaybrain-pg-ingest: note indexing refused this pass ({type(error).__name__})\n")
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RelayBrain PostgreSQL ingest & document digestion worker")
    parser.add_argument("--config", required=True)
    parser.add_argument("--once", action="store_true", help="run one digestion cycle and exit")
    args = parser.parse_args(argv)

    from .foundation.cas_backend import CasError
    try:
        cfg = load_ingest_config(args.config)
    except ConfigRefused as error:
        sys.stderr.write(f"relaybrain-pg-ingest refused configuration: {error}\n")
        return EXIT_VERDICT

    import psycopg

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    try:
        conn = psycopg.connect(cfg.conninfo, autocommit=False)
    except Exception as error:
        sys.stderr.write(f"relaybrain-pg-ingest connection refused ({reason_of(error) or 'connect'}): {error}\n")
        return EXIT_CONNECTION_LOST

    try:
        worker = build_worker(cfg, conn)
        status = build_processing_status(cfg, conn, worker)
        while True:
            started = time.monotonic()
            finished = record_pass(status, "notes", run_notes_index(worker), started)
            started = time.monotonic()
            finished += record_pass(status, "board", run_board_ingest(worker, started), started)
            started = time.monotonic()
            finished += record_pass(status, "documents", worker.cycle(), started)
            write_processing_status(status, force=finished > 0)
            if args.once or stop.wait(cfg.poll_seconds):
                return 0
    except CasError as error:
        sys.stderr.write(f"relaybrain-pg-ingest refused CAS policy: {error}\n")
        return EXIT_VERDICT
    except Exception as error:
        if reason_of(error) is not None:
            sys.stderr.write(f"relaybrain-pg-ingest lost database connection: {error}\n")
            return EXIT_CONNECTION_LOST
        sys.stderr.write(f"relaybrain-pg-ingest stopped: {error}\n")
        return EXIT_VERDICT
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
