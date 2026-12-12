"""The RelayHall Reports and Tasks source wired into the ingest daemon (relaybrain-pg-ingest): the `relayhall_source`
block of config/ingest.json, the board worker the runtime builds from it, and the pass that runs on its own cadence
without ever stopping document digestion. No database: the worker is built on a stand-in connection and the pass is
driven with stand-in boards."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from unittest import mock
import uuid
from pathlib import Path

from relaybrain import ingest, runtime_pg_ingest
from relaybrain.connectors import relayhall
from relaybrain.foundation.postgres import deployment_config

PROJECT = str(uuid.UUID(int=7))
REF = "secret-ref:relayhall/board-ingest"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        (self.base / "cas").mkdir()
        self.token = "synthetic-board-token-" + uuid.uuid4().hex

    def _secret(self, name, value):
        path = self.base / name
        path.write_text(value + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
        return str(path)

    def config(self, source=None, embedding=True, **overrides):
        ca = self.base / "ca.pem"
        ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
        doc = {
            "schema_version": 1,
            "deployment": {"id": str(uuid.uuid4()), "issuer": "https://core.example", "audience": "rb:test"},
            "database": {"host": "127.0.0.1", "hostaddr": "127.0.0.1", "port": 5432, "dbname": "relaybrain",
                         "sslrootcert_file": str(ca)},
            "login": {"user": "relaybrain_ingest", "password_file": self._secret("ingest.pw", "synthetic-ingest-pw")},
            "cas": str(self.base / "cas"),
            "digester": {"socket": "/run/relaybrain-digest/digest.sock", "uid": 0},
        }
        if embedding:
            from relaybrain.foundation import embedding_models
            doc["embedding"] = {"model": embedding_models.BGE_M3_1024,
                                "secret_files": {"secret-ref:stub/embedder": self._secret("embed.pw", "synthetic-embed")},
                                "ca_file": str(ca)}
        if source is not False:
            block = {
                "base_url": "http://relayhall-backend:3001",
                "plain_http_hosts": ["relayhall-backend"],
                "credential_ref": REF,
                "secret_files": {REF: self._secret("board.pw", self.token)},
                "projects": [{"id": PROJECT, "name": "Alpha", "compartment": PROJECT}],
                "shared_visibilities": ["default"],
                "state_file": str(self.base / "relayhall-state.json"),
                "poll_seconds": 30,
            }
            block.update(source or {})
            for key, value in overrides.items():
                if value is None:
                    block.pop(key, None)
                else:
                    block[key] = value
            doc["relayhall_source"] = block
        path = self.base / ("ingest-%s.json" % uuid.uuid4().hex)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return str(path)


class SourceConfiguration(Fixture):
    def test_the_block_loads_with_its_defaults_and_keeps_the_credential_out_of_repr(self):
        cfg = deployment_config.load_ingest_config(self.config(batch=None))
        source = cfg.relayhall_source
        self.assertEqual(source.base_url, "http://relayhall-backend:3001")
        self.assertEqual(source.kinds, (relayhall.REPORT_KIND, relayhall.TASK_KIND))
        self.assertEqual(source.shared_visibilities, ("default",))
        self.assertEqual((source.poll_seconds, source.batch), (30.0, 10))
        self.assertEqual(source.resolve_secret(REF), self.token)
        self.assertNotIn(self.token, repr(cfg) + repr(source))

    def test_an_ingest_configuration_without_the_block_has_no_source(self):
        self.assertIsNone(deployment_config.load_ingest_config(self.config(source=False)).relayhall_source)

    def test_refusals(self):
        cases = {
            "plain http to a host the operator did not name": {"plain_http_hosts": None},
            "credential reference without its file": {"credential_ref": "secret-ref:relayhall/other"},
            "inline credential": {"token": "x"},
            "empty url userinfo": {"base_url": "https://@core.example.invalid"},
            "invalid port": {"base_url": "https://core.example.invalid:65536"},
            "url containing a newline": {"base_url": "https://core.example.invalid\n"},
            "unknown kind": {"kinds": ["relayhall-phase"]},
            "empty visibility allowlist": {"shared_visibilities": []},
            "project id not a uuid": {"projects": [{"id": "alpha", "name": "Alpha", "compartment": "c"}]},
            "duplicate project": {"projects": [{"id": PROJECT, "name": "Alpha", "compartment": "c"},
                                               {"id": PROJECT, "name": "Beta", "compartment": "d"}]},
            "state file in a missing directory": {"state_file": "/nonexistent-relaybrain-dir/state.json"},
            "poll faster than five seconds": {"poll_seconds": 1},
        }
        for name, change in cases.items():
            with self.subTest(name), self.assertRaises(deployment_config.ConfigRefused) as caught:
                deployment_config.load_ingest_config(self.config(**change))
            self.assertNotIn(self.token, str(caught.exception))

    def test_processing_status_is_an_independent_boolean_opt_in(self):
        path = Path(self.config(source=False))
        self.assertFalse(deployment_config.load_ingest_config(str(path)).processing_status)
        doc = json.loads(path.read_text())
        doc["processing_status"] = True
        path.write_text(json.dumps(doc))
        self.assertTrue(deployment_config.load_ingest_config(str(path)).processing_status)
        doc["processing_status"] = "true"
        path.write_text(json.dumps(doc))
        with self.assertRaises(deployment_config.ConfigRefused):
            deployment_config.load_ingest_config(str(path))

    def test_the_source_needs_the_embedding_pipeline(self):
        with self.assertRaises(deployment_config.ConfigRefused):
            deployment_config.load_ingest_config(self.config(embedding=False))

    def test_automatic_project_admission_private_visibility_and_disabled_resync_are_refused(self):
        for change in (
            {"projects": "auto"},
            {"projects": [{"id": PROJECT, "name": "Alpha", "compartment": str(uuid.UUID(int=9))}]},
            {"shared_visibilities": ["default", "private"]},
            {"resync_seconds": 0},
        ):
            with self.subTest(change=change), self.assertRaises(deployment_config.ConfigRefused):
                deployment_config.load_ingest_config(self.config(**change))
        self.assertEqual(deployment_config.load_ingest_config(self.config()).relayhall_source.resync_seconds, 21600)


class BoardWorker(Fixture):
    class Digester:
        def digest_fd(self, *a, **k):
            raise AssertionError("not used")

    @staticmethod
    def context():
        import ssl
        return ssl.create_default_context()

    def test_the_runtime_builds_the_board_worker_from_the_block(self):
        cfg = deployment_config.load_ingest_config(self.config(kinds=["relayhall-task"], batch=25))
        worker = runtime_pg_ingest.build_worker(cfg, object(), digester_client=self.Digester(), context=self.context())
        board = worker.board_ingest
        self.assertIsInstance(board, ingest.IngestWorker)
        self.assertIs(board.pipeline, worker.pipeline)
        self.assertEqual(board.source.kinds, (relayhall.TASK_KIND,))
        self.assertEqual(board.source.policy.shared_visibilities, ("default",))
        self.assertEqual(board.source.projects.by_id[PROJECT].compartment, PROJECT)
        self.assertEqual(board.source.client.base, "http://relayhall-backend:3001")
        self.assertEqual((board.poll_seconds, board.batch), (30.0, 25))
        self.assertTrue(board.owner.startswith("relaybrain-pg-ingest/relayhall/"))

    def test_no_block_no_board_worker(self):
        cfg = deployment_config.load_ingest_config(self.config(source=False))
        worker = runtime_pg_ingest.build_worker(cfg, object(), digester_client=self.Digester(), context=self.context())
        self.assertIsNone(worker.board_ingest)



class Listing:
    """A stand-in core client: GET answers from a table of path -> (status, payload)."""

    def __init__(self, answers):
        self.answers, self.paths = answers, []

    def get(self, path, params=None):
        self.paths.append(path)
        return self.answers[path]

    def credential(self):
        return "x"




class Board:
    """A stand-in board worker: records its cycles and raises what it is told to."""

    def __init__(self, raises=None, result=None):
        self.poll_seconds, self.batch, self.next_at = 60.0, 7, 0.0
        self.raises, self.result, self.cycles = raises, result or ingest.CycleResult(), []
        self.source = mock.Mock()

    def cycle(self, limit):
        self.cycles.append(limit)
        if self.raises is not None:
            raise self.raises
        return self.result


class Holder:
    def __init__(self, board):
        self.board_ingest = board


class BoardPass(unittest.TestCase):
    def test_a_pass_runs_only_when_its_cadence_is_due(self):
        board, lines = Board(), []
        holder = Holder(board)
        self.assertIsNotNone(runtime_pg_ingest.run_board_ingest(holder, 100.0, lines.append))
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(holder, 159.0, lines.append))
        self.assertIsNotNone(runtime_pg_ingest.run_board_ingest(holder, 160.0, lines.append))
        self.assertEqual(board.cycles, [7, 7])
        self.assertEqual(lines, [])                     # nothing happened, nothing logged

    def test_a_source_refusal_is_logged_by_class_and_never_stops_the_daemon(self):
        board, lines = Board(raises=relayhall.ConnectorError("status 503")), []
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(Holder(board), 0.0, lines.append))
        self.assertEqual(lines, ["relaybrain-pg-ingest: relayhall source refused this pass (ConnectorError)\n"])
        self.assertEqual(board.next_at, 60.0)          # retried on the next cadence, not in a tight loop

    def test_a_lost_connection_propagates(self):
        class OperationalError(Exception):
            pass

        board = Board(raises=OperationalError("server closed the connection unexpectedly"))
        with self.assertRaises(OperationalError):
            runtime_pg_ingest.run_board_ingest(Holder(board), 0.0, lambda line: None)

    def test_outcomes_are_summarised_without_content(self):
        result = ingest.CycleResult(enqueued=2, seen=3, outcomes=[("ingest/d/relayhall-task/x", "published"),
                                                                   ("ingest/d/relayhall-report/y", "refused:withdrawn")],
                                    failed=[("ingest/d/relayhall-task/z", "ConnectorError")])
        lines = []
        runtime_pg_ingest.run_board_ingest(Holder(Board(result=result)), 0.0, lines.append)
        self.assertEqual(lines, ['relaybrain-pg-ingest: relayhall source seen=3 enqueued=2 '
                                 'outcomes={"published": 1, "refused": 1} failed=["ConnectorError"]\n'])

    def test_no_board_worker_is_a_noop(self):
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(Holder(None), 0.0))

    def test_unqualified_source_never_polls_or_publishes(self):
        board = Board()
        board.source.check_publication_contract.side_effect = relayhall.ConnectorError("untrusted diagnostic")
        lines = []
        self.assertIsNone(runtime_pg_ingest.run_board_ingest(Holder(board), 0.0, lines.append))
        self.assertEqual(board.cycles, [])
        self.assertEqual(lines, ["relaybrain-pg-ingest: relayhall source refused this pass (ConnectorError)\n"])

    def test_resync_checks_old_live_refs_missing_from_list_and_deduplicates_listed_refs(self):
        from types import SimpleNamespace

        present = str(uuid.UUID(int=1))
        missing = str(uuid.UUID(int=2))
        listed = relayhall.Change(relayhall.TASK_KIND, present, "2026-12-10T00:00:00Z")
        source = mock.Mock(kinds=(relayhall.TASK_KIND, relayhall.REPORT_KIND))
        source.changes.return_value = ([listed, listed], {})
        board = runtime_pg_ingest.BoardIngestWorker(None, SimpleNamespace(deployment_id=PROJECT), source, None, owner="test")
        board.enqueue = mock.Mock(return_value=2)

        def rows(fn):
            tx = mock.Mock()
            tx.execute.return_value.fetchone.side_effect = [
                {"ref": "relayhall/task/" + present}, {"ref": "relayhall/report/" + missing}, None,
            ]
            result = fn(tx)
            self.assertEqual(tx.execute.call_args.args[1], (PROJECT,))
            return result

        board._tx = rows
        self.assertEqual(board.resync("test-stamp"), 2)
        source.changes.assert_called_once_with({})
        self.assertEqual(board.enqueue.call_args.args[0], [
            relayhall.Change(relayhall.TASK_KIND, present, "2026-12-10T00:00:00Z#resync:test-stamp"),
            relayhall.Change(relayhall.REPORT_KIND, missing, "recheck#resync:test-stamp"),
        ])


class PublicationEligibility(unittest.TestCase):
    def test_per_item_proof_is_required_and_private_and_mismatched_projects_withdraw(self):
        other = str(uuid.UUID(int=9))
        item_id = str(uuid.UUID(int=8))
        proof = {"protocolVersion": 1, "audience": "project", "projectId": PROJECT}
        task = {"id": item_id, "project": "Alpha", "title": "Synthetic task", "boardPublication": proof}
        report = {"id": item_id, "project_id": PROJECT, "title": "Synthetic report", "visibility": "default",
                  "boardPublication": proof}
        client = Listing({
            relayhall.PUBLICATION_CONTRACT_PATH: (200, relayhall.PUBLICATION_CONTRACT),
            "/tasks/" + item_id: (200, {"task": task}),
            "/reports/" + item_id: (200, {"report": report}),
        })
        source = relayhall.RelayHallSource(client, relayhall.ProjectMap([relayhall.Project(PROJECT, "Alpha", PROJECT)]),
                                          require_publication=True)
        source.check_publication_contract()
        task_effect, report_effect = f"{relayhall.TASK_KIND}/{item_id}", f"{relayhall.REPORT_KIND}/{item_id}"
        self.assertEqual(source.fetch(task_effect).compartment, PROJECT)
        self.assertEqual(source.fetch(report_effect).compartment, PROJECT)
        for change in (None, {**proof, "protocolVersion": True}, {**proof, "projectId": other}):
            task["boardPublication"] = change
            self.assertEqual(source.fetch(task_effect).reason, "withdrawn")
        for visibility in ("private", None):
            report["visibility"] = visibility
            self.assertEqual(source.fetch(report_effect).reason, "withdrawn")
        report["visibility"], report["project_id"] = "default", other
        self.assertEqual(source.fetch(report_effect).reason, "withdrawn")
        client.answers["/reports/" + item_id] = (404, None)
        self.assertEqual(source.fetch(report_effect).reason, "absent")
        client.answers[relayhall.PUBLICATION_CONTRACT_PATH] = (404, None)
        with self.assertRaises(relayhall.ConnectorError):
            source.check_publication_contract()


class TaskRendering(unittest.TestCase):
    def test_definition_of_done_is_rendered_as_success_criteria(self):
        row = {"id": str(uuid.uuid4()), "title": "T", "project": "Alpha", "definitionOfDone": ["Docs updated", "Tests pass"]}
        self.assertIn("## Success criteria\n\n- Docs updated\n- Tests pass\n", relayhall.render_task(row))
        row["definitionOfDone"] = "One sentence"
        self.assertIn("- One sentence\n", relayhall.render_task(row))


if __name__ == "__main__":
    unittest.main()
