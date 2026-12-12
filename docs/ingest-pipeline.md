# Ingest pipeline: Reports and Tasks connectors, parser and chunker, `lexical_chunks` (default store N5)

Design: the ratified default-store design, section 8.2 (sources), 8.3 (pipeline) and the N5 row of section 13 ("Reports
and Tasks connectors; parser and chunker; `lexical_chunks`" — proof "S2 tests; real-PostgreSQL suites; MM-7 mapping
reuse").

## Shape

```
RelayHall core  --GET /reports, GET /tasks (own read credential)-->  connectors/relayhall.py
                                                                       |  changes since the watermarks
                                                                       v
                         ingest.py IngestWorker: enqueue once (rb_jobs, ids from the change) -> claim own jobs
                                                                       |  fetch the item NOW (the job holds no payload)
                                                                       v
 publication.Pipeline:  plan (tx: write targets, registered embedders) -> embed (no tx open) -> publish (tx)
                                                                       |
     one transaction: job fence -> pointer FOR SHARE + this tx's targets -> head FOR UPDATE -> CAS file + commitment
                      (erasure lock) -> head, revision, lexical_chunks, chunks + projections for every target
```

Stages of 8.3 and where they run: parse and chunk (`foundation/parser.py`, `foundation/chunker.py`: pure), keyword index
(`rb_lexical.lexical_chunks` rows in the write transaction), embed (`Pipeline.plan`, outside any transaction, through
`Embedder.for_registered` only: no provider call without a registered provider), publish (`publication.publish`).

## Parser and chunker

- `relaybrain-text/1`: `text/markdown` or `text/plain` (charset utf-8 or none), strict UTF-8, no NUL, at most the head cap
  (16 MiB). The parsed text is the original's decoding, so chunk offsets address the CAS bytes directly. Anything else is
  `ParseRefused(reason)` before any write (richer formats are the document door's digester, DD-3/DD-4).
- `relaybrain-chunker/1`: blocks are runs of non-blank lines (a fenced code block keeps its blank lines); a markdown
  heading starts a chunk and heads it; blocks pack to 1,200 bytes; a block above 2,000 bytes splits at a line break, else a
  blank, else a UTF-8 character boundary; whitespace-only chunks are dropped. `content_hash` = sha256 of the chunk's bytes
  (the vector artifact's reuse input, F:77); `context_hash` binds both specs and the heading path.
- A generation records its parser and chunker; the pipeline writes only into generations with its own specs
  (`ChunkerMismatch` otherwise), so a generation's chunk rows always describe what its chunker cut, and
  `reembedding.seed_chunks` can copy them between generations with the same specs.

## The S2 publication path

`publication.publish(tx, deployment, document, vectors=, cas_writer=, blobs=, fence=)`, in this order (the same lock order
everywhere: pointer, head, CAS key):

1. the job's fence (`jobs.commit_stage`): a worker whose lease was lost or taken over writes nothing (`LeaseLost`);
2. `reembedding.write_targets` in THIS transaction: the head lock is enforced (the N3a review's probe P1). The plan's
   vectors were computed earlier with no transaction open; a target that lacks a vector for a chunk with no reusable
   artifact refuses the write (`TargetsChanged`, nothing written) and `Pipeline.publish` plans again. `project` itself
   accepts only this transaction's token and locks the pointer again itself, reading the targets under that lock
   (docs/embedder-adapter.md, "Enforcement");
3. the Compartment: `rb_publication.ingest_compartment(deployment, stable_id)` (0018, definer) answers the deployment's
   active project Compartment or NULL (`Withheld`, nothing written); the writer holds no right on `rb_authority`;
4. the head row `FOR UPDATE` (a first publication inserts it `ON CONFLICT DO NOTHING` and a concurrent one then compares):
   an identical head is `unchanged` (replays and duplicates write nothing); a tombstone with a redacted title is an erased
   reference (`ErasedReference`): an erasure is never undone by a later ingest;
5. the CAS file and its commitment (`blobstore.CasWriter.put`, under `pg_advisory_xact_lock(erasure.cas_lock_key)`); a
   failed transaction discards a file it created when no committed row references it (`discard`, same lock);
6. head (insert or the next version), revision (id derived from the natural key), one `lexical_chunks` row per chunk, and
   for every write target its chunk rows (`chunks.stage(allow_active=True)`: a new revision reaches the active
   generation too) and projections (`reembedding.project`).

`publication.tombstone` is the versioned tombstone (same content and Compartment at the next version, with its revision);
an absent or already tombstoned head is a no-op.

## Keyword index: `rb_lexical.lexical_chunks` (0018, F:39)

One row per chunk of a revision (keyed on the revision, not a generation: the keyword leg works before any embedder exists,
design section 3 principle 1). `rb_lexical.search_chunk_refs` is its bound search for the native login: the binding,
bounds and admission of 0008's `search_refs` character for character, over the chunks of current revisions only, one row
per reference with its best chunk's rank. The keyword driver (`lexical.py`) calls both functions and lists the per-head
entries' references first, then the chunk rows' (ranking across the two is the deferred search-sorting design, section 12).
An erased reference stays erased in the database too: once an erasure request for it has closed, 0018's trigger
`rb_erasure.erased_head_guard` refuses every update of its head (the pipeline's `ErasedReference` is the first refusal,
not the only one). Like 0014's guards (docs/erasure.md, "One path"), the 0018 triggers bind every role while they are
enabled: the table owner (the migration login, never a runtime one) can still disable or drop them, and a superuser can
bypass them with `session_replication_role=replica`. 0018 refuses to apply while an erasure request is open (it takes
`rb_erasure.requests` in SHARE mode for the check).

Rows are immutable. Erasure covers them without a change to the ratified 0014 bytes or docs/erasure.md (both pinned):
the rows cascade from the revisions the `revisions` step deletes, in that step's statement and under its request setting
(any other delete or update is refused by the table's trigger); 0014's insert guard refuses new rows while a request is
open; and 0018 replaces `rb_erasure.affected_tables` with the list 0017_notes left (0014's seven tables and the two note
tables, in 0017's order) and this one after them, so the compaction rewrites and verifies its heap, TOAST and GIN files
like the others'. 0018 is applied after 0017 (previous version 17), and the executor follows the path the database
reports (`rb_erasure.path()` of 0017: 0017's step order, the ten tables); the owner reads `rb_erasure.affected_tables()`
again before it rewrites anything and refuses a list that is not that path's. A base at 16 compacts seven tables, at 17
nine, at 18 ten. The CAS writer takes the erasure path's per-digest key before it writes a file (the "CAS writer
condition (for N5)" of docs/erasure.md).

## Connectors (section 8.2, R-k; KF-B3 and MM-7 reused)

- Reports: keyset over `(updated_at, id)` from the watermark minus a 15-minute overlap, `include_archived` and
  `include_deleted`, each page restarting at the last row's instant with the offset already seen there. Tasks: a paged
  sweep (`limit` 100, `includeArchived=true`; the core has no `updated_since` for Tasks) yielding the tasks updated past the
  watermark minus the overlap, ordered here by (updated, id) because the listing has no sort to page by. Requests paced at 0.25 s (under the core's 300 per 60 s).
- Fail closed: a Report needs a visibility in the shared allowlist (`default`), a project in the operator's project map
  (RelayHall project id -> Compartment stable_id; Tasks carry only the project name, so the map holds both), and no
  private-scope marker or the connector's own credential in any string of the row; otherwise it is a `withdrawn`
  tombstone. Archived, soft-deleted and absent (404 on the single read) items are tombstones.
- Transport: https, or plain http only to a loopback host; no redirect followed; the credential is a `secret-ref:`
  resolved per request and never in an exception or a document.
- Documents: refs `relayhall/report/<id>` and `relayhall/task/<id>`, categories `relayhall:report` and `relayhall:task`,
  kind `docs`, the item rendered as markdown (title, server-side metadata, body; a Task's subtasks and success criteria).
  The deployment's descriptor must list the two categories for them to be searchable.

## The worker (section 8.3, "Worker")

`ingest.IngestWorker` on its own connection as `relaybrain_ingest`: `poll` (changes -> one outbox row and job per change,
ids derived from (deployment, kind, id, upstream marker), so a re-poll or 100 duplicates enqueue once; the watermark file
moves only after the enqueue committed), `work` (claims only `ingest/<deployment>/` jobs, fetches each item now, publishes
under the job's fence; a refusal that will not change completes the job without a write; anything else fails it with
bounded backoff). The queue holds no content, so nothing an erasure must find waits in it.

## Board source in the ingest daemon

Board ingestion is off unless the operator supplies a `relayhall_source` block with explicit project IDs. An installation
without that block keeps its existing ingestion behavior. The Board worker shares the deployment's ingestion login and
embedding pipeline. A source refusal logs the exception class and leaves document and note processing running. A lost
database connection still terminates the daemon so its supervisor can restart it.

```json
"relayhall_source": {
  "base_url": "https://core.example.invalid/api",
  "credential_ref": "secret-ref:relayhall/board-ingest",
  "secret_files": {"secret-ref:relayhall/board-ingest": "/var/lib/relaybrain/secrets/board-ingest"},
  "projects": [
    {"id": "00000000-0000-4000-8000-000000000001", "name": "Example",
     "compartment": "00000000-0000-4000-8000-000000000001"}
  ],
  "shared_visibilities": ["default"],
  "kinds": ["relayhall-report", "relayhall-task"],
  "state_file": "/var/lib/relaybrain/relayhall-ingest-state.json",
  "poll_seconds": 60,
  "batch": 10,
  "resync_seconds": 21600
}
```

Use a separate connector with read scopes for the configured object types. Its credential file is read on each request.
Use verifying HTTPS. Plain HTTP is permitted on loopback or to an explicitly named host on the deployment's private
network. Keep the watermark file in a writable directory unique to this source. Its replacement is atomic and
re-reading an unchanged marker derives the same job ID. The interval for Board polls is 5 to 86,400 seconds. Each
pass claims at most 100 jobs and defaults to 10. The required full resync interval is 600 to 604,800 seconds.
A resync re-enqueues listed items and previously published live references that disappeared from the listing. Each
reference is read again before publication or deletion. A 404 confirms absence. A failed request leaves the retry
path in control. An unchanged publication retains its version.

### Required Core authorization contract

Current Core releases lack this contract. Keep the source unconfigured until a Core release provides and qualifies both
the publication decision and current release authorization. A reachability check or successful connector read alone
does not establish eligibility.

- The authenticated source checks `GET /board-publication/contract` before each pass. A participating Core answers
  `{"protocolVersion":1,"audience":"project","releaseAuthorization":"current"}`. Missing, refused or different
  versions stop the Board pass before polling or publishing.
- On a successful `GET /tasks/:id` or `GET /reports/:id`, Core adds the server-owned property
  `"boardPublication":{"protocolVersion":1,"audience":"project","projectId":"<canonical project UUID>"}`
  inside the item only when the exported fields may be read by all principals authorized solely through that
  project's inherited read grant. Core evaluates the effective Task and Phase restrictions and associated Report
  rules, including live Task links. The Report must also carry the shared `default` visibility and match its own
  `project_id`. RelayBrain checks the proof against the operator's explicit same-project compartment mapping.
  Missing or invalid proof withdraws a previously published item.
- Core may advertise the contract only with a current per-caller read gate on every downstream release of a
  mirrored Board item, including search, fetch and metadata previews. Every role and relevant relation is checked
  live. During Core authorization failure or uncertainty the item is withheld. Periodic tombstones converge stored
  data after change or deletion. They are not the authority for live access. An environment with direct readers must
  enforce the same release rule or keep Board ingestion disabled.

### Optional processing statistics

Set the top-level `"processing_status": true` on a PostgreSQL ingest daemon with local CAS to enable sampling.
Existing configurations and one-shot jobs start no status worker. The optional worker uses the same existing
ingest login through a separate read-only connection. It reads queue counts and writes an atomic aggregate
snapshot at most once per five seconds. The inventory query runs at most once per thirty seconds, including
during sustained ingestion. Queries have a short statement timeout. A slow or unavailable sampler does not
hold the ingestion connection. S3-only installations do not start the worker.

The file lives beside the CAS root and is bound to one deployment. The queue excludes jobs without a
deployment-qualified kind. Notes throughput comes from the local reconciliation pass. The inventory result
contains at most six category rows and one total row. It counts current live heads and active projections
and counts a document and its derived records as one logical item. Old sidecar schemas and invalid data
yield an unavailable processing result while other statistics remain usable.

The v3 estate door returns the aggregate snapshot only for `processing: true`. It accepts the optional
`processing_board_items: true` from draft callers for compatibility. The estate service credential is shared
with the installer, so the response always has an empty `items` array and `itemsTruncated: false`. The snapshot
file never retains object identities. Logical Board totals come from the Board itself.


## One content directory (owner ruling E584): the deployment preflight

Three processes act on the files of the CAS root: the pipeline and its worker (`CasWriter`, and the vector blobs of new
documents through `reembedding.CasBlobs`), the re-embedding catch-up (`Reembedding`, whose blob store must be the
pipeline's CAS root) and the erasure clean-up (`erasure.Eraser`, which removes an erased reference's files and vector
blobs from the directory it is given). Each is given its directory when it starts, and nothing in the code binds the
three: if they differ, the erasure clean-up removes nothing the other two wrote. So the deployment starts none of them
unless `deployment/content-store/preflight_content_dir.py` passes for the three directories it gives them:

    python3 -I deployment/content-store/preflight_content_dir.py --pipeline DIR --catch-up DIR --erasure DIR [-- COMMAND ...]

Every path must name an existing directory and all three must resolve (`os.path.realpath`: symbolic links and `..`
resolved) to the same one; a symbolic link to another directory, a missing path or a file fails. Exit 0 only on a pass;
with `-- COMMAND` the command is started (exec) only on a pass. The units that start the three (N6) run it before each
start: as `ExecStartPre=` (a non-zero exit refuses the start) or as the wrapper in front of the start command. The paths
are the ones each process is given, as seen where the check runs (the host paths of the binds, for containers).

## Proof

- `tests/test_ingest_text.py` (pure): parser refusals by name; chunker invariants against the bytes over 150 generated
  documents and written ones (the shape chunks.stage validates, determinism, every non-blank byte covered, MAX).
- `tests/test_connectors_relayhall.py` (a recorded-shape core stub on loopback): transport rules, mapping and fail-closed
  rules, keyset paging across 130 rows at one instant, the overlap window, the Tasks sweep, single reads, the change ids.
- `tests/test_ingest_live.py` (real PostgreSQL 16 + pgvector, the operator's build, every login its own): one transaction
  per stage set; replay; new versions; tombstone and restore; a keyword-only install; withheld Compartments; refused
  payloads; the writer's rights; the CAS writer under the erasure lock; P1 at the entry point (a generation created, and
  one flipped, after the plan); S2 crash/replay (a crash inside the write leaves nothing, the retry publishes once; a
  taken-over lease writes nothing); S2 100 duplicates (one job; 100 concurrent publications are one); S2 erasure (no
  keyword row, no CAS file, no raw page holding the words; refused while open and for good after); the driver end to end.
- `tests/test_relayhall_board_ingest.py` (no database): the `relayhall_source` block (defaults, every refusal, the
  credential never in a repr or refusal), the required live publication contract, explicit project and privacy checks,
  resync by re-fetch, pass cadence, a source refusal logged by class, and lost-connection propagation.
- `scripts/ingest_mutation_proof.py`: every guard above removed in turn (Python mutants on the source, SQL mutants of
  0018's functions applied to the disposable database), each red on its named tests.
- `tests/test_preflight_content_dir.py`: the content directory preflight on real directories: the same directory under
  any spelling passes; each of the three diverging is refused by name (negative controls), and so are a symbolic link to
  another directory, a missing path and a file; a refused check starts no command.

## Not in this slice

- The installer wiring: `relaybrain install` writes no `relayhall_source` block, network membership or credential
  bind yet; an operator adds them (above). The process unit and its `Resources.required` entry (N6), and DEV activation.
- The CAS layout switch to MM-2's sharded paths (DD-1). Orphaned files are handled here: a process killed inside its
  write transaction, or a COMMIT that fails, leaves the original as a CAS file with no `rb_content.objects` row, which
  no erasure plan can name. The ingest worker's cycle starts with `CasWriter.scrub`, which removes such files (and stray
  temporary files older than a day) under the per-digest lock once they are older than any write transaction (300 s;
  a held lock is a write in flight and is skipped). Committed files are checked in batches first, so they never use up
  the per-call bound, and the root is listed before the scrub's transaction opens. Vector blobs are stored IN the CAS
  root through `reembedding.CasBlobs` (both `Pipeline` and the catch-up `Reembedding` refuse any other store): the erasure
  executor removes a plan's vector blob digests there, the scrub covers them, the vector-blob write takes the same
  per-digest lock to its COMMIT, and a failed write discards the blobs it created.
- Core publication and current release authorization for the versioned Board contract, plus environment qualification.
- Ranking across the per-head and per-chunk keyword legs (section 12, search sorting).
