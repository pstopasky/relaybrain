"""The built-in RelayHall sources of the default store: Reports and Tasks (default store N5; design section 8.2, R-k).

Pull only: the connector reads RelayHall's REST API with its own read credential (`reports:read`, `tasks:read`; never
another principal's) and maps each item to a publication.Document or a publication.Tombstone. It reuses the mapping and
polling rules of the Knowledge Fabric's Reports connector (KF-B3) and Tasks connector (MM-7: "KF-B3 pattern over
GET /tasks with a separate tasks:read credential, paginated with explicit limit <= 100"):

- polling: Reports by keyset over (updated_at, id) from the watermark minus an overlap window, each page restarting at
  the last row's instant with the offset of rows already seen at that instant; include_archived and include_deleted,
  so archive and soft delete arrive as changes. Tasks have no updated_since: a sweep pages GET /tasks with limit <= 100
  (includeArchived=true) and yields the tasks whose `updated` is past the watermark minus the overlap. Every request is
  paced (PAUSE, 240 a minute at 0.25 s, under the core's 300 per 60 s);
- fail closed: an item reaches the store only when its visibility is in the shared allowlist (Reports; Tasks carry
  none), its project maps to a Compartment in the operator's project map, and no string anywhere in the row carries a
  private-scope marker or the connector's own credential. Otherwise it maps to a Tombstone ('withdrawn'), so content
  that was shared and then withdrawn leaves search; an item never seen is a no-op tombstone;
- state: archived -> Tombstone('archived'); a soft-deleted Report -> Tombstone('deleted'); 404 on a single read ->
  Tombstone('absent') (a hard delete only shows as absence, so absence is always confirmed by a single read);
- provenance: the document text is the item rendered as markdown (title, server-side metadata, body); categories
  `relayhall:report` and `relayhall:task`; refs `relayhall/report/<id>` and `relayhall/task/<id>`.

Transport: https, or plain http only to a loopback address (a core on the same host); no redirect is followed; the
credential is a `secret-ref:` resolved at call time and never appears in an exception, a log line or a document.
"""
import datetime
import ipaddress
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from ..foundation.postgres.publication import Document, Tombstone

PAGE_LIMIT = 100
PAUSE = 0.25
OVERLAP_SECONDS = 900
BODY_MAX = 4 * 1024 * 1024
REPORT_KIND, TASK_KIND = 'relayhall-report', 'relayhall-task'
CATEGORIES = {REPORT_KIND: 'relayhall:report', TASK_KIND: 'relayhall:task'}
REF_PREFIX = {REPORT_KIND: 'relayhall/report/', TASK_KIND: 'relayhall/task/'}
SHARED_VISIBILITIES = ('default',)
LOOPBACK_NAMES = ('localhost',)
PUBLICATION_CONTRACT_PATH = '/board-publication/contract'
PUBLICATION_CONTRACT = {'protocolVersion': 1, 'audience': 'project', 'releaseAuthorization': 'current'}


class ConnectorError(Exception):
    """A request failed; `reason` is a fixed word (never the server's text, never the credential)."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ConnectorError('redirect')


def _loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip('[]')).is_loopback
    except ValueError:
        return False


def check_base(base_url: object, plain_http_hosts=()) -> str:
    """The API base: https, or http to a loopback host or to a host the operator named in `plain_http_hosts` (a
    container-private name such as the core's compose service, reachable only on the deployment's own network); no
    query, fragment or credentials in it."""
    if not isinstance(base_url, str) or len(base_url) > 512 or any(c.isspace() or ord(c) < 32 for c in base_url):
        raise ConnectorError('base url')
    try:
        parts = urllib.parse.urlsplit(base_url)
        host, port = parts.hostname, parts.port
    except ValueError:
        raise ConnectorError('base url') from None
    if (parts.scheme not in ('https', 'http') or not host or port == 0 or parts.query or parts.fragment
            or parts.username is not None or parts.password is not None):
        raise ConnectorError('base url')
    allowed = {h.lower() for h in plain_http_hosts if isinstance(h, str) and h}
    if parts.scheme == 'http' and not _loopback(host) and host.lower() not in allowed:
        raise ConnectorError('plain http only to a loopback or operator-named host')
    return base_url.rstrip('/')


class RelayHallClient:
    """GET-only JSON client of the core API under the connector's own credential."""

    def __init__(self, base_url: str, *, credential_ref: str, resolve_secret: Callable[[str], str], context=None,
                 timeout: float = 10.0, pause: float = PAUSE, sleep=time.sleep, clock=time.monotonic,
                 plain_http_hosts=()):
        self.base = check_base(base_url, plain_http_hosts)
        if not isinstance(credential_ref, str) or not credential_ref.startswith('secret-ref:'):
            raise ConnectorError('credential reference')
        self.credential_ref = credential_ref
        self.resolve_secret = resolve_secret
        if self.base.startswith('https:'):
            context = context or ssl.create_default_context()
            if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
                raise ConnectorError('a verifying TLS context is required')
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=context),
        )
        self.timeout = timeout
        self.pause = pause
        self.sleep = sleep
        self.clock = clock
        self._last = None
        self.requests = 0

    def credential(self) -> str:
        try:
            token = self.resolve_secret(self.credential_ref)
        except Exception:
            token = None            # nothing of the resolver's failure is kept: it may quote the secret
        if not isinstance(token, str) or not token or any(c.isspace() for c in token):
            raise ConnectorError('credential unavailable')
        return token

    def get(self, path: str, params: dict | None = None):
        """(status, decoded JSON or None). 200 and 404 are answers; anything else is ConnectorError."""
        if not path.startswith('/') or '..' in path:
            raise ConnectorError('path')
        query = ('?' + urllib.parse.urlencode(params)) if params else ''
        if self._last is not None and self.pause:
            wait = self.pause - (self.clock() - self._last)
            if wait > 0:
                self.sleep(wait)
        request = urllib.request.Request(self.base + path + query, method='GET',
                                         headers={'Authorization': 'Bearer ' + self.credential(), 'Accept': 'application/json'})
        self.requests += 1
        try:
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    status, payload = response.status, response.read(BODY_MAX + 1)
            except urllib.error.HTTPError as error:
                status, payload = error.code, b''
                error.close()
        except ConnectorError:
            raise
        except Exception:
            raise ConnectorError('transport') from None
        finally:
            self._last = self.clock()
        if status == 404:
            return 404, None
        if status != 200:
            raise ConnectorError('status %d' % status if 100 <= status <= 599 else 'status')
        if len(payload) > BODY_MAX:
            raise ConnectorError('response too large')
        try:
            return 200, json.loads(payload.decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            raise ConnectorError('response not JSON') from None


# ---- the operator's project map and the fail-closed policy ------------------------------------------------------------

@dataclass(frozen=True)
class Project:
    id: str
    name: str
    compartment: str          # the stable_id of the deployment's project Compartment


class ProjectMap:
    """RelayHall project (id, and name for Tasks, which carry only the name) -> the project Compartment's stable_id."""

    def __init__(self, projects):
        self.by_id, self.by_name = {}, {}
        for item in projects:
            if type(item) is not Project or not all(isinstance(v, str) and 0 < len(v) <= 256 for v in
                                                    (item.id, item.name, item.compartment)):
                raise ValueError('project map entry')
            if item.id in self.by_id or item.name in self.by_name:
                raise ValueError('project map: duplicate id or name')
            self.by_id[item.id], self.by_name[item.name] = item, item

    @classmethod
    def from_config(cls, rows):
        if not isinstance(rows, list):
            raise ValueError('project map shape')
        return cls([Project(r.get('id'), r.get('name'), r.get('compartment')) if isinstance(r, dict) else None for r in rows])


@dataclass(frozen=True)
class Policy:
    shared_visibilities: tuple = SHARED_VISIBILITIES
    private_markers: tuple = ()


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _carries_marker(row, markers, credential) -> bool:
    needles = [m.lower() for m in markers if isinstance(m, str) and m] + ([credential] if credential else [])
    for text in _strings(row):
        low = text.lower()
        for needle in needles:
            if (needle == credential and needle in text) or (needle != credential and needle in low):
                return True
    return False


def _id(value) -> str:
    try:
        return str(uuid.UUID(str(value)))
    except ValueError:
        raise ConnectorError('item id') from None


def _line(label, value) -> str:
    return '%s: %s\n' % (label, str(value).replace('\n', ' ')) if value not in (None, '', []) else ''


def render_report(row: dict) -> str:
    text = '# %s\n\n' % str(row.get('title') or '').replace('\n', ' ')
    text += _line('Project', row.get('project_name')) + _line('Author', row.get('author_actor_name')) + \
        _line('Tags', ', '.join(str(t) for t in row.get('tags') or [])) + _line('Created', row.get('created_at')) + \
        _line('Updated', row.get('updated_at'))
    if row.get('summary'):
        text += '\n## Summary\n\n%s\n' % row['summary']
    text += '\n%s\n' % (row.get('content') or '')
    return text


def render_task(row: dict) -> str:
    text = '# %s\n\n' % str(row.get('title') or '').replace('\n', ' ')
    text += _line('Project', row.get('project')) + _line('Status', row.get('status')) + _line('Priority', row.get('priority')) + \
        _line('Tags', ', '.join(str(t) for t in row.get('tags') or [])) + _line('Created', row.get('created')) + \
        _line('Updated', row.get('updated'))
    if row.get('description'):
        text += '\n%s\n' % row['description']
    subtasks = [s for s in row.get('subtasks') or [] if isinstance(s, dict)]
    if subtasks:
        text += '\n## Subtasks\n\n'
        for s in subtasks:
            mark = 'x' if s.get('status') == 'completed' or s.get('completed') is True else ' '
            text += '- [%s] %s (%s)\n' % (mark, str(s.get('text') or '').replace('\n', ' '), s.get('status') or 'empty')
    # The core calls these `definitionOfDone` since the Task contract renamed them; older cores send `successCriteria`.
    raw = row.get('successCriteria') or row.get('definitionOfDone') or []
    criteria = [raw] if isinstance(raw, str) else [c for c in raw if isinstance(c, str)] if isinstance(raw, list) else []
    if criteria:
        text += '\n## Success criteria\n\n' + ''.join('- %s\n' % c.replace('\n', ' ') for c in criteria)
    return text


def report_item(row: dict, projects: ProjectMap, policy: Policy, credential: str | None = None):
    """A Report row -> Document, or Tombstone (archived, deleted, withdrawn)."""
    ref = REF_PREFIX[REPORT_KIND] + _id(row.get('id'))
    if row.get('deleted_at'):
        return Tombstone(ref, 'deleted')
    if row.get('status') == 'archived':
        return Tombstone(ref, 'archived')
    project = projects.by_id.get(str(row.get('project_id') or ''))
    if row.get('visibility', 'default') not in policy.shared_visibilities or project is None or \
            _carries_marker(row, policy.private_markers, credential):
        return Tombstone(ref, 'withdrawn')
    title = str(row.get('title') or '').strip()[:1024] or ref
    return Document(ref, project.compartment, title, CATEGORIES[REPORT_KIND], 'text/markdown',
                    render_report(row).encode('utf-8'))


def task_item(row: dict, projects: ProjectMap, policy: Policy, credential: str | None = None):
    """A Task row -> Document, or Tombstone (archived, withdrawn)."""
    ref = REF_PREFIX[TASK_KIND] + _id(row.get('id'))
    if row.get('status') == 'archived':
        return Tombstone(ref, 'archived')
    project = projects.by_name.get(str(row.get('project') or ''))
    if project is None or _carries_marker(row, policy.private_markers, credential):
        return Tombstone(ref, 'withdrawn')
    title = str(row.get('title') or '').strip()[:1024] or ref
    return Document(ref, project.compartment, title, CATEGORIES[TASK_KIND], 'text/markdown', render_task(row).encode('utf-8'))


# ---- the source: changes (to enqueue) and fetch (to publish) ----------------------------------------------------------

@dataclass(frozen=True)
class Change:
    kind: str
    id: str
    marker: str             # the upstream updated timestamp: one change per (kind, id, marker)

    @property
    def effect_kind(self) -> str:
        return self.kind + '/' + self.id


def _instant(value) -> datetime.datetime:
    if not isinstance(value, str):
        raise ConnectorError('timestamp')
    try:
        parsed = datetime.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ConnectorError('timestamp') from None
    if parsed.tzinfo is None:
        raise ConnectorError('timestamp')
    return parsed.astimezone(datetime.timezone.utc)


def _iso(instant: datetime.datetime) -> str:
    return instant.astimezone(datetime.timezone.utc).isoformat().replace('+00:00', 'Z')


class RelayHallSource:
    """Reports and Tasks of one core, under one credential, mapped through one project map."""

    def __init__(self, client: RelayHallClient, projects: ProjectMap, policy: Policy = Policy(), *,
                 kinds=(REPORT_KIND, TASK_KIND), overlap_seconds: int = OVERLAP_SECONDS, max_pages: int = 1000,
                 require_publication: bool = False):
        self.client, self.projects, self.policy = client, projects, policy
        if not set(kinds) <= {REPORT_KIND, TASK_KIND} or not kinds:
            raise ValueError('kinds')
        self.kinds = tuple(kinds)
        self.overlap = datetime.timedelta(seconds=overlap_seconds)
        self.max_pages = max_pages
        self.require_publication = require_publication

    def check_publication_contract(self) -> None:
        if not self.require_publication:
            return
        status, body = self.client.get(PUBLICATION_CONTRACT_PATH)
        if status != 200 or not isinstance(body, dict) or type(body.get("protocolVersion")) is not int or \
                body != PUBLICATION_CONTRACT:
            raise ConnectorError('board publication contract unavailable')

    def _publication_project(self, row, kind):
        """The Core's project-audience decision is separate from the connector's right to fetch the item."""
        if not self.require_publication:
            return self.projects
        proof = row.get("boardPublication")
        if not isinstance(proof, dict) or set(proof) != {"protocolVersion", "audience", "projectId"} or \
                type(proof["protocolVersion"]) is not int or proof["protocolVersion"] != 1 or proof["audience"] != "project":
            return ProjectMap([])
        project_id = proof["projectId"]
        if not isinstance(project_id, str):
            return ProjectMap([])
        project = self.projects.by_id.get(project_id)
        if project is None or project.id != project.compartment:
            return ProjectMap([])
        if kind == REPORT_KIND and row.get("project_id") != project_id:
            return ProjectMap([])
        return ProjectMap([project])

    def _rows(self, payload, key):
        if not isinstance(payload, dict) or not isinstance(payload.get(key), list):
            raise ConnectorError('response shape')
        return [r for r in payload[key] if isinstance(r, dict)]

    def report_changes(self, watermark: str | None):
        """(changes, new watermark) of Reports updated at or after watermark - overlap, by keyset over (updated_at, id)."""
        since = None if watermark is None else _instant(watermark) - self.overlap
        changes, newest = [], None
        instant, offset = since, 0
        for _ in range(self.max_pages):
            params = {'limit': PAGE_LIMIT, 'offset': offset, 'sort': 'updated_at', 'order': 'asc',
                      'include_archived': 'true', 'include_deleted': 'true'}
            if instant is not None:
                params['updated_since'] = _iso(instant)
            status, payload = self.client.get('/reports', params)
            if status != 200:
                raise ConnectorError('reports listing')
            rows = self._rows(payload, 'reports')
            for row in rows:
                changes.append(Change(REPORT_KIND, _id(row.get('id')), str(row.get('updated_at'))))
                at = _instant(row.get('updated_at'))
                newest = at if newest is None or at > newest else newest
            if not rows or (len(rows) < PAGE_LIMIT and not payload.get('hasMore')):
                break
            last = _instant(rows[-1].get('updated_at'))
            same = sum(1 for r in rows if _instant(r.get('updated_at')) == last)
            offset = (offset + same) if instant == last else same
            instant = last
        else:
            raise ConnectorError('too many pages')
        unique = list(dict.fromkeys(changes))
        return unique, (_iso(newest) if newest is not None else watermark)

    def task_changes(self, watermark: str | None):
        """(changes, new watermark) of Tasks updated at or after watermark - overlap, by a paged sweep (no updated_since)."""
        since = None if watermark is None else _instant(watermark) - self.overlap
        changes, newest, offset = [], None, 0
        for _ in range(self.max_pages):
            status, payload = self.client.get('/tasks', {'limit': PAGE_LIMIT, 'offset': offset, 'includeArchived': 'true'})
            if status != 200:
                raise ConnectorError('tasks listing')
            rows = self._rows(payload, 'tasks')
            for row in rows:
                at = _instant(row.get('updated'))
                if since is None or at >= since:
                    changes.append(Change(TASK_KIND, _id(row.get('id')), str(row.get('updated'))))
                newest = at if newest is None or at > newest else newest
            if len(rows) < PAGE_LIMIT:
                break
            offset += len(rows)
        else:
            raise ConnectorError('too many pages')
        # The core gives the Tasks listing no sort order to page by, so the changes are ordered here, explicitly and
        # stably: by the upstream instant, then the id (one change per (kind, id, marker), duplicates dropped).
        ordered = sorted(dict.fromkeys(changes), key=lambda c: (_instant(c.marker), c.id))
        return ordered, (_iso(newest) if newest is not None else watermark)

    def changes(self, state: dict):
        """(changes, new state) for every configured kind; state stores the watermarks."""
        state = dict(state or {})
        out = []
        for kind in self.kinds:
            found, mark = (self.report_changes if kind == REPORT_KIND else self.task_changes)(state.get(kind))
            out.extend(found)
            state[kind] = mark
        return out, state

    def fetch(self, effect_kind: str):
        """The item behind a job's effect_kind, read now: Document or Tombstone (404 is absence)."""
        kind, _, item = effect_kind.partition('/')
        if kind not in self.kinds:
            raise ConnectorError('effect kind')
        item = _id(item)
        credential = self.client.credential()
        if kind == REPORT_KIND:
            status, payload = self.client.get('/reports/' + item)
            if status == 404:
                return Tombstone(REF_PREFIX[kind] + item, 'absent')
            row = payload.get('report') if isinstance(payload, dict) else None
            if not isinstance(row, dict) or _id(row.get('id')) != item:
                raise ConnectorError('response shape')
            projects = self._publication_project(row, kind)
            if self.require_publication and row.get("visibility") not in SHARED_VISIBILITIES:
                projects = ProjectMap([])
            return report_item(row, projects, self.policy, credential)
        status, payload = self.client.get('/tasks/' + item)
        if status == 404:
            return Tombstone(REF_PREFIX[kind] + item, 'absent')
        row = payload.get('task') if isinstance(payload, dict) and isinstance(payload.get('task'), dict) else payload
        if not isinstance(row, dict) or _id(row.get('id')) != item:
            raise ConnectorError('response shape')
        return task_item(row, self._publication_project(row, kind), self.policy, credential)
