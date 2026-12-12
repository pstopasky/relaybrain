"""KV-V2 statistics door (`POST /knowledge/stats`) over VaultNotes, KnowledgeFabricDriver and native PG digestion."""
import contextlib
import datetime
import json
import math
import re
import time
import uuid

from .control import AuditUnavailable, Denied, StoreUnavailable
from .drivers import fabric
from .drivers import vault_notes as vn
from .foundation.postgres import owner_only
from .security import admits, filter_normalize

AUDIENCES = ("estate", "own")
ESTATE_KEYS = {"protocol_version", "audience"}
OWN_KEYS = {"protocol_version", "audience", "assertion", "filter"}
ESTATE_KEYS_V2 = ESTATE_KEYS | {"stats_version"}
OWN_KEYS_V2 = OWN_KEYS | {"stats_version"}
ESTATE_KEYS_V3_OPT = ESTATE_KEYS_V2 | {"growth", "processing", "processing_board_items"}
OWN_KEYS_V3_OPT = OWN_KEYS_V2 | {"growth"}
_GROWTH_KEYS = frozenset({"granularity", "windowDays", "compartment", "noteType", "author"})
MAX_RESPONSE_BYTES = 262_144
_SAFE_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$")
_VECTOR_TIERS = ("kf_shared", "kf_public", "kf_groups", "kf_projects", "kf_sources", "users_total")
_OWN_TIERS = ("shared", "public", "groups", "projects", "personal", "sources")
_TIER_BY_CATEGORY = {
    "kf:shared": "shared",
    "kf:public": "public",
    "kf:group": "groups",
    "kf:project": "projects",
    "kf:private": "personal",
    "kf:source": "sources",
}
_ESTATE_FORBIDDEN_OWN_KEYS = frozenset({
    "broker", "vaultNotes", "vectors", "retrievalEval", "storage", "sync",
    "gitSnapshot", "backup", "restoreTest", "privacyCanary", "pipelines",
    "vaultHealth", "notesOverTime",
})
_UNAVAILABLE_DIGESTION = {"available": False}


class StatsContract(Exception):
    """Raised fail-closed whenever any stats payload violates schema bounds or threatens path/filename disclosure."""


def _assert_safe_string(text):
    if "/" in text or "\\" in text or ".md" in text.casefold():
        raise StatsContract()
    return text


def _check_safe_output(obj, *, is_own=False):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise StatsContract()
            _assert_safe_string(k)
            if is_own and k in _ESTATE_FORBIDDEN_OWN_KEYS:
                raise StatsContract()
            _check_safe_output(v, is_own=is_own)
    elif isinstance(obj, list):
        for item in obj:
            _check_safe_output(item, is_own=is_own)
    elif isinstance(obj, str):
        _assert_safe_string(obj)
    elif obj is None or type(obj) in (bool, int, float):
        if type(obj) is float and not math.isfinite(obj):
            raise StatsContract()
    else:
        raise StatsContract()


def _safe_slug(name):
    if not isinstance(name, str):
        raise StatsContract()
    _assert_safe_string(name)
    if not _SAFE_SLUG.fullmatch(name):
        raise StatsContract()
    return name


def _opt_int(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    return None


def _opt_num(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    if type(val) is float and math.isfinite(val) and 0.0 <= val <= 1e15:
        return round(val, 3)
    return None


def _opt_float(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) in (int, float) and math.isfinite(val) and 0.0 <= float(val) <= 1e15:
        return round(float(val), 6)
    return None


def _opt_bool(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is bool:
        return val
    if type(val) is int and val in (0, 1):
        return bool(val)
    if type(val) is float and math.isfinite(val) and val in (0.0, 1.0):
        return bool(int(val))
    return None


def _safe_iso(val):
    if val is None:
        return None
    if not isinstance(val, str):
        return None
    _assert_safe_string(val)
    return val if (_ISO_RE.fullmatch(val) or _DATE_RE.fullmatch(val)) else None


def _iso_epoch(epoch):
    if not isinstance(epoch, (int, float)) or isinstance(epoch, bool) or not math.isfinite(epoch) or epoch < 0:
        return None
    return datetime.datetime.fromtimestamp(float(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sum_int_or_dict(val):
    if isinstance(val, str):
        _assert_safe_string(val)
        return None
    if type(val) is int and 0 <= val <= 10**15:
        return val
    if isinstance(val, dict):
        total = 0
        for k, v in val.items():
            if isinstance(k, str):
                _assert_safe_string(k)
            n = _opt_int(v)
            if n is not None:
                total += n
        return total
    return None


def _shape_pipelines(ingestion):
    if not isinstance(ingestion, dict):
        return []
    out = []
    for item in fabric.stats_pipelines(ingestion):
        pid = _safe_slug(item["id"])
        label = item["label"]
        if not isinstance(label, str) or not 1 <= len(label) <= 128:
            raise StatsContract()
        _assert_safe_string(label)
        status = item.get("status", "unknown")
        if status not in ("ok", "error", "unknown"):
            raise StatsContract()
        out.append({
            "id": pid,
            "label": label,
            "ageSeconds": _opt_num(item.get("ageSeconds")),
            "lastRunAt": _safe_iso(item.get("lastRunAt")),
            "items": _opt_int(item.get("items")),
            "status": status,
        })
    return out


def _shape_broker_stats(raw):
    if not isinstance(raw, dict):
        raise StatsContract()

    notes = raw.get("notes") if isinstance(raw.get("notes"), dict) else {}
    by_source_raw = notes.get("by_source") if isinstance(notes.get("by_source"), dict) else {}
    by_source = {}
    for k, v in by_source_raw.items():
        by_source[_safe_slug(k)] = _opt_int(v)
    vault_notes = {
        "total": _opt_int(notes.get("total")),
        "bySource": by_source,
        "byTier": {
            "shared": _opt_int(notes.get("shared")),
            "public": _opt_int(notes.get("public")),
            "groups": _opt_int(notes.get("groups")),
            "projects": _opt_int(notes.get("projects")),
            "personal": _opt_int(notes.get("users_total")),
        },
    }

    vec = raw.get("vectors") if isinstance(raw.get("vectors"), dict) else {}
    vec_tiers_raw = vec.get("by_tier") if isinstance(vec.get("by_tier"), dict) else {}
    vec_tiers = {}
    for tier in _VECTOR_TIERS:
        entry = vec_tiers_raw.get(tier) if isinstance(vec_tiers_raw.get(tier), dict) else {}
        vec_tiers[tier] = {
            "notes": _opt_int(entry.get("notes")),
            "chunks": _opt_int(entry.get("chunks")),
            "livePoints": _opt_int(entry.get("live_points")),
        }
    live_raw = vec.get("live")
    live_points = None
    if isinstance(live_raw, dict) and "error" not in live_raw:
        collections = live_raw.get("collections")
        if isinstance(collections, list):
            pts = [_opt_int(col.get("points_count")) for col in collections if isinstance(col, dict)]
            non_null = [p for p in pts if p is not None]
            if non_null:
                live_points = sum(non_null)
        elif "live_points" in live_raw:
            live_points = _opt_int(live_raw.get("live_points"))
    vectors = {
        "ledgerNotes": _sum_int_or_dict(vec.get("ledger_notes")),
        "ledgerChunks": _sum_int_or_dict(vec.get("ledger_chunks")),
        "livePoints": live_points,
        "byTier": vec_tiers,
    }

    ev = raw.get("retrieval_eval")
    retrieval_eval = None
    if isinstance(ev, dict):
        hybrid = ev.get("hybrid") if isinstance(ev.get("hybrid"), dict) else {}
        eval_at = ev.get("evaluated_at")
        if isinstance(eval_at, str):
            _assert_safe_string(eval_at)
        eval_date = eval_at[:10] if isinstance(eval_at, str) and _DATE_RE.fullmatch(eval_at[:10]) else None
        retrieval_eval = {
            "hybridMrr": _opt_float(hybrid.get("mrr")),
            "recallAt5": _opt_float(hybrid.get("recall_at_5")),
            "evalDate": eval_date,
        }

    st = raw.get("storage") if isinstance(raw.get("storage"), dict) else {}
    total_b = _opt_int(st.get("fs_total_bytes"))
    free_b = _opt_int(st.get("fs_free_bytes"))
    used_b = (total_b - free_b) if (total_b is not None and free_b is not None and total_b >= free_b) else None
    used_pct = round((used_b / total_b) * 100, 1) if (used_b is not None and total_b > 0) else None
    storage = {"usedBytes": used_b, "totalBytes": total_b, "usedPercent": used_pct}

    sy = raw.get("sync") if isinstance(raw.get("sync"), dict) else {}
    couch_up = _opt_bool(sy.get("couchdb_up"))
    daemon_up = _opt_bool(sy.get("daemon_up"))
    sync_vault_size = _opt_int(sy.get("couchdb_vault_size_bytes"))
    sync_ok = (couch_up and daemon_up) if (couch_up is not None and daemon_up is not None) else None
    sync = (
        None
        if sync_ok is None
        else {
            "ok": sync_ok,
            "couchdbUp": couch_up,
            "daemonUp": daemon_up,
            "couchdbVaultSizeBytes": sync_vault_size,
        }
    )

    gs = raw.get("git_snapshot") if isinstance(raw.get("git_snapshot"), dict) else {}
    local_ok, gitea_ok = _opt_bool(gs.get("local_bare_ok")), _opt_bool(gs.get("gitea_ok"))
    gs_age, gs_last = _opt_num(gs.get("last_age_s")), _safe_iso(gs.get("last_at"))
    gs_ok = (local_ok and gitea_ok) if (local_ok is not None and gitea_ok is not None) else None
    git_snapshot = None if gs_ok is None else {"ok": gs_ok, "ageSeconds": gs_age, "lastAt": gs_last}

    bk = raw.get("backup") if isinstance(raw.get("backup"), dict) else {}
    bk_ok = _opt_bool(bk.get("success"))
    bk_age, bk_last = _opt_num(bk.get("last_run_age_s")), _safe_iso(bk.get("last_at"))
    backup = None if bk_ok is None else {"ok": bk_ok, "ageSeconds": bk_age, "lastAt": bk_last}

    rt = raw.get("restore_test") if isinstance(raw.get("restore_test"), dict) else {}
    rt_ok = _opt_bool(rt.get("success"))
    rt_age, rt_last = _opt_num(rt.get("last_run_age_s")), _safe_iso(rt.get("last_at"))
    restore_test = None if rt_ok is None else {"ok": rt_ok, "ageSeconds": rt_age, "lastAt": rt_last}

    pc = raw.get("privacy_canary") if isinstance(raw.get("privacy_canary"), dict) else {}
    s_leaks, r_leaks = _opt_int(pc.get("shared_leaks")), _opt_int(pc.get("rag_shared_leaks"))
    canary_age, canary_last = _opt_num(pc.get("last_run_age_s")), _safe_iso(pc.get("last_at"))
    canary_clean = (s_leaks == 0 and r_leaks == 0) if (s_leaks is not None and r_leaks is not None) else None
    privacy_canary = (
        None
        if canary_clean is None
        else {"clean": canary_clean, "ageSeconds": canary_age, "lastAt": canary_last}
    )

    vh = raw.get("vault_health") if isinstance(raw.get("vault_health"), dict) else {}
    vault_health = {
        "brokenLinks": _opt_int(vh.get("broken_links")),
        "missingFrontmatter": _opt_int(vh.get("missing_frontmatter")),
        "staleNotes": _opt_int(vh.get("stale_notes")),
        "duplicates": _opt_int(vh.get("duplicates")),
        "notesScanned": _opt_int(vh.get("notes_total")),
        "orphans": _opt_int(vh.get("orphans")),
        "wikilinkEdges": _opt_int(vh.get("edges")),
    }

    series_raw = raw.get("notes_over_time") if isinstance(raw.get("notes_over_time"), list) else []
    notes_over_time = []
    for entry in series_raw[-90:]:
        if not isinstance(entry, dict):
            continue
        date_val = entry.get("date")
        if not isinstance(date_val, str):
            continue
        _assert_safe_string(date_val)
        if not _DATE_RE.fullmatch(date_val):
            raise StatsContract()
        try:
            datetime.date.fromisoformat(date_val)
        except ValueError:
            raise StatsContract() from None
        notes_over_time.append({
            "date": date_val,
            "notes": _opt_int(entry.get("notes")),
            "orphans": _opt_int(entry.get("orphans")),
        })

    return {
        "reachable": True,
        "asOf": _safe_iso(raw.get("generated_at")),
        "vaultNotes": vault_notes,
        "vectors": vectors,
        "retrievalEval": retrieval_eval,
        "storage": storage,
        "sync": sync,
        "gitSnapshot": git_snapshot,
        "backup": backup,
        "restoreTest": restore_test,
        "privacyCanary": privacy_canary,
        "pipelines": _shape_pipelines(raw.get("ingestion")),
        "vaultHealth": vault_health,
        "notesOverTime": notes_over_time,
    }


def _digestion_response(native, *, admitted_targets=None, owner_account=None, include_paused_others=True):
    if native is None or not hasattr(native, "document_digestion_counts"):
        return dict(_UNAVAILABLE_DIGESTION)
    try:
        counts = native.document_digestion_counts(
            admitted_targets=admitted_targets,
            owner_account=owner_account,
            include_paused_others=include_paused_others,
        )
    except Exception:
        return dict(_UNAVAILABLE_DIGESTION)
    if not isinstance(counts, dict):
        return dict(_UNAVAILABLE_DIGESTION)
    return {
        "available": True,
        "working": int(counts.get("working", 0)),
        "digested": int(counts.get("digested", 0)),
        "reviewPaused": int(counts.get("reviewPaused", 0)),
        "failed": int(counts.get("failed", 0)),
    }


def _find_kf_driver(service):
    notes_first = next(
        (d for d in service.drivers if hasattr(d, "fetch_stats") and getattr(d, "notes", None) is not None),
        None,
    )
    if notes_first is not None:
        return notes_first
    return next((d for d in service.drivers if hasattr(d, "fetch_stats")), None)


def _own_readable_vault_stats(notes_driver, scope, f):
    if notes_driver is None or getattr(notes_driver, "notes", None) is None:
        return False, None, None
    vault_notes = notes_driver.notes
    index = vault_notes.keeper.current()
    if index is None or not index.complete:
        return False, None, None
    reader_full = vault_notes.full_reader(scope)
    found, admitted_notes = {}, []
    admitted_count = 0
    mocs = documents = 0
    by_tier = {tier: 0 for tier in _OWN_TIERS}
    with getattr(notes_driver, "lookup_snapshot", contextlib.nullcontext)():
        get_cid, _get_project, has_custom_ic = vault_notes._make_compartment_lookup(scope, reader_full, f)
        if has_custom_ic:
            for idx, entry in enumerate(index.entries):
                if (idx & 255) == 255:
                    time.sleep(0)
                cid = get_cid(entry)
                found[entry.path] = cid
                if cid is None or not entry.ref_ok:
                    continue
                cat = entry.node_cat
                if cat is None:
                    continue
                admitted_notes.append(entry.path)
                if entry.is_curator:
                    mocs += 1
                if entry.node_cat_is_doc:
                    documents += 1
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += 1
            outs_of, ins_of = vault_notes.reader_links(
                index, vault_notes._admitted(index, scope, reader_full, f, found))
            admitted_set = set(admitted_notes)
            edges = orphans = 0
            for idx, p in enumerate(admitted_notes):
                if (idx & 255) == 255:
                    time.sleep(0)
                outs = outs_of(p)
                edges += sum(1 for q in outs if q in admitted_set)
                if not outs and not ins_of(p):
                    orphans += 1
            admitted_count = len(admitted_notes)
        else:
            readable_mask, readable_set, admitted_set, admitted_buckets, visible_buckets, priv_visible = (
                vault_notes._scan_buckets(index, get_cid, None, None, need_sets=index._has_any_fallback)
            )
            for _b_idx, _sample, _cid, cat, bpaths, doc_cnt, cur_cnt, _bcurators in visible_buckets:
                admitted_count += len(bpaths)
                mocs += cur_cnt
                documents += doc_cnt
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += len(bpaths)
            priv_paths = []
            for entry, _cid, cat in priv_visible:
                admitted_count += 1
                priv_paths.append(entry.path)
                if entry.is_curator:
                    mocs += 1
                if entry.node_cat_is_doc:
                    documents += 1
                tier = _TIER_BY_CATEGORY.get(cat)
                if tier is not None:
                    by_tier[tier] += 1
            admitted_set_buckets = set(admitted_buckets)
            edges = sum(
                cnt for (b_u, b_v), cnt in index._unambig_bucket_edges.items()
                if b_u in admitted_set_buckets and b_v in admitted_set_buckets
            )
            orphans, ambig_outs_cache = vault_notes._compute_bucket_orphans(
                index, admitted_buckets, priv_paths, readable_mask, readable_set, collect_ambig_outs=True,
            )
            for _p, outs in ambig_outs_cache.items():
                edges += sum(1 for q in outs if q in admitted_set)
    readable = {
        "notes": admitted_count,
        "mocs": mocs,
        "documents": documents,
        "wikilinkEdges": edges,
        "orphans": orphans,
        "byTier": by_tier,
    }
    return True, _iso_epoch(index.built_at), readable


def _caller_account_and_targets(control, deployment, scope, subject):
    if getattr(control, "is_pg_authority", False) or (hasattr(control, "active_compartments") and not hasattr(control, "connect")):
        account = getattr(scope, "principal_id", None)
        rows = [(cid, kind, stable_id) for cid, kind, stable_id, _lbl in control.active_compartments()]
    else:
        with control.connect() as conn:
            p_row = conn.execute("SELECT principal FROM principals WHERE subject=?", (subject,)).fetchone()
            account = p_row[0] if p_row else None
            if deployment is not None:
                rows = conn.execute(
                    "SELECT id, kind, stable_id FROM compartments WHERE deployment=? AND state='active'",
                    (deployment,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, kind, stable_id FROM compartments WHERE state='active'"
                ).fetchall()
    targets = []
    seen = set()
    for cid, kind, stable_id in rows:
        if not admits(scope, vn._Row(cid, kind == "personal")):
            continue
        pair = (kind, stable_id)
        if pair not in seen:
            seen.add(pair)
            targets.append(pair)
    return account, targets


def _handle_estate(service, governor):
    driver = _find_kf_driver(service)
    if driver is None:
        broker = {"reachable": False}
    else:
        try:
            raw = driver.fetch_stats()
            broker = _shape_broker_stats(raw)
        except (StoreUnavailable, TimeoutError):
            broker = {"reachable": False}
    native = getattr(governor, "doc_store", None) or getattr(governor, "native", None)
    digestion = _digestion_response(native, admitted_targets=None, include_paused_others=True)
    result = {
        "protocol_version": 2,
        "audience": "estate",
        "broker": broker,
        "digestion": digestion,
    }
    _check_safe_output(result, is_own=False)
    body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StatsContract()
    if hasattr(service.guardian, "bind_response"):
        service.guardian.bind_response(body_bytes)
    try:
        service.guardian.audit("get", "allow", "allowed", None, None, [])
    finally:
        if hasattr(service.guardian, "bind_response"):
            service.guardian.bind_response(None)
    return 200, result


def _handle_own(service, governor, r):
    guardian = service.guardian
    a = None
    try:
        if set(r) != OWN_KEYS or not isinstance(r.get("assertion"), str) or not r["assertion"]:
            raise ValueError("request")
        a = guardian.verify(r["assertion"], tool="get")
        f = filter_normalize(r.get("filter"))
        if "categories" in f and not set(f["categories"]) <= service.categories:
            raise ValueError("category")
        scope = guardian.scope(a, "get")
        notes_driver = next((d for d in service.drivers if getattr(d, "notes", None) is not None), None)
        idx_complete, idx_updated_at, readable = _own_readable_vault_stats(notes_driver, scope, f)
        native = getattr(governor, "doc_store", None) or getattr(governor, "native", None)
        if native is None:
            digestion = dict(_UNAVAILABLE_DIGESTION)
        else:
            deployment = getattr(governor, "deployment", getattr(native, "deployment", None))
            account, targets = _caller_account_and_targets(getattr(service, "control", None) or governor.control, deployment, scope, a["sub"])
            if "docs" not in f["kinds"]:
                probe = _digestion_response(native, admitted_targets=[], owner_account=account,
                                            include_paused_others=bool(a.get("adm") is True))
                digestion = (
                    {"available": True, "working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
                    if probe.get("available") else probe
                )
            else:
                digestion = _digestion_response(
                    native,
                    admitted_targets=targets,
                    owner_account=account,
                    include_paused_others=bool(a.get("adm") is True),
                )
        result = {
            "protocol_version": 2,
            "audience": "own",
            "indexComplete": idx_complete,
            "indexUpdatedAt": idx_updated_at,
            "readable": readable,
            "digestion": digestion,
        }
        _check_safe_output(result, is_own=True)
        body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise StatsContract()
        if hasattr(guardian, "bind_response"):
            guardian.bind_response(body_bytes)
        try:
            guardian.audit("get", "allow", "allowed", a, None, [])
        finally:
            if hasattr(guardian, "bind_response"):
                guardian.bind_response(None)
        return 200, result
    except AuditUnavailable:
        raise
    except Denied as error:
        if not error.audited:
            guardian.audit("get", "deny", "content_refused", a)
        return 403, {"error": "refused"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", a)
        return 400, {"error": "invalid_request"}
    except (StatsContract, StoreUnavailable, TimeoutError):
        guardian.audit("get", "deny", "store_unavailable", a)
        return 503, {"error": "unavailable"}



_ESTATE_STATS_CAP_SQL = (
    "SELECT as_of,notes_total,mocs_total,documents_total,links_total,compartments_total,"
    "active_generation_id,vector_dimensions,vector_metric,vector_indexed,vectors_count,vector_coverage_ratio,"
    "digestion_working,digestion_digested,digestion_paused,digestion_failed"
    " FROM rb_notes.native_estate_stats(%s,%s)"
)
_OWN_STATS_CAP_SQL = (
    "SELECT index_updated_at,notes_count,mocs_count,documents_count,wikilink_edges_count,orphans_count,"
    "tier_counts,digestion_working,digestion_digested,digestion_paused,digestion_failed"
    " FROM rb_notes.native_own_stats(%s,%s,%s,%s,%s)"
)
_ESTATE_STATS_V3_CAP_SQL = (
    "SELECT as_of,notes_total,mocs_total,documents_total,links_total,orphans_total,compartments_total,"
    "by_tier,by_note_type,cas_objects,cas_bytes,"
    "active_generation_id,vector_dimensions,vector_metric,vector_indexed,vector_model_id,"
    "vector_indexed_items,vector_chunks,vectors_count,vector_coverage_ratio,"
    "digestion_working,digestion_digested,digestion_paused,digestion_failed"
    " FROM rb_notes.native_estate_stats_v3(%s,%s)"
)
_OWN_STATS_V3_CAP_SQL = (
    "SELECT index_updated_at,notes_count,mocs_count,documents_count,wikilink_edges_count,orphans_count,"
    "compartments_count,by_tier,by_note_type,"
    "digestion_working,digestion_digested,digestion_paused,digestion_failed"
    " FROM rb_notes.native_own_stats_v3(%s,%s,%s,%s,%s)"
)
_ESTATE_GROWTH_CAP_SQL = (
    "SELECT prior_baseline_notes,prior_baseline_documents,prior_baseline_total,"
    "buckets,compartments_facet,types_facet,authors_facet"
    " FROM rb_notes.native_estate_growth(%s,%s,%s,%s,%s,%s,%s)"
)
_OWN_GROWTH_CAP_SQL = (
    "SELECT prior_baseline_notes,prior_baseline_documents,prior_baseline_total,"
    "buckets,compartments_facet,types_facet,authors_facet"
    " FROM rb_notes.native_own_growth(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"
)


def _utc_iso(ts):
    if ts is None:
        return None
    if isinstance(ts, str):
        return _safe_iso(ts)
    if getattr(ts, "tzinfo", None) is None:
        return ts.replace(tzinfo=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ts.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_pg_stats(source, sql, params):
    from psycopg.rows import dict_row
    with source.checkout() as conn:
        with conn.transaction():
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT set_config('statement_timeout','4000',true)")
                cur.execute("SELECT set_config('lock_timeout','1000',true)")
                if callable(params):
                    params = params(cur)
                return cur.execute(sql, params).fetchone()


def _run_pg_stats_v3(source, calls_fn):
    from psycopg.rows import dict_row
    with source.checkout() as conn:
        with conn.transaction():
            with conn.cursor(row_factory=dict_row) as cur:
                cur.execute("SELECT set_config('statement_timeout','4000',true)")
                cur.execute("SELECT set_config('lock_timeout','1000',true)")
                return calls_fn(cur)


def _safe_label(val):
    if not isinstance(val, str):
        return ""
    cleaned = val.replace("/", " ").replace("\\", " ")
    cleaned = re.sub(r"\.md", "", cleaned, flags=re.I).strip()
    return cleaned[:128]


def _safe_model_id(val):
    if not isinstance(val, str) or not val.strip():
        return None
    tail = val.strip().rsplit("/", 1)[-1]
    tail = re.sub(r"\.md", "", tail, flags=re.I)
    tail = re.sub(r"[^A-Za-z0-9._:-]+", "-", tail).strip("-")
    if not tail:
        return None
    return _safe_slug(tail[:64])


def _parse_growth_opts(raw):
    if raw is None:
        return "day", 90, None, None, None
    if not isinstance(raw, dict) or not set(raw) <= _GROWTH_KEYS:
        raise ValueError("growth")
    gran = raw.get("granularity", "day")
    if gran not in ("day", "week"):
        raise ValueError("granularity")
    win = raw.get("windowDays", 90)
    if type(win) is not int or win not in (30, 90, 365):
        raise ValueError("windowDays")
    comp = raw.get("compartment")
    if comp is not None:
        if not isinstance(comp, str):
            raise ValueError("compartment")
        comp = str(uuid.UUID(comp))
    ntype = raw.get("noteType")
    if ntype is not None:
        if not isinstance(ntype, str) or not _SAFE_SLUG.fullmatch(ntype):
            raise ValueError("noteType")
    author = raw.get("author")
    if author is not None:
        if not isinstance(author, str) or not 1 <= len(author) <= 256:
            raise ValueError("author")
        if "/" in author or "\\" in author or ".md" in author.casefold():
            raise ValueError("author")
    return gran, win, comp, ntype, author


def _shape_tier_dict(raw):
    out = {}
    for k, v in (raw or {}).items():
        out[_safe_slug(str(k))] = int(v)
    return out


def _shape_growth(grow_row, granularity, window_days):
    if grow_row is None:
        raise StatsContract()
    prior_n = int(grow_row["prior_baseline_notes"] or 0)
    prior_d = int(grow_row["prior_baseline_documents"] or 0)
    prior_t = int(grow_row["prior_baseline_total"] or (prior_n + prior_d))
    cum_n = prior_n
    cum_d = prior_d
    buckets = []
    for b in (grow_row.get("buckets") or []):
        nn = int(b["new_notes"] or 0)
        nd = int(b["new_documents"] or 0)
        nt = int(b["new_total"] or (nn + nd))
        cum_n += nn
        cum_d += nd
        buckets.append({
            "bucketDate": _safe_iso(str(b["bucket_date"])) or str(b["bucket_date"]),
            "newNotes": nn,
            "newDocuments": nd,
            "newTotal": nt,
            "cumulativeNotes": cum_n,
            "cumulativeDocuments": cum_d,
            "cumulativeTotal": cum_n + cum_d,
        })
    comp_facets = [
        {
            "id": str(c["id"]),
            "label": _safe_label(str(c["label"])),
            "kind": _safe_slug(str(c["kind"])),
            "count": int(c["count"] or 0),
        }
        for c in (grow_row.get("compartments_facet") or [])
    ]
    type_facets = [
        {
            "key": _safe_slug(str(t["key"])),
            "label": _safe_label(str(t["label"])),
            "count": int(t["count"] or 0),
        }
        for t in (grow_row.get("types_facet") or [])
    ]
    auth_facets = [
        {
            "key": _safe_label(str(a["key"])),
            "displayName": _safe_label(str(a["display_name"])),
            "count": int(a["count"] or 0),
        }
        for a in (grow_row.get("authors_facet") or [])
    ]
    return {
        "granularity": granularity,
        "windowDays": window_days,
        "priorBaselineTotal": prior_t,
        "buckets": buckets,
        "facets": {
            "compartments": comp_facets,
            "noteTypes": type_facets,
            "authors": auth_facets,
        },
    }


def _native_estate_stats_v3(source, growth_opts):
    dep = source.deployment.id
    chain = getattr(source, "chain", None)
    if chain is None or source.repository is None:
        raise StatsContract()
    gran, win, f_comp, f_type, f_auth = growth_opts

    def run_both(cur):
        s_row = cur.execute(_ESTATE_STATS_V3_CAP_SQL, (dep, chain)).fetchone()
        g_row = cur.execute(_ESTATE_GROWTH_CAP_SQL, (dep, chain, gran, win, f_comp, f_type, f_auth)).fetchone()
        return s_row, g_row

    row, grow_row = _run_pg_stats_v3(source, run_both)
    if row is None:
        raise StatsContract()
    gen_id = row.get("active_generation_id")
    native_store = {
        "available": True,
        "asOf": _utc_iso(row["as_of"]),
        "notes": int(row["notes_total"] or 0),
        "mocs": int(row["mocs_total"] or 0),
        "documents": int(row["documents_total"] or 0),
        "wikilinkEdges": int(row["links_total"] or 0),
        "orphans": int(row["orphans_total"] or 0),
        "compartments": int(row["compartments_total"] or 0),
        "byTier": _shape_tier_dict(row.get("by_tier")),
        "byNoteType": _shape_tier_dict(row.get("by_note_type")),
        "storage": {
            "casObjects": int(row["cas_objects"] or 0),
            "casBytes": int(row["cas_bytes"] or 0),
        },
        "vectors": {
            "activeGeneration": str(gen_id)[:8] if gen_id is not None else None,
            "dimensions": int(row["vector_dimensions"]) if row["vector_dimensions"] is not None else None,
            "metric": _safe_slug(row["vector_metric"]) if row["vector_metric"] else None,
            "indexed": bool(row["vector_indexed"]),
            "modelId": _safe_model_id(row.get("vector_model_id")),
            "indexedItems": int(row["vector_indexed_items"] or 0),
            "chunks": int(row["vector_chunks"] or 0),
            "projectionsCount": int(row["vectors_count"] or 0),
            "coverageRatio": round(float(row["vector_coverage_ratio"] or 0.0), 4),
        },
        "growth": _shape_growth(grow_row, gran, win),
    }
    digestion = {
        "available": True,
        "working": int(row["digestion_working"] or 0),
        "digested": int(row["digestion_digested"] or 0),
        "reviewPaused": int(row["digestion_paused"] or 0),
        "failed": int(row["digestion_failed"] or 0),
    }
    return native_store, digestion


def _native_own_stats_v3(source, scope, f, growth_opts):
    dep = source.deployment.id
    chain = getattr(source, "chain", None)
    if chain is None or source.repository is None:
        raise StatsContract()
    cids = list(scope.compartment_ids)
    gran, win, f_comp, f_type, f_auth = growth_opts
    if len(cids) > 1024:
        raise StatsContract()
    kinds = list(f["kinds"])
    categories = f.get("categories")

    def run_both(cur):
        hidden = owner_only.hidden_compartments(cur, dep, chain, cids, owner_only.owned_of(scope))
        counted_cids = [c for c in cids if c not in hidden]
        s_row = cur.execute(_OWN_STATS_V3_CAP_SQL, (dep, chain, counted_cids, kinds, categories)).fetchone()
        g_row = cur.execute(
            _OWN_GROWTH_CAP_SQL,
            (dep, chain, counted_cids, kinds, categories, gran, win, f_comp, f_type, f_auth),
        ).fetchone()
        return s_row, g_row

    row, grow_row = _run_pg_stats_v3(source, run_both)
    if row is None:
        raise StatsContract()
    readable = {
        "notes": int(row["notes_count"] or 0),
        "mocs": int(row["mocs_count"] or 0),
        "documents": int(row["documents_count"] or 0),
        "wikilinkEdges": int(row["wikilink_edges_count"] or 0),
        "orphans": int(row["orphans_count"] or 0),
        "compartments": int(row["compartments_count"] or 0),
        "byTier": _shape_tier_dict(row.get("by_tier")),
        "byNoteType": _shape_tier_dict(row.get("by_note_type")),
        "growth": _shape_growth(grow_row, gran, win),
    }
    digestion = {
        "available": True,
        "working": int(row["digestion_working"] or 0),
        "digested": int(row["digestion_digested"] or 0),
        "reviewPaused": int(row["digestion_paused"] or 0),
        "failed": int(row["digestion_failed"] or 0),
    }
    return True, _utc_iso(row["index_updated_at"]), readable, digestion


def _native_estate_stats_v2(source):
    dep = source.deployment.id
    chain = getattr(source, "chain", None)
    if chain is not None and source.repository is not None:
        row = _run_pg_stats(source, _ESTATE_STATS_CAP_SQL, (dep, chain))
    else:
        direct_sql = (
            "SELECT clock_timestamp() AS as_of,"
            " (SELECT count(*)::integer FROM rb_publication.heads h JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned WHERE h.deployment_id=%s AND NOT h.tombstoned AND starts_with(h.ref,'note/')) AS notes_total,"
            " (SELECT count(*)::integer FROM rb_publication.heads h LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned WHERE h.deployment_id=%s AND NOT h.tombstoned AND starts_with(h.ref,'note/') AND (n.note_type='moc' OR h.category='relaybrain:note-moc')) AS mocs_total,"
            " (SELECT count(*)::integer FROM rb_documents.documents d WHERE d.deployment_id=%s AND NOT d.tombstoned AND NOT d.erased) AS documents_total,"
            " (SELECT count(*)::integer FROM rb_publication.heads h JOIN rb_notes.links l ON l.deployment_id=h.deployment_id AND l.from_ref=h.ref AND l.from_version=h.publication_version WHERE h.deployment_id=%s AND NOT h.tombstoned AND l.link_kind='note') AS links_total,"
            " (SELECT count(*)::integer FROM rb_authority.compartments c WHERE c.deployment_id=%s AND c.state='active') AS compartments_total,"
            " NULL::uuid AS active_generation_id, NULL::integer AS vector_dimensions, NULL::text AS vector_metric,"
            " false AS vector_indexed, 0::integer AS vectors_count, 0.0::double precision AS vector_coverage_ratio,"
            " (SELECT count(*) FILTER (WHERE NOT d.review_paused AND (d.digestion_state='queued' OR (d.digestion_state='quarantined' AND d.released_sha256 IS NOT NULL)))::integer FROM rb_documents.documents d WHERE d.deployment_id=%s AND NOT d.tombstoned AND NOT d.erased) AS digestion_working,"
            " (SELECT count(*) FILTER (WHERE NOT d.review_paused AND d.digestion_state='done')::integer FROM rb_documents.documents d WHERE d.deployment_id=%s AND NOT d.tombstoned AND NOT d.erased) AS digestion_digested,"
            " (SELECT count(*) FILTER (WHERE d.review_paused OR (d.digestion_state='quarantined' AND d.released_sha256 IS NULL))::integer FROM rb_documents.documents d WHERE d.deployment_id=%s AND NOT d.tombstoned AND NOT d.erased) AS digestion_paused,"
            " (SELECT count(*) FILTER (WHERE NOT d.review_paused AND left(d.digestion_state,7)='absent:')::integer FROM rb_documents.documents d WHERE d.deployment_id=%s AND NOT d.tombstoned AND NOT d.erased) AS digestion_failed"
        )
        row = _run_pg_stats(source, direct_sql, (dep,) * 9)
    if row is None:
        raise StatsContract()
    native_store = {
        "available": True,
        "asOf": _utc_iso(row["as_of"]),
        "notes": int(row["notes_total"] or 0),
        "mocs": int(row["mocs_total"] or 0),
        "documents": int(row["documents_total"] or 0),
        "wikilinkEdges": int(row["links_total"] or 0),
        "compartments": int(row["compartments_total"] or 0),
        "vectors": {
            "activeGeneration": row["active_generation_id"] is not None,
            "dimensions": int(row["vector_dimensions"]) if row["vector_dimensions"] is not None else None,
            "metric": _safe_slug(row["vector_metric"]) if row["vector_metric"] else None,
            "indexed": bool(row["vector_indexed"]),
            "projectionsCount": int(row["vectors_count"] or 0),
            "coverageRatio": round(float(row["vector_coverage_ratio"] or 0.0), 4),
        },
    }
    digestion = {
        "available": True,
        "working": int(row["digestion_working"] or 0),
        "digested": int(row["digestion_digested"] or 0),
        "reviewPaused": int(row["digestion_paused"] or 0),
        "failed": int(row["digestion_failed"] or 0),
    }
    return native_store, digestion


def _native_own_stats_v2(source, scope, f):
    dep = source.deployment.id
    chain = getattr(source, "chain", None)
    cids = sorted({str(c) for c in getattr(scope, "compartment_ids", ())})
    if not cids:
        return True, None, {
            "notes": 0, "mocs": 0, "documents": 0, "wikilinkEdges": 0, "orphans": 0, "byTier": {},
        }, {"available": True, "working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
    if len(cids) > 1024:
        raise StatsContract()
    kinds = list(f["kinds"])
    categories = f.get("categories")
    capability = chain is not None and source.repository is not None

    def counted(cur):
        # E1439 (1): own statistics count no compartment holding an imported private object the caller may not read
        # (fail closed: such a compartment's native objects drop out of the counts too), so a personal consent or
        # other grant over a private compartment never shows its imported objects as numbers either.
        hidden = owner_only.hidden_compartments(cur, dep, chain if capability else None, cids, owner_only.owned_of(scope))
        return [c for c in cids if c not in hidden]

    if capability:
        row = _run_pg_stats(source, _OWN_STATS_CAP_SQL, lambda cur: (dep, chain, counted(cur), kinds, categories))
    else:
        direct_sql = (
            "WITH readable AS ("
            " SELECT h.ref,h.category,h.publication_version,"
            "  COALESCE(n.note_type, CASE WHEN starts_with(h.ref,'doc/') THEN 'document' ELSE 'note' END) AS tier,"
            "  GREATEST(n.updated_at, d.created_at) AS ts"
            " FROM rb_publication.heads h"
            " JOIN rb_authority.compartments c ON c.deployment_id=h.deployment_id AND c.id=h.compartment_id"
            " LEFT JOIN rb_notes.notes n ON n.deployment_id=h.deployment_id AND n.ref=h.ref AND NOT n.tombstoned"
            " LEFT JOIN rb_documents.documents d ON d.deployment_id=h.deployment_id AND d.ref=h.ref"
            " WHERE h.deployment_id=%s AND NOT h.tombstoned AND c.state='active'"
            "  AND h.compartment_id=ANY(%s::uuid[]) AND h.kind=ANY(%s::text[])"
            "  AND (%s::text[] IS NULL OR h.category=ANY(%s::text[]))"
            "  AND ((starts_with(h.ref,'note/') AND n.ref IS NOT NULL) OR (starts_with(h.ref,'doc/') AND d.ref IS NOT NULL AND NOT d.tombstoned AND NOT d.review_paused AND NOT d.erased AND d.compartment_id=h.compartment_id AND NOT rb_documents.erasure_open(d.deployment_id,d.ref)))"
            ")"
            " SELECT max(ts) AS index_updated_at, count(*)::integer AS notes_count,"
            "  count(*) FILTER (WHERE tier='moc' OR category='relaybrain:note-moc')::integer AS mocs_count,"
            "  count(*) FILTER (WHERE starts_with(ref,'doc/'))::integer AS documents_count,"
            "  0::integer AS wikilink_edges_count, 0::integer AS orphans_count, '{}'::jsonb AS tier_counts,"
            "  0::integer AS digestion_working, 0::integer AS digestion_digested, 0::integer AS digestion_paused, 0::integer AS digestion_failed"
            " FROM readable"
        )
        row = _run_pg_stats(source, direct_sql, lambda cur: (dep, counted(cur), kinds, categories, categories))
    if row is None:
        raise StatsContract()
    raw_tiers = row.get("tier_counts") or {}
    by_tier = {}
    for k, v in raw_tiers.items():
        by_tier[_safe_slug(str(k))] = int(v)
    readable = {
        "notes": int(row["notes_count"] or 0),
        "mocs": int(row["mocs_count"] or 0),
        "documents": int(row["documents_count"] or 0),
        "wikilinkEdges": int(row["wikilink_edges_count"] or 0),
        "orphans": int(row["orphans_count"] or 0),
        "byTier": by_tier,
    }
    digestion = {
        "available": True,
        "working": int(row["digestion_working"] or 0),
        "digested": int(row["digestion_digested"] or 0),
        "reviewPaused": int(row["digestion_paused"] or 0),
        "failed": int(row["digestion_failed"] or 0),
    }
    return True, _utc_iso(row["index_updated_at"]), readable, digestion


PROCESSING_STALE_SECONDS = 60
PROCESSING_MAX_BYTES = 131_072
_PROCESSING_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_MAX_WIRE_INTEGER = 2**53 - 1


def _nonneg(value):
    if type(value) is not int or not 0 <= value <= _MAX_WIRE_INTEGER:
        raise StatsContract()
    return value


def _processing_time(value, *, optional=False):
    if optional and value is None:
        return None
    safe = _safe_iso(value)
    if safe is None or not _ISO_RE.fullmatch(safe):
        raise StatsContract()
    result = datetime.datetime.fromisoformat(safe.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise StatsContract()
    return safe


def processing_block(cas_root, deployment_id, *, board_items=False, now=None):
    """Expose operational aggregates on the estate channel. The authenticated Core broker can separately
    request a bounded Board preview for its own current per-item read checks."""
    from .processing_status import CATEGORIES, MAX_ITEMS, PIPELINES, SCHEMA, default_path

    path = default_path(cas_root)
    if path is None or deployment_id is None:
        return {"available": False, "reason": "unsupported"}
    try:
        with path.open("rb") as handle:
            raw = handle.read(PROCESSING_MAX_BYTES + 1)
    except FileNotFoundError:
        return {"available": False, "reason": "missing"}
    except OSError:
        return {"available": False, "reason": "unreadable"}
    try:
        if len(raw) > PROCESSING_MAX_BYTES:
            raise StatsContract()
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict) or type(doc.get("schema")) is not int or doc["schema"] != SCHEMA:
            raise StatsContract()
        if doc.get("deployment") != str(deployment_id) or doc.get("state") not in ("idle", "working"):
            raise StatsContract()
        updated = _processing_time(doc.get("updatedAt"))
        updated_at = datetime.datetime.fromisoformat(updated.replace("Z", "+00:00"))
        age = ((now or datetime.datetime.now(datetime.timezone.utc)) - updated_at).total_seconds()
        if age < -PROCESSING_STALE_SECONDS:
            raise StatsContract()
        stale = age > PROCESSING_STALE_SECONDS
        pipelines = []
        raw_pipes = doc["pipelines"]
        if not isinstance(raw_pipes, list) or len(raw_pipes) != len(PIPELINES):
            raise StatsContract()
        for name, pipeline in zip(PIPELINES, raw_pipes):
            if not isinstance(pipeline, dict) or pipeline.get("name") != name:
                raise StatsContract()
            spi = pipeline.get("secondsPerItem")
            if type(spi) not in (int, float) or not 0 <= spi <= _MAX_WIRE_INTEGER:
                raise StatsContract()
            pipelines.append({
                "name": name,
                **{k: _nonneg(pipeline[k]) for k in ("queued", "running", "retrying", "failed", "done",
                                                     "completedLastHour", "etaSeconds")},
                "secondsPerItem": round(float(spi), 2),
                "oldestPendingAt": _processing_time(pipeline.get("oldestPendingAt"), optional=True),
            })
        inventory = doc["inventory"]
        if not isinstance(inventory, dict):
            raise StatsContract()
        raw_categories = inventory["byCategory"]
        if not isinstance(raw_categories, list) or len(raw_categories) > len(CATEGORIES):
            raise StatsContract()
        categories = []
        seen_categories = set()
        for category in raw_categories:
            name = category["category"]
            if name not in CATEGORIES or name in seen_categories:
                raise StatsContract()
            seen_categories.add(name)
            categories.append({"category": name, **{k: _nonneg(category[k]) for k in ("items", "chunks", "vectors")}})
        items = []
        if board_items and not stale:
            raw_items = doc["items"]
            if not isinstance(raw_items, list) or len(raw_items) > MAX_ITEMS:
                raise StatsContract()
            for item in raw_items:
                kind, ident = item["kind"], item["id"]
                if kind not in ("report", "task") or not isinstance(ident, str) or not _PROCESSING_ID.fullmatch(ident):
                    raise StatsContract()
                items.append({"kind": kind, "id": ident, "updatedAt": _processing_time(item["updatedAt"]),
                              **{k: _nonneg(item[k]) for k in ("version", "chunks", "vectors")}})
        return {
            "available": True,
            "updatedAt": updated,
            "stale": stale,
            "state": doc["state"],
            "pending": _nonneg(doc["pending"]),
            "etaSeconds": _nonneg(doc["etaSeconds"]),
            "pipelines": pipelines,
            "inventory": {**{k: _nonneg(inventory[k]) for k in ("items", "chunks", "vectors")},
                          "byCategory": categories},
            "items": items,
            "itemsTruncated": False,
        }
    except (StatsContract, ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError):
        return {"available": False, "reason": "invalid"}


def _native_pg_stats_source(service):
    """The PostgreSQL source whose native store answers stats_version 2, or None.

    Item 14: a Knowledge Fabric estate (a kf driver: the E1122 PROD pg-source, which ALSO runs on a PostgreSQL source)
    answers v2 exactly as a source without a native store does: estate `nativeStore: {available: false}` (on which the
    core dials once more with the v1 body and keeps the KF broker statistics) and own from the KF notes driver with its
    compartment byTier. Answering from the native store there would replace the KF numbers on the Overview."""
    source = getattr(service, "source", None)
    if source is None or not hasattr(source, "checkout") or _find_kf_driver(service) is not None:
        return None
    return source


def _handle_estate_v3(service, governor, r):
    growth_opts = _parse_growth_opts(r.get("growth"))
    want_processing = r.get("processing", False)
    want_board_items = r.get("processing_board_items", False)
    if type(want_processing) is not bool or type(want_board_items) is not bool or (want_board_items and not want_processing):
        raise ValueError("processing")
    source = _native_pg_stats_source(service)
    if source is not None:
        native_store, digestion = _native_estate_stats_v3(source, growth_opts)
    else:
        native_store = {"available": False}
        native = getattr(governor, "native", None)
        digestion = _digestion_response(native, admitted_targets=None, include_paused_others=True)
    result = {
        "protocol_version": 2,
        "stats_version": 3,
        "audience": "estate",
        "nativeStore": native_store,
        "digestion": digestion,
    }
    if want_processing:
        if source is None:
            result["processing"] = {"available": False, "reason": "unsupported"}
        else:
            result["processing"] = processing_block(getattr(source, "cas", None), source.deployment.id,
                                                    board_items=want_board_items)
        if len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
            result["processing"] = {"available": False, "reason": "too_large"}
    _check_safe_output(result, is_own=False)
    body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StatsContract()
    if hasattr(service.guardian, "bind_response"):
        service.guardian.bind_response(body_bytes)
    try:
        service.guardian.audit("get", "allow", "allowed", None, None, [])
    finally:
        if hasattr(service.guardian, "bind_response"):
            service.guardian.bind_response(None)
    return 200, result


def _handle_own_v3(service, governor, r):
    guardian = service.guardian
    a = None
    try:
        if not set(r) <= OWN_KEYS_V3_OPT or not OWN_KEYS_V2 <= set(r) or not isinstance(r.get("assertion"), str) or not r["assertion"]:
            raise ValueError("request")
        growth_opts = _parse_growth_opts(r.get("growth"))
        a = guardian.verify(r["assertion"], tool="get")
        f = filter_normalize(r.get("filter"))
        if "categories" in f and not set(f["categories"]) <= service.categories:
            raise ValueError("category")
        scope = guardian.scope(a, "get")
        source = _native_pg_stats_source(service)
        if source is not None:
            idx_complete, idx_updated_at, readable, digestion = _native_own_stats_v3(source, scope, f, growth_opts)
        else:
            notes_driver = next((d for d in service.drivers if getattr(d, "notes", None) is not None), None)
            idx_complete, idx_updated_at, readable = _own_readable_vault_stats(notes_driver, scope, f)
            native = getattr(governor, "native", None)
            if native is None:
                digestion = dict(_UNAVAILABLE_DIGESTION)
            else:
                deployment = getattr(governor, "deployment", getattr(native, "deployment", None))
                account, targets = _caller_account_and_targets(getattr(service, "control", None) or governor.control, deployment, scope, a["sub"])
                if "docs" not in f["kinds"]:
                    probe = _digestion_response(native, admitted_targets=[], owner_account=account,
                                                include_paused_others=bool(a.get("adm") is True))
                    digestion = (
                        {"available": True, "working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
                        if probe.get("available") else probe
                    )
                else:
                    digestion = _digestion_response(
                        native,
                        admitted_targets=targets,
                        owner_account=account,
                        include_paused_others=bool(a.get("adm") is True),
                    )
        result = {
            "protocol_version": 2,
            "stats_version": 3,
            "audience": "own",
            "indexComplete": idx_complete,
            "indexUpdatedAt": idx_updated_at,
            "readable": readable,
            "digestion": digestion,
        }
        _check_safe_output(result, is_own=True)
        body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise StatsContract()
        if hasattr(guardian, "bind_response"):
            guardian.bind_response(body_bytes)
        try:
            guardian.audit("get", "allow", "allowed", a, None, [])
        finally:
            if hasattr(guardian, "bind_response"):
                guardian.bind_response(None)
        return 200, result
    except AuditUnavailable:
        raise
    except Denied as error:
        if not error.audited:
            guardian.audit("get", "deny", "content_refused", a)
        return 403, {"error": "refused"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", a)
        return 400, {"error": "invalid_request"}
    except (StatsContract, StoreUnavailable, TimeoutError):
        guardian.audit("get", "deny", "store_unavailable", a)
        return 503, {"error": "unavailable"}


def _handle_estate_v2(service, governor):
    source = _native_pg_stats_source(service)
    if source is not None:
        native_store, digestion = _native_estate_stats_v2(source)
    else:
        native_store = {"available": False}
        native = getattr(governor, "native", None)
        digestion = _digestion_response(native, admitted_targets=None, include_paused_others=True)
    result = {
        "protocol_version": 2,
        "stats_version": 2,
        "audience": "estate",
        "nativeStore": native_store,
        "digestion": digestion,
    }
    _check_safe_output(result, is_own=False)
    body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise StatsContract()
    if hasattr(service.guardian, "bind_response"):
        service.guardian.bind_response(body_bytes)
    try:
        service.guardian.audit("get", "allow", "allowed", None, None, [])
    finally:
        if hasattr(service.guardian, "bind_response"):
            service.guardian.bind_response(None)
    return 200, result


def _handle_own_v2(service, governor, r):
    guardian = service.guardian
    a = None
    try:
        if set(r) != OWN_KEYS_V2 or not isinstance(r.get("assertion"), str) or not r["assertion"]:
            raise ValueError("request")
        a = guardian.verify(r["assertion"], tool="get")
        f = filter_normalize(r.get("filter"))
        if "categories" in f and not set(f["categories"]) <= service.categories:
            raise ValueError("category")
        scope = guardian.scope(a, "get")
        source = _native_pg_stats_source(service)
        if source is not None:
            idx_complete, idx_updated_at, readable, digestion = _native_own_stats_v2(source, scope, f)
        else:
            notes_driver = next((d for d in service.drivers if getattr(d, "notes", None) is not None), None)
            idx_complete, idx_updated_at, readable = _own_readable_vault_stats(notes_driver, scope, f)
            native = getattr(governor, "native", None)
            if native is None:
                digestion = dict(_UNAVAILABLE_DIGESTION)
            else:
                deployment = getattr(governor, "deployment", getattr(native, "deployment", None))
                account, targets = _caller_account_and_targets(getattr(service, "control", None) or governor.control, deployment, scope, a["sub"])
                if "docs" not in f["kinds"]:
                    probe = _digestion_response(native, admitted_targets=[], owner_account=account,
                                                include_paused_others=bool(a.get("adm") is True))
                    digestion = (
                        {"available": True, "working": 0, "digested": 0, "reviewPaused": 0, "failed": 0}
                        if probe.get("available") else probe
                    )
                else:
                    digestion = _digestion_response(
                        native,
                        admitted_targets=targets,
                        owner_account=account,
                        include_paused_others=bool(a.get("adm") is True),
                    )
        result = {
            "protocol_version": 2,
            "stats_version": 2,
            "audience": "own",
            "indexComplete": idx_complete,
            "indexUpdatedAt": idx_updated_at,
            "readable": readable,
            "digestion": digestion,
        }
        _check_safe_output(result, is_own=True)
        body_bytes = json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(body_bytes) > MAX_RESPONSE_BYTES or len(json.dumps(result, ensure_ascii=True).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise StatsContract()
        if hasattr(guardian, "bind_response"):
            guardian.bind_response(body_bytes)
        try:
            guardian.audit("get", "allow", "allowed", a, None, [])
        finally:
            if hasattr(guardian, "bind_response"):
                guardian.bind_response(None)
        return 200, result
    except AuditUnavailable:
        raise
    except Denied as error:
        if not error.audited:
            guardian.audit("get", "deny", "content_refused", a)
        return 403, {"error": "refused"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", a)
        return 400, {"error": "invalid_request"}
    except (StatsContract, StoreUnavailable, TimeoutError):
        guardian.audit("get", "deny", "store_unavailable", a)
        return 503, {"error": "unavailable"}


def handle(service, governor, r):
    """(HTTP status, JSON body) for POST /knowledge/stats (`audience`: 'estate' | 'own')."""
    guardian = service.guardian
    try:
        if not isinstance(r, dict) or type(r.get("protocol_version")) is not int or r.get("protocol_version") != 2:
            raise ValueError("request")
        audience = r.get("audience")
        if audience not in AUDIENCES:
            raise ValueError("audience")
        if "stats_version" in r:
            sv = r.get("stats_version")
            if type(sv) is not int or sv not in (2, 3):
                raise ValueError("stats_version")
            if sv == 3:
                if audience == "estate":
                    if not set(r) <= ESTATE_KEYS_V3_OPT or not ESTATE_KEYS_V2 <= set(r):
                        raise ValueError("request")
                    return _handle_estate_v3(service, governor, r)
                return _handle_own_v3(service, governor, r)
            if audience == "estate":
                if set(r) != ESTATE_KEYS_V2:
                    raise ValueError("request")
                return _handle_estate_v2(service, governor)
            return _handle_own_v2(service, governor, r)
        if audience == "estate":
            if set(r) != ESTATE_KEYS:
                raise ValueError("request")
            return _handle_estate(service, governor)
        return _handle_own(service, governor, r)
    except AuditUnavailable:
        return 503, {"error": "unavailable"}
    except (ValueError, TypeError, KeyError):
        guardian.audit("get", "deny", "invalid_request", None)
        return 400, {"error": "invalid_request"}
    except StatsContract:
        guardian.audit("get", "deny", "store_unavailable", None)
        return 503, {"error": "unavailable"}
