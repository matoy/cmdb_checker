#!/usr/bin/env python3
"""Potentially Unused CIs audit engine (active relationships, 5-channel tickets, inactive islands)."""

from __future__ import annotations

import collections
import datetime
import json
from pathlib import Path
from typing import Any

from .servicenow_client import (
    ProgressLogger,
    ServiceNowOAuthClient,
    build_class_ancestors,
    fetch_historical_ticket_stats_for_candidates,
    lookup_last_historical_ticket,
)


STATUS_RETIRE = "1 - Retire Recommended"
STATUS_ISLAND = "2 - Inactive Island to Review"
STATUS_ISOLATED_USED = "3 - Isolated but Used"
STATUS_PROTECTED = "4 - Protected (Recent)"
STATUS_ACTIVE = "5 - Useful / Active"

ALL_VERDICTS = [
    STATUS_RETIRE,
    STATUS_ISLAND,
    STATUS_ISOLATED_USED,
    STATUS_PROTECTED,
    STATUS_ACTIVE,
]

UNUSED_FULL_CSV_COLUMNS = [
    "verdict",
    "retirement_score",
    "retirement_priority",
    "recommended_action",
    "caution_flags",
    "rationale",
    "cluster_id",
    "cluster_size",
    "cluster_recent_tickets",
    "sys_id",
    "name",
    "class_family",
    "sys_class_name",
    "raw_class_name",
    "operational_status",
    "install_status",
    "active_rel_count",
    "retired_rel_count",
    "external_active_rel_count",
    "recent_ticket_count",
    "open_ticket_count",
    "last_ticket_date",
    "last_ticket_number",
    "last_ticket_class",
    "last_ticket_channels",
    "age_days",
    "days_since_ci_update",
    "support_group",
    "managed_by_group",
    "owned_by",
    "location",
    "sys_created_on",
    "sys_updated_on",
    "short_description",
    "snow_url",
]

UNUSED_CANDIDATES_CSV_COLUMNS = [
    "support_group",
    "sys_class_name",
    "class_family",
    "verdict",
    "retirement_score",
    "retirement_priority",
    "cluster_id",
    "cluster_size",
    "name",
    "sys_id",
    "operational_status",
    "install_status",
    "active_rel_count",
    "retired_rel_count",
    "recent_ticket_count",
    "last_ticket_date",
    "last_ticket_number",
    "age_days",
    "days_since_ci_update",
    "owned_by",
    "managed_by_group",
    "caution_flags",
    "recommended_action",
    "rationale",
    "snow_url",
    "validation_status",
    "validation_comment",
]


def load_unused_config(config_path: Path) -> dict[str, Any]:
    if not config_path.exists():
        raise FileNotFoundError(f"Unused CI config file not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def parse_snow_datetime(value: str | None) -> datetime.datetime | None:
    """Parse a ServiceNow UTC datetime string into a timezone-aware UTC datetime."""
    raw = (value or "").strip()
    if not raw:
        return None
    normalized = raw.replace("Z", "+00:00")
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y",
    ):
        try:
            dt = datetime.datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            pass
    try:
        dt = datetime.datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def resolve_class_family(
    raw_class_name: str,
    ancestors_map: dict[str, list[str]],
    config: dict[str, Any],
) -> str:
    cls_low = (raw_class_name or "").strip().lower()
    chain = [c.lower() for c in ancestors_map.get(raw_class_name, [raw_class_name])]
    if cls_low not in chain:
        chain.insert(0, cls_low)

    for entry in config.get("class_families", []):
        roots = {r.strip().lower() for r in entry.get("roots", []) if r.strip()}
        if any(c in roots for c in chain):
            return str(entry.get("family", config.get("default_family", "Generic / Other")))

    if any(tok in cls_low for tok in ("business_app", "service", "appl", "db", "database", "web_")):
        return "Applications & Services"
    if any(tok in cls_low for tok in ("netgear", "router", "switch", "firewall", "wap", "vpn", "circuit", "lb")):
        return "Network & Security"
    if any(tok in cls_low for tok in ("server", "vm_", "storage", "cluster", "cloud", "datacenter", "rack", "hardware")):
        return "Infrastructure & Servers"
    return str(config.get("default_family", "Generic / Other"))


def _is_retired_endpoint(op_status_label: str, op_status_value: str) -> bool:
    lbl = (op_status_label or "").strip().lower()
    val = (op_status_value or "").strip()
    return val == "6" or lbl == "retired"


def extract_unused_inputs_from_unified(
    all_cis_by_id: dict[str, dict[str, Any]],
    unused_scope_ids: list[str],
    relationships: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Prepare non-Retired CIs and edges deduplicated by (parent, child, type)."""
    ci_rows: list[dict[str, Any]] = []
    seen_cis: set[str] = set()
    scope_order = unused_scope_ids if unused_scope_ids else sorted(all_cis_by_id.keys())
    for sid in scope_order:
        if sid in seen_cis:
            continue
        ci = all_cis_by_id.get(sid)
        if not ci or ci.get("is_retired"):
            continue
        seen_cis.add(sid)
        ci_rows.append(ci)

    edges: list[dict[str, str]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for rel in relationships:
        p_id = (rel.get("parent_id") or "").strip()
        c_id = (rel.get("child_id") or "").strip()
        t_lbl = (rel.get("type") or "").strip()
        if not p_id or not c_id:
            continue
        ek = (p_id, c_id, t_lbl)
        if ek in seen_edges:
            continue
        seen_edges.add(ek)

        p_ci = all_cis_by_id.get(p_id)
        c_ci = all_cis_by_id.get(c_id)
        p_op_lbl = p_ci["operational_status"] if p_ci else rel.get("parent_op_label", "")
        p_op_val = p_ci["operational_status_raw"] if p_ci else rel.get("parent_op_raw", "")
        c_op_lbl = c_ci["operational_status"] if c_ci else rel.get("child_op_label", "")
        c_op_val = c_ci["operational_status_raw"] if c_ci else rel.get("child_op_raw", "")

        edges.append(
            {
                "parent_sys_id": p_id,
                "parent_name": p_ci["name"] if p_ci else rel.get("parent_name", ""),
                "parent_class": p_ci["raw_class_name"] if p_ci else rel.get("parent_raw_class", ""),
                "parent_op_status": p_op_lbl,
                "parent_op_status_value": p_op_val,
                "child_sys_id": c_id,
                "child_name": c_ci["name"] if c_ci else rel.get("child_name", ""),
                "child_class": c_ci["raw_class_name"] if c_ci else rel.get("child_raw_class", ""),
                "child_op_status": c_op_lbl,
                "child_op_status_value": c_op_val,
                "type": t_lbl,
            }
        )
    return ci_rows, edges


def _dedup_agg_ticket_sum(ch_counts: dict[str, int]) -> int:
    if not ch_counts:
        return 0
    base_ci = max(ch_counts.get("task.cmdb_ci", 0), ch_counts.get("task_ci", 0))
    others = sum(v for k, v in ch_counts.items() if k not in ("task.cmdb_ci", "task_ci"))
    return base_ci + others


def _aggregate_unused_tickets(
    tickets_by_ci: dict[str, list[dict[str, Any]]],
    scoped_ids: set[str],
    cutoff_dt: datetime.datetime,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int], dict[str, int]]:
    """Filter tickets to open or updated within the activity window and deduplicate aggregate channels."""
    recent_tickets_by_ci: dict[str, list[dict[str, Any]]] = {}
    recent_count_by_ci: dict[str, int] = collections.Counter()
    open_count_by_ci: dict[str, int] = collections.Counter()

    for ci_id, items in tickets_by_ci.items():
        if ci_id not in scoped_ids:
            continue
        kept: list[dict[str, Any]] = []
        indiv_recent = 0
        indiv_open = 0
        agg_open_by_ch: dict[str, int] = collections.Counter()
        agg_closed_by_ch: dict[str, int] = collections.Counter()

        for t in items:
            is_open = bool(t.get("active"))
            cnt = int(t.get("count", 1) or 1)
            upd_dt = parse_snow_datetime(t.get("sys_updated_on"))
            if is_open or (upd_dt is not None and upd_dt >= cutoff_dt):
                kept.append(t)
                if t.get("is_aggregate"):
                    ch_list = t.get("channels") or ([t.get("channel")] if t.get("channel") else ["unknown"])
                    ch_name = ch_list[0]
                    if is_open:
                        agg_open_by_ch[ch_name] += cnt
                    else:
                        agg_closed_by_ch[ch_name] += cnt
                else:
                    indiv_recent += cnt
                    if is_open:
                        indiv_open += cnt

        agg_open = _dedup_agg_ticket_sum(agg_open_by_ch)
        agg_closed = _dedup_agg_ticket_sum(agg_closed_by_ch)
        if kept:
            kept.sort(key=lambda x: x.get("sys_updated_on", ""), reverse=True)
            recent_tickets_by_ci[ci_id] = kept
            open_count_by_ci[ci_id] = indiv_open + agg_open
            recent_count_by_ci[ci_id] = indiv_recent + agg_open + agg_closed

    return recent_tickets_by_ci, recent_count_by_ci, open_count_by_ci


def _build_unused_rel_graph(
    relationships: list[dict[str, str]],
    scoped_ids: set[str],
) -> tuple[dict[str, set[str]], dict[str, int], dict[str, int], dict[str, int]]:
    """Build active/retired relation counts and in-scope undirected active adjacency."""
    active_neighbors_in_scope: dict[str, set[str]] = collections.defaultdict(set)
    active_rel_count: dict[str, int] = collections.Counter()
    retired_rel_count: dict[str, int] = collections.Counter()
    external_active_rel_count: dict[str, int] = collections.Counter()

    for edge in relationships:
        p_id = edge.get("parent_sys_id", "")
        c_id = edge.get("child_sys_id", "")
        if not p_id or not c_id or p_id == c_id:
            continue
        p_in = p_id in scoped_ids
        c_in = c_id in scoped_ids
        if not p_in and not c_in:
            continue

        p_ret = _is_retired_endpoint(edge.get("parent_op_status", ""), edge.get("parent_op_status_value", ""))
        c_ret = _is_retired_endpoint(edge.get("child_op_status", ""), edge.get("child_op_status_value", ""))

        if p_in:
            if c_ret:
                retired_rel_count[p_id] += 1
            else:
                active_rel_count[p_id] += 1
                if c_in:
                    active_neighbors_in_scope[p_id].add(c_id)
                else:
                    external_active_rel_count[p_id] += 1

        if c_in:
            if p_ret:
                retired_rel_count[c_id] += 1
            else:
                active_rel_count[c_id] += 1
                if p_in:
                    active_neighbors_in_scope[c_id].add(p_id)
                else:
                    external_active_rel_count[c_id] += 1

    return active_neighbors_in_scope, active_rel_count, retired_rel_count, external_active_rel_count


def _find_inactive_islands(
    scoped_ids: set[str],
    ci_by_id: dict[str, dict[str, Any]],
    active_neighbors_in_scope: dict[str, set[str]],
    active_rel_count: dict[str, int],
    external_active_rel_count: dict[str, int],
    recent_count_by_ci: dict[str, int],
    open_count_by_ci: dict[str, int],
) -> tuple[dict[str, str], dict[str, dict[str, Any]], list[str], dict[str, str]]:
    """Compute connected components via union-find and label zero-ticket internal islands."""
    parent_uf: dict[str, str] = {sid: sid for sid in scoped_ids}

    def find(x: str) -> str:
        while parent_uf[x] != x:
            parent_uf[x] = parent_uf[parent_uf[x]]
            x = parent_uf[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent_uf[rb] = ra

    for sid, neighbors in active_neighbors_in_scope.items():
        for nb in neighbors:
            if nb in scoped_ids:
                union(sid, nb)

    components: dict[str, list[str]] = collections.defaultdict(list)
    root_by_ci: dict[str, str] = {}
    for sid in scoped_ids:
        if active_rel_count[sid] > 0:
            root = find(sid)
            root_by_ci[sid] = root
            components[root].append(sid)

    comp_stats: dict[str, dict[str, Any]] = {}
    inactive_island_roots: list[str] = []
    for root, members in components.items():
        total_recent = sum(recent_count_by_ci.get(m, 0) for m in members)
        total_open = sum(open_count_by_ci.get(m, 0) for m in members)
        has_ext = any(external_active_rel_count[m] > 0 for m in members)
        comp_stats[root] = {
            "members": sorted(members),
            "size": len(members),
            "recent_tickets": total_recent,
            "open_tickets": total_open,
            "has_external_active_rel": has_ext,
        }
        if total_recent == 0 and not has_ext:
            inactive_island_roots.append(root)

    inactive_island_roots.sort(
        key=lambda r: (-comp_stats[r]["size"], min(ci_by_id[m]["name"].lower() for m in comp_stats[r]["members"]))
    )
    island_id_by_root: dict[str, str] = {
        root: f"ISL-{idx:03d}" for idx, root in enumerate(inactive_island_roots, start=1)
    }
    return root_by_ci, comp_stats, inactive_island_roots, island_id_by_root


def _prepare_unused_scoring_params(scoring: dict[str, Any]) -> dict[str, Any]:
    return {
        "scoring": scoring,
        "aggr_op_vals": {str(v).lower() for v in scoring.get("aggravating_op_status_values", ["2", "6", "100"])},
        "aggr_op_lbls": {str(v).lower() for v in scoring.get("aggravating_op_status_labels", ["non-operational", "retired", "absent"])},
        "aggr_inst_vals": {str(v).lower() for v in scoring.get("aggravating_install_status_values", ["7", "8", "10", "100"])},
        "aggr_inst_lbls": {str(v).lower() for v in scoring.get("aggravating_install_status_labels", ["retired", "stolen", "pending disposal", "absent"])},
        "caut_op_vals": {str(v).lower() for v in scoring.get("caution_op_status_values", ["3", "4", "5", "7"])},
        "caut_op_lbls": {str(v).lower() for v in scoring.get("caution_op_status_labels", ["repair in progress", "dr standby", "under development", "in maintenance"])},
        "high_thr": int(scoring.get("priority_thresholds", {}).get("high", 75)),
        "med_thr": int(scoring.get("priority_thresholds", {}).get("medium", 50)),
    }


def _score_unused_ci(
    ci: dict[str, Any],
    *,
    now: datetime.datetime,
    inactive_days: int,
    grace_days: int,
    act_rel: int,
    ret_rel: int,
    ext_rel: int,
    recent_list: list[dict[str, Any]],
    recent_cnt: int,
    open_cnt: int,
    comp_root: str,
    c_stat: dict[str, Any] | None,
    cluster_id: str,
    params: dict[str, Any],
    hist_map: dict[str, dict[str, Any]],
    ancestors_map: dict[str, set[str]],
    config: dict[str, Any],
) -> dict[str, Any]:
    """Compute verdict (1..5), retirement score, caution flags, rationale, and enriched row dict."""
    sid = ci["sys_id"]
    scoring = params["scoring"]
    created_dt = parse_snow_datetime(ci.get("sys_created_on"))
    updated_dt = parse_snow_datetime(ci.get("sys_updated_on"))
    age_days = max(0, int((now - created_dt).total_seconds() // 86400)) if created_dt else None
    upd_days = max(0, int((now - updated_dt).total_seconds() // 86400)) if updated_dt else None
    is_recent_grace = age_days is not None and age_days < grace_days

    cluster_size = c_stat["size"] if c_stat else 0
    cluster_recent = c_stat["recent_tickets"] if c_stat else recent_cnt
    cluster_has_ext = c_stat["has_external_active_rel"] if c_stat else False

    if act_rel == 0 and recent_cnt == 0:
        verdict = STATUS_PROTECTED if is_recent_grace else STATUS_RETIRE
    elif act_rel >= 1 and recent_cnt == 0 and cluster_recent == 0 and not cluster_has_ext:
        verdict = STATUS_PROTECTED if is_recent_grace else STATUS_ISLAND
    elif act_rel == 0 and recent_cnt >= 1:
        verdict = STATUS_ISOLATED_USED
    else:
        verdict = STATUS_ACTIVE

    caution_flags: list[str] = []
    op_val = (ci.get("operational_status_value") or ci.get("operational_status_raw") or "").strip().lower()
    op_lbl = (ci.get("operational_status") or "").strip().lower()
    inst_val = (ci.get("install_status_value") or "").strip().lower()
    inst_lbl = (ci.get("install_status") or "").strip().lower()

    is_caution_op = (op_val in params["caut_op_vals"]) or (op_lbl in params["caut_op_lbls"])
    if is_caution_op:
        caution_flags.append(f"Protected/transitional status ({ci.get('operational_status') or op_val})")
    if upd_days is not None and upd_days < grace_days:
        caution_flags.append(f"CI record recently updated ({upd_days}d)")
    if ext_rel > 0:
        caution_flags.append(f"{ext_rel} relationship(s) to out-of-scope CIs")

    score = 0
    score_reasons: list[str] = []
    if verdict in (STATUS_RETIRE, STATUS_ISLAND):
        score = int(scoring.get("base_status_1", 55) if verdict == STATUS_RETIRE else scoring.get("base_status_2", 35))
        if (op_val in params["aggr_op_vals"]) or (op_lbl in params["aggr_op_lbls"]):
            score += int(scoring.get("bonus_non_operational", 15))
            score_reasons.append(f"operational_status={ci.get('operational_status')}")
        if (inst_val in params["aggr_inst_vals"]) or (inst_lbl in params["aggr_inst_lbls"]):
            score += int(scoring.get("bonus_install_retired", 10))
            score_reasons.append(f"install_status={ci.get('install_status')}")

        no_owner = not ci.get("owned_by")
        no_sg = not ci.get("support_group")
        no_mg = not ci.get("managed_by_group")
        if no_owner and no_sg and no_mg:
            score += int(scoring.get("bonus_no_governance_all", 10))
            score_reasons.append("no owner or group")
        elif no_owner and no_sg:
            score += int(scoring.get("bonus_no_governance_partial", 5))
            score_reasons.append("owned_by and support_group empty")

        if upd_days is not None and upd_days >= inactive_days:
            score += int(scoring.get("bonus_stale_ci_update", 10))
            score_reasons.append(f"CI untouched for {upd_days}d")
        if ret_rel > 0:
            score += int(scoring.get("bonus_retired_relations", 5))
            score_reasons.append(f"{ret_rel} relationship(s) to Retired CIs")
        if age_days is not None and age_days >= 2 * inactive_days:
            score += int(scoring.get("bonus_very_old_ci", 5))
            score_reasons.append(f"CI age {age_days}d")

        if is_caution_op:
            score -= int(scoring.get("malus_caution_op_status", 20))
        if upd_days is not None and upd_days < grace_days:
            score -= int(scoring.get("malus_recent_ci_update", 10))
        if ext_rel > 0:
            score -= int(scoring.get("malus_external_active_rel", 10))

        score = max(0, min(100, score))
        priority = "High" if score >= params["high_thr"] else ("Medium" if score >= params["med_thr"] else "To Validate")
    else:
        priority = "—"

    if verdict == STATUS_RETIRE:
        recommended_action = "Set to Retired (operational_status=6) after owner confirmation"
        rationale_parts = [f"0 active relationships and 0 tickets over {inactive_days}d"]
        if ret_rel > 0:
            rationale_parts.append(f"{ret_rel} relationship(s) only to Retired CIs")
        if score_reasons:
            rationale_parts.append("signals: " + ", ".join(score_reasons))
    elif verdict == STATUS_ISLAND:
        recommended_action = f"Audit island {cluster_id} ({cluster_size} CIs) for batch retirement"
        rationale_parts = [
            f"Island {cluster_id} of {cluster_size} interconnected CIs with 0 tickets across the entire cluster over {inactive_days}d"
        ]
        if score_reasons:
            rationale_parts.append("signals: " + ", ".join(score_reasons))
    elif verdict == STATUS_ISOLATED_USED:
        recommended_action = "Keep and attach in cmdb_rel_ci (used CI without relationships)"
        rationale_parts = [f"0 active relationships but {recent_cnt} recent/open ticket(s) ({open_cnt} open)"]
    elif verdict == STATUS_PROTECTED:
        recommended_action = f"Keep (recent CI < {grace_days}d)"
        rationale_parts = [f"Created {age_days}d ago (< {grace_days}d grace period)"]
        if act_rel > 0:
            rationale_parts.append(f"{act_rel} active relationship(s)")
    else:
        recommended_action = "Keep (active CI)"
        if recent_cnt > 0 and act_rel > 0:
            rationale_parts = [f"{act_rel} active relationship(s) and {recent_cnt} ticket(s) ({open_cnt} open)"]
        elif act_rel > 0 and cluster_recent > 0:
            rationale_parts = [
                f"{act_rel} active relationship(s) in a component carrying {cluster_recent} recent ticket(s)"
            ]
        else:
            rationale_parts = [f"{act_rel} active relationship(s) to an active external scope"]

    last_t = recent_list[0] if recent_list else hist_map.get(sid)
    last_t_date = (last_t.get("sys_updated_on") or "") if last_t else ""
    last_t_num = (last_t.get("number") or "") if last_t else ""
    last_t_cls = (last_t.get("sys_class_name") or "") if last_t else ""
    if last_t:
        ch = last_t.get("channels") or ([last_t.get("channel")] if last_t.get("channel") else [])
        last_t_channels = ", ".join(c for c in ch if c)
        if not recent_list:
            last_t_channels = f"{last_t_channels} (historical)" if last_t_channels else "historical"
    else:
        last_t_channels = ""

    cls_family = resolve_class_family(ci.get("raw_class_name", ""), ancestors_map, config)
    return {
        **ci,
        "class_family": cls_family,
        "verdict": verdict,
        "retirement_score": score,
        "retirement_priority": priority,
        "recommended_action": recommended_action,
        "caution_flags": " | ".join(caution_flags),
        "rationale": " ; ".join(rationale_parts),
        "cluster_id": cluster_id,
        "cluster_size": cluster_size,
        "cluster_recent_tickets": cluster_recent if act_rel > 0 else recent_cnt,
        "active_rel_count": act_rel,
        "retired_rel_count": ret_rel,
        "external_active_rel_count": ext_rel,
        "recent_ticket_count": recent_cnt,
        "open_ticket_count": open_cnt,
        "last_ticket_date": last_t_date,
        "last_ticket_number": last_t_num,
        "last_ticket_class": last_t_cls,
        "last_ticket_channels": last_t_channels,
        "age_days": age_days if age_days is not None else "",
        "days_since_ci_update": upd_days if upd_days is not None else "",
    }


def _build_island_summaries(
    inactive_island_roots: list[str],
    island_id_by_root: dict[str, str],
    comp_stats: dict[str, dict[str, Any]],
    rows_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    islands_summary: list[dict[str, Any]] = []
    for root in inactive_island_roots:
        cid = island_id_by_root[root]
        members = [rows_by_id[m] for m in comp_stats[root]["members"]]
        if not any(m["verdict"] == STATUS_ISLAND for m in members):
            continue
        islands_summary.append(
            {
                "cluster_id": cid,
                "size": len(members),
                "max_score": max(m["retirement_score"] for m in members),
                "classes": sorted({m["sys_class_name"] for m in members}),
                "support_groups": sorted({m["support_group"] for m in members if m["support_group"]}),
                "members": [
                    {
                        "sys_id": m["sys_id"],
                        "name": m["name"],
                        "sys_class_name": m["sys_class_name"],
                        "operational_status": m["operational_status"],
                        "retirement_score": m["retirement_score"],
                        "snow_url": m["snow_url"],
                    }
                    for m in sorted(members, key=lambda x: (-x["retirement_score"], x["name"].lower()))
                ],
            }
        )
    return islands_summary


def analyze_unused_cis(
    cis: list[dict[str, Any]],
    relationships: list[dict[str, str]],
    tickets_by_ci: dict[str, list[dict[str, Any]]],
    hierarchy: dict[str, dict[str, str]],
    config: dict[str, Any],
    inactive_days: int,
    grace_days: int,
    reference_now: datetime.datetime | None = None,
    has_explicit_class_filter: bool = False,
    historical_last_tickets: dict[str, dict[str, Any]] | None = None,
    historical_checked: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Full analysis: active relationships, 5-channel tickets, inactive islands, verdicts, and scoring."""
    now = reference_now or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    cutoff_dt = now - datetime.timedelta(days=inactive_days)

    ancestors_map = build_class_ancestors(hierarchy)
    scoped_ids = {c["sys_id"] for c in cis if c.get("sys_id")}
    ci_by_id = {c["sys_id"]: c for c in cis if c.get("sys_id")}

    recent_tickets_by_ci, recent_count_by_ci, open_count_by_ci = _aggregate_unused_tickets(
        tickets_by_ci, scoped_ids, cutoff_dt
    )
    active_neighbors_in_scope, active_rel_count, retired_rel_count, external_active_rel_count = (
        _build_unused_rel_graph(relationships, scoped_ids)
    )
    root_by_ci, comp_stats, inactive_island_roots, island_id_by_root = _find_inactive_islands(
        scoped_ids,
        ci_by_id,
        active_neighbors_in_scope,
        active_rel_count,
        external_active_rel_count,
        recent_count_by_ci,
        open_count_by_ci,
    )

    params = _prepare_unused_scoring_params(config.get("scoring", {}))
    hist_map = historical_last_tickets or {}
    analyzed_rows: list[dict[str, Any]] = []
    verdict_counts: dict[str, int] = collections.Counter()
    family_counts: dict[str, dict[str, int]] = collections.defaultdict(lambda: collections.Counter())
    priority_counts: dict[str, int] = collections.Counter()

    for ci in cis:
        sid = ci["sys_id"]
        act_rel = int(active_rel_count[sid])
        comp_root = root_by_ci.get(sid, "") if act_rel > 0 else ""
        row = _score_unused_ci(
            ci,
            now=now,
            inactive_days=inactive_days,
            grace_days=grace_days,
            act_rel=act_rel,
            ret_rel=int(retired_rel_count[sid]),
            ext_rel=int(external_active_rel_count[sid]),
            recent_list=recent_tickets_by_ci.get(sid, []),
            recent_cnt=int(recent_count_by_ci.get(sid, 0)),
            open_cnt=int(open_count_by_ci.get(sid, 0)),
            comp_root=comp_root,
            c_stat=comp_stats.get(comp_root) if comp_root else None,
            cluster_id=island_id_by_root.get(comp_root, ""),
            params=params,
            hist_map=hist_map,
            ancestors_map=ancestors_map,
            config=config,
        )
        verdict = row["verdict"]
        verdict_counts[verdict] += 1
        family_counts[row["class_family"]]["total"] += 1
        if verdict in (STATUS_RETIRE, STATUS_ISLAND):
            family_counts[row["class_family"]]["candidates"] += 1
            priority_counts[row["retirement_priority"]] += 1
        analyzed_rows.append(row)

    rows_by_id = {r["sys_id"]: r for r in analyzed_rows}
    islands_summary = _build_island_summaries(inactive_island_roots, island_id_by_root, comp_stats, rows_by_id)

    verdict_order = {v: idx for idx, v in enumerate(ALL_VERDICTS)}
    analyzed_rows.sort(
        key=lambda r: (
            verdict_order.get(r["verdict"], 99),
            -r["retirement_score"],
            r["class_family"],
            r["name"].lower(),
        )
    )

    stats = {
        "total_cis": len(analyzed_rows),
        "inactive_days": inactive_days,
        "grace_days": grace_days,
        "historical_checked": bool(historical_checked),
        "reference_now_utc": now.strftime("%Y-%m-%d %H:%M:%S"),
        "cutoff_utc": cutoff_dt.strftime("%Y-%m-%d %H:%M:%S"),
        "verdict_counts": {v: int(verdict_counts.get(v, 0)) for v in ALL_VERDICTS},
        "candidates_count": int(verdict_counts.get(STATUS_RETIRE, 0) + verdict_counts.get(STATUS_ISLAND, 0)),
        "islands_count": len(islands_summary),
        "priority_counts": {
            "High": int(priority_counts.get("High", 0)),
            "Medium": int(priority_counts.get("Medium", 0)),
            "To Validate": int(priority_counts.get("To Validate", 0)),
        },
        "family_counts": {k: dict(v) for k, v in sorted(family_counts.items())},
        "class_counts": dict(collections.Counter(r["sys_class_name"] for r in analyzed_rows).most_common()),
        "support_group_candidates": dict(
            collections.Counter(
                (r["support_group"] or "(Unassigned)")
                for r in analyzed_rows
                if r["verdict"] in (STATUS_RETIRE, STATUS_ISLAND)
            ).most_common(20)
        ),
    }
    return analyzed_rows, islands_summary, stats


def run_unused_audit(
    all_cis_by_id: dict[str, dict[str, Any]],
    unused_scope_ids: list[str],
    relationships: list[dict[str, Any]],
    tickets_by_ci: dict[str, list[dict[str, Any]]],
    hierarchy: dict[str, dict[str, str]],
    config: dict[str, Any],
    *,
    inactive_days: int = 365,
    grace_days: int = 90,
    reference_now: datetime.datetime | None = None,
    has_explicit_class_filter: bool = False,
    snow_client: ServiceNowOAuthClient | None = None,
    is_live_servicenow: bool = False,
    ticket_mode: str = "auto",
    no_historical_stats: bool = False,
    lookup_last_ticket: bool = False,
    lookup_limit: int = 500,
    workers: int = 4,
    historical_last_tickets: dict[str, dict[str, Any]] | None = None,
    historical_checked: bool = False,
    logger: ProgressLogger | None = None,
) -> dict[str, Any]:
    """Full entry point for the Unused CIs audit (with optional historical enrichment)."""
    ci_rows, edges = extract_unused_inputs_from_unified(all_cis_by_id, unused_scope_ids, relationships)
    hist_map = dict(historical_last_tickets or {})
    hist_flag = bool(historical_checked)
    warnings: list[str] = []

    rows, islands, stats = analyze_unused_cis(
        cis=ci_rows,
        relationships=edges,
        tickets_by_ci=tickets_by_ci,
        hierarchy=hierarchy,
        config=config,
        inactive_days=inactive_days,
        grace_days=grace_days,
        reference_now=reference_now,
        has_explicit_class_filter=has_explicit_class_filter,
        historical_last_tickets=hist_map,
        historical_checked=hist_flag,
    )

    if is_live_servicenow and snow_client is not None:
        candidate_ids = [r["sys_id"] for r in rows if r["verdict"] in (STATUS_RETIRE, STATUS_ISLAND)]
        if candidate_ids:
            need_recompute = False
            if not no_historical_stats and ticket_mode != "table":
                if logger:
                    logger.log(f"  Historical stats check on {len(candidate_ids)} candidate(s)...")
                hist_stats, hist_warns, hist_ok = fetch_historical_ticket_stats_for_candidates(
                    snow_client, candidate_ids, workers=workers, logger=logger
                )
                warnings.extend(hist_warns)
                if hist_ok:
                    hist_map.update(hist_stats)
                    hist_flag = True
                    need_recompute = True

            if lookup_last_ticket:
                known_ids = set(hist_map.keys()) if hist_flag else None
                if logger:
                    tgt_cnt = len(known_ids) if known_ids is not None else len(candidate_ids)
                    logger.log(f"  Detailed last historical ticket lookup ({min(tgt_cnt, lookup_limit)} max)...")
                detailed_hist, lkp_warns = lookup_last_historical_ticket(
                    snow_client,
                    candidate_ids,
                    limit=lookup_limit,
                    workers=workers,
                    logger=logger,
                    known_historical_ids=known_ids,
                )
                warnings.extend(lkp_warns)
                hist_map.update(detailed_hist)
                hist_flag = True
                need_recompute = True

            if need_recompute:
                rows, islands, stats = analyze_unused_cis(
                    cis=ci_rows,
                    relationships=edges,
                    tickets_by_ci=tickets_by_ci,
                    hierarchy=hierarchy,
                    config=config,
                    inactive_days=inactive_days,
                    grace_days=grace_days,
                    reference_now=reference_now,
                    has_explicit_class_filter=has_explicit_class_filter,
                    historical_last_tickets=hist_map,
                    historical_checked=hist_flag,
                )

    return {
        "rows": rows,
        "islands": islands,
        "stats": stats,
        "historical_last_tickets": hist_map,
        "historical_checked": hist_flag,
        "warnings": warnings,
    }
