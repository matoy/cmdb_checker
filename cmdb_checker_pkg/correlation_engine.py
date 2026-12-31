#!/usr/bin/env python3
"""Cross-audit correlation engine and global CMDB health score calculation."""

from __future__ import annotations

import collections
from typing import Any

from .relations_engine import is_actionable_lifecycle_category
from .unused_engine import STATUS_ISLAND, STATUS_ISOLATED_USED, STATUS_RETIRE


MULTI_ANOMALY_CSV_COLUMNS = [
    "cross_priority_score",
    "axes_count",
    "axes_impacted",
    "combined_recommendation",
    "ci_sys_id",
    "ci_name",
    "sys_class_name",
    "operational_status",
    "support_group",
    "owned_by",
    "relations_summary",
    "duplicates_summary",
    "unused_summary",
    "snow_url",
]


def _health_grade(score: float) -> str:
    if score >= 90.0:
        return "A"
    if score >= 75.0:
        return "B"
    if score >= 60.0:
        return "C"
    if score >= 45.0:
        return "D"
    return "E"


def compute_health_score(
    enabled_checks: set[str],
    relations_result: dict[str, Any] | None,
    duplicates_result: dict[str, Any] | None,
    unused_result: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute a transparent, dynamically reweighted CMDB health score (0-100) based on active axes."""
    axes: dict[str, dict[str, Any]] = {}

    if "relations" in enabled_checks and relations_result is not None:
        m_meta = relations_result.get("model_meta") or {}
        lc_stats = relations_result.get("lifecycle_stats") or {}
        rel_stats = relations_result.get("rel_stats") or {}

        active_model_cis = int(m_meta.get("active_cis", 0))
        core_impacted = int(lc_stats.get("distinct_core_impacted_cis", 0))
        if active_model_cis > 0:
            lc_conf = max(0.0, min(100.0, 100.0 * (1.0 - core_impacted / active_model_cis)))
        else:
            lc_conf = 100.0

        rel_conf = float(rel_stats.get("compliance_rate_pct", 100.0))
        sub_score = round(0.5 * lc_conf + 0.5 * rel_conf, 1)
        axes["relations"] = {
            "label": "Relations & Lifecycle",
            "score": sub_score,
            "grade": _health_grade(sub_score),
            "lifecycle_conformity_pct": round(lc_conf, 1),
            "relation_conformity_pct": round(rel_conf, 1),
            "formula": (
                f"50% lifecycle conformity ({round(lc_conf, 1)}%: {core_impacted}/{active_model_cis} active CIs with LC-* / FLD-* / STR-* anomalies) "
                f"+ 50% cmdb_rel_ci compliance ({round(rel_conf, 1)}%)"
            ),
        }

    if "duplicates" in enabled_checks and duplicates_result is not None:
        d_stats = duplicates_result.get("stats") or {}
        groups = duplicates_result.get("enriched_groups") or []
        non_master_keys: set[str] = set()
        for g in groups:
            for mem in g.get("members") or []:
                if not mem.get("is_recommended_master"):
                    key = mem.get("sys_id") or f"line:{mem.get('csv_line')}"
                    non_master_keys.add(str(key))
        app_rows_cnt = max(1, int(d_stats.get("app_relevant_rows", 0)))
        sub_score = round(max(0.0, min(100.0, 100.0 * (1.0 - len(non_master_keys) / app_rows_cnt))), 1)
        axes["duplicates"] = {
            "label": "Application Uniqueness (Duplicates)",
            "score": sub_score,
            "grade": _health_grade(sub_score),
            "non_master_duplicate_cis": len(non_master_keys),
            "app_relevant_rows": int(d_stats.get("app_relevant_rows", 0)),
            "formula": f"100 × (1 - {len(non_master_keys)} non-master duplicates / {app_rows_cnt} application CIs)",
        }

    if "unused" in enabled_checks and unused_result is not None:
        u_stats = unused_result.get("stats") or {}
        candidates = int(u_stats.get("candidates_count", 0))
        total_u = max(1, int(u_stats.get("total_cis", 0)))
        sub_score = round(max(0.0, min(100.0, 100.0 * (1.0 - candidates / total_u))), 1)
        axes["unused"] = {
            "label": "CI Hygiene & Utilization",
            "score": sub_score,
            "grade": _health_grade(sub_score),
            "candidates_count": candidates,
            "total_unused_scope": int(u_stats.get("total_cis", 0)),
            "formula": f"100 × (1 - {candidates} retirement candidates / {total_u} analyzed CIs)",
        }

    if axes:
        global_score = round(sum(a["score"] for a in axes.values()) / len(axes), 1)
    else:
        global_score = 100.0

    return {
        "global_score": global_score,
        "grade": _health_grade(global_score),
        "axes": axes,
        "enabled_axes_count": len(axes),
    }


def _collect_ci_signals(
    all_cis_by_id: dict[str, dict[str, Any]],
    relations_result: dict[str, Any] | None,
    duplicates_result: dict[str, Any] | None,
    unused_result: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Index signals from all 3 engines by sys_id (with csv_line fallback for CSV duplicates)."""
    ci_meta_lookup: dict[str, dict[str, Any]] = dict(all_cis_by_id)
    signals_by_ci: dict[str, dict[str, Any]] = collections.defaultdict(
        lambda: {
            "lifecycle": [],
            "relations": [],
            "duplicates": [],
            "missing_csdm": [],
            "unused": None,
        }
    )

    if relations_result is not None:
        for f in relations_result.get("lifecycle_findings") or []:
            sid = f.get("ci_sys_id") or ""
            if not sid:
                continue
            signals_by_ci[sid]["lifecycle"].append(
                {
                    "finding_id": f["finding_id"],
                    "rule_id": f["rule_id"],
                    "severity": f["severity"],
                    "category": f["category"],
                    "action_type": f["action_type"],
                }
            )
        for f in relations_result.get("relation_findings") or []:
            if f.get("rule_id") == "REL-OUT-OF-SCOPE":
                continue
            for role, id_key, other_key in (
                ("parent", "parent_sys_id", "child_name"),
                ("child", "child_sys_id", "parent_name"),
            ):
                sid = f.get(id_key) or ""
                if not sid:
                    continue
                signals_by_ci[sid]["relations"].append(
                    {
                        "finding_id": f["finding_id"],
                        "rule_id": f["rule_id"],
                        "severity": f["severity"],
                        "role": role,
                        "other_name": f.get(other_key, ""),
                        "rel_sys_id": f.get("rel_sys_id", ""),
                    }
                )

    if duplicates_result is not None:
        for g in duplicates_result.get("enriched_groups") or []:
            for mem in g.get("members") or []:
                sid = mem.get("sys_id") or f"csv:{mem.get('csv_line')}"
                if sid not in ci_meta_lookup:
                    ci_meta_lookup[sid] = {
                        "sys_id": mem.get("sys_id", ""),
                        "name": mem.get("clean_name") or mem.get("name", ""),
                        "sys_class_name": mem.get("sys_class_name", ""),
                        "operational_status": mem.get("operational_status", ""),
                        "support_group": mem.get("support_group", ""),
                        "managed_by_group": mem.get("managed_by_group", ""),
                        "owned_by": mem.get("owned_by", ""),
                        "snow_url": mem.get("snow_url", ""),
                    }
                signals_by_ci[sid]["duplicates"].append(
                    {
                        "group_id": g["group_id"],
                        "canonical_app": g["canonical_app"],
                        "category": g["category"],
                        "is_master": bool(mem.get("is_recommended_master")),
                        "master_score": mem.get("master_score", 0),
                        "recommended_action": mem.get("recommended_action", ""),
                    }
                )
        for mrel in duplicates_result.get("missing_relations") or []:
            bs_id = mrel.get("bs_sys_id") or ""
            if bs_id:
                signals_by_ci[bs_id]["missing_csdm"].append(
                    {"bs_name": mrel.get("bs_name", ""), "ba_names": mrel.get("ba_names", [])}
                )

    if unused_result is not None:
        for r in unused_result.get("rows") or []:
            sid = r.get("sys_id") or ""
            if not sid:
                continue
            verdict = r.get("verdict", "")
            v_code = int(verdict.split()[0]) if verdict and verdict[0].isdigit() else 5
            signals_by_ci[sid]["unused"] = {
                "verdict": verdict,
                "verdict_code": v_code,
                "retirement_score": int(r.get("retirement_score", 0)),
                "retirement_priority": r.get("retirement_priority", "—"),
                "cluster_id": r.get("cluster_id", ""),
                "active_rel_count": int(r.get("active_rel_count", 0)),
                "recent_ticket_count": int(r.get("recent_ticket_count", 0)),
            }

    return ci_meta_lookup, signals_by_ci


def _build_ci_badges(
    lc_core: list[dict[str, Any]],
    lc_info: list[dict[str, Any]],
    rel_list: list[dict[str, Any]],
    dup_list: list[dict[str, Any]],
    u_info: dict[str, Any] | None,
) -> list[dict[str, str]]:
    """Build cross-audit correlation badges for one CI."""
    badges: list[dict[str, str]] = []
    if lc_core:
        top_lc = lc_core[0]
        tone = "crit" if top_lc["severity"] == "Critical" else ("high" if top_lc["severity"] == "High" else "med")
        badges.append(
            {
                "axis": "relations",
                "tab": "relations",
                "tone": tone,
                "label": f"{top_lc['category']}: {top_lc['rule_id']} ({top_lc['severity']})",
            }
        )
    elif lc_info:
        badges.append(
            {
                "axis": "relations",
                "tab": "relations",
                "tone": "info",
                "label": f"Orphan: {lc_info[0]['rule_id']}",
            }
        )

    if rel_list:
        badges.append(
            {
                "axis": "relations",
                "tab": "relations",
                "tone": "high",
                "label": f"Relations: {len(rel_list)} anomaly(ies)",
            }
        )

    if dup_list:
        d0 = dup_list[0]
        if d0["is_master"]:
            badges.append(
                {
                    "axis": "duplicates",
                    "tab": "duplicates",
                    "tone": "master",
                    "label": f"Duplicate {d0['group_id']} (Master)",
                }
            )
        else:
            lvl = d0["category"].split()[0] if d0["category"] else "1"
            badges.append(
                {
                    "axis": "duplicates",
                    "tab": "duplicates",
                    "tone": "crit" if lvl == "1" else "med",
                    "label": f"Duplicate {d0['group_id']} (Lvl {lvl})",
                }
            )

    if u_info is not None:
        vc = u_info["verdict_code"]
        if vc == 1:
            badges.append(
                {
                    "axis": "unused",
                    "tab": "unused",
                    "tone": "crit",
                    "label": f"Retire rec. ({u_info['retirement_score']})",
                }
            )
        elif vc == 2:
            badges.append(
                {
                    "axis": "unused",
                    "tab": "unused",
                    "tone": "high",
                    "label": f"Island {u_info['cluster_id']} ({u_info['retirement_score']})",
                }
            )
        elif vc == 3:
            badges.append(
                {
                    "axis": "unused",
                    "tab": "unused",
                    "tone": "med",
                    "label": "Isolated but used",
                }
            )
    return badges


def _update_support_group_rollup(
    sg_bucket: dict[str, Any],
    sid: str,
    lc_core: list[dict[str, Any]],
    lc_info: list[dict[str, Any]],
    rel_list: list[dict[str, Any]],
    dup_list: list[dict[str, Any]],
    u_info: dict[str, Any] | None,
) -> None:
    has_any_issue = bool(lc_core or lc_info or rel_list or dup_list or (u_info and u_info["verdict_code"] in (1, 2, 3)))
    if has_any_issue:
        sg_bucket["ci_ids"].add(sid)
    sg_bucket["lifecycle_count"] += len(lc_core)
    sg_bucket["orphans_info_count"] += len(lc_info)
    sg_bucket["relations_count"] += len(rel_list)
    if dup_list:
        sg_bucket["duplicates_count"] += 1
    if u_info:
        if u_info["verdict_code"] in (1, 2):
            sg_bucket["unused_candidates_count"] += 1
        elif u_info["verdict_code"] == 3:
            sg_bucket["unused_isolated_used_count"] += 1
    if any(x["severity"] == "Critical" for x in lc_core):
        sg_bucket["critical_count"] += 1
    if u_info and u_info["verdict_code"] in (1, 2) and u_info["retirement_priority"] == "High":
        sg_bucket["critical_count"] += 1
    if dup_list and not dup_list[0]["is_master"] and dup_list[0]["category"].startswith("1"):
        sg_bucket["critical_count"] += 1


def _build_multi_anomaly_entry(
    sid: str,
    ci: dict[str, Any],
    sg_name: str,
    axes_impacted: list[str],
    lc_core: list[dict[str, Any]],
    rel_list: list[dict[str, Any]],
    dup_list: list[dict[str, Any]],
    u_info: dict[str, Any] | None,
    badges: list[dict[str, str]],
) -> dict[str, Any]:
    """Build priority-scored multi-anomaly summary row for a CI impacted across >= 2 axes."""
    rel_anom = bool(lc_core or rel_list)
    c_score = 30 * len(axes_impacted)
    if any(x["severity"] == "Critical" for x in lc_core):
        c_score += 20
    elif lc_core or rel_list:
        c_score += 10
    if dup_list and not dup_list[0]["is_master"]:
        c_score += 15 if dup_list[0]["category"].startswith("1") else 8
    if u_info:
        if u_info["verdict_code"] == 1:
            c_score += round(u_info["retirement_score"] * 0.25)
        elif u_info["verdict_code"] == 2:
            c_score += round(u_info["retirement_score"] * 0.20)
        elif u_info["verdict_code"] == 3:
            c_score += 10
    c_score = max(0, min(100, c_score))

    is_dup_non_master = bool(dup_list and not dup_list[0]["is_master"])
    if is_dup_non_master and u_info and u_info["verdict_code"] in (1, 2):
        comb_rec = "High-Confidence Retirement Quick-Win (Non-master Duplicate + Unused)"
    elif is_dup_non_master and any("RET" in x["rule_id"] for x in lc_core):
        comb_rec = "Obsolete Duplicate to Retire & Clean Up (Lifecycle + Duplicate)"
    elif u_info and u_info["verdict_code"] == 3 and rel_anom:
        comb_rec = "Priority CMDB Attachment (Used CI but Isolated / Relationship Anomaly)"
    elif u_info and u_info["verdict_code"] in (1, 2) and rel_anom:
        comb_rec = "Retirement & Relationship Cleanup Audit (Unused + Relation/Lifecycle Anomaly)"
    elif is_dup_non_master and rel_anom:
        comb_rec = "Fix Relationships & Merge into Master CI"
    else:
        comb_rec = "Multi-axis review required (" + " + ".join(axes_impacted) + ")"

    rel_sum = ", ".join(
        [*(f"{x['rule_id']} ({x['severity']})" for x in lc_core), *(f"{x['rule_id']} ({x['role']})" for x in rel_list[:3])]
    )
    dup_sum = ", ".join(
        f"{d['group_id']} [{'Master' if d['is_master'] else 'Action needed'}]" for d in dup_list
    )
    unused_sum = (
        f"{u_info['verdict']} (score {u_info['retirement_score']})"
        + (f" [{u_info['cluster_id']}]" if u_info.get("cluster_id") else "")
        if u_info
        else ""
    )

    return {
        "ci_sys_id": ci.get("sys_id") or sid,
        "ci_name": ci.get("name") or sid,
        "sys_class_name": ci.get("sys_class_name", ""),
        "raw_class_name": ci.get("raw_class_name", ""),
        "operational_status": ci.get("operational_status", ""),
        "support_group": sg_name if sg_name != "(Unassigned)" else "",
        "owned_by": ci.get("owned_by", ""),
        "snow_url": ci.get("snow_url", ""),
        "axes_count": len(axes_impacted),
        "axes_impacted": " + ".join(axes_impacted),
        "axes_list": axes_impacted,
        "cross_priority_score": c_score,
        "combined_recommendation": comb_rec,
        "relations_summary": rel_sum,
        "duplicates_summary": dup_sum,
        "unused_summary": unused_sum,
        "badges": badges,
    }


def compute_cross_audit_correlations(
    all_cis_by_id: dict[str, dict[str, Any]],
    relations_result: dict[str, Any] | None,
    duplicates_result: dict[str, Any] | None,
    unused_result: dict[str, Any] | None,
    enabled_checks: set[str],
) -> dict[str, Any]:
    """Cross-reference results from all 3 engines by ci_sys_id; compute badges, multi-anomalies, and global health score."""
    health = compute_health_score(enabled_checks, relations_result, duplicates_result, unused_result)
    ci_meta_lookup, signals_by_ci = _collect_ci_signals(
        all_cis_by_id, relations_result, duplicates_result, unused_result
    )

    badges_by_ci: dict[str, list[dict[str, str]]] = {}
    multi_anomaly_cis: list[dict[str, Any]] = []
    sg_acc: dict[str, dict[str, Any]] = collections.defaultdict(
        lambda: {
            "support_group": "",
            "ci_ids": set(),
            "lifecycle_count": 0,
            "orphans_info_count": 0,
            "relations_count": 0,
            "duplicates_count": 0,
            "unused_candidates_count": 0,
            "unused_isolated_used_count": 0,
            "multi_anomaly_count": 0,
            "critical_count": 0,
        }
    )

    for sid, sig in signals_by_ci.items():
        ci = ci_meta_lookup.get(sid) or {}
        sg_name = (ci.get("support_group") or ci.get("managed_by_group") or "(Unassigned)").strip()
        sg_bucket = sg_acc[sg_name]
        sg_bucket["support_group"] = sg_name

        lc_list = sig["lifecycle"]
        lc_core = [x for x in lc_list if is_actionable_lifecycle_category(x["category"])]
        lc_info = [x for x in lc_list if not is_actionable_lifecycle_category(x["category"])]
        rel_list = sig["relations"]
        dup_list = sig["duplicates"]
        u_info = sig["unused"]

        badges = _build_ci_badges(lc_core, lc_info, rel_list, dup_list, u_info)
        if badges:
            badges_by_ci[sid] = badges

        _update_support_group_rollup(sg_bucket, sid, lc_core, lc_info, rel_list, dup_list, u_info)

        axes_impacted: list[str] = []
        if lc_core or rel_list:
            axes_impacted.append("Relations / Lifecycle")
        if dup_list:
            axes_impacted.append("Duplicates")
        if u_info and u_info["verdict_code"] in (1, 2, 3):
            axes_impacted.append("Unused CIs")

        if len(axes_impacted) >= 2:
            sg_bucket["multi_anomaly_count"] += 1
            multi_anomaly_cis.append(
                _build_multi_anomaly_entry(sid, ci, sg_name, axes_impacted, lc_core, rel_list, dup_list, u_info, badges)
            )

    multi_anomaly_cis.sort(key=lambda r: (-r["axes_count"], -r["cross_priority_score"], r["ci_name"].lower()))

    support_group_rollup: list[dict[str, Any]] = []
    for sg_name, b in sg_acc.items():
        total_imp = len(b["ci_ids"])
        if total_imp == 0:
            continue
        support_group_rollup.append(
            {
                "support_group": sg_name,
                "total_cis_impacted": total_imp,
                "lifecycle_count": b["lifecycle_count"],
                "orphans_info_count": b["orphans_info_count"],
                "relations_count": b["relations_count"],
                "duplicates_count": b["duplicates_count"],
                "unused_candidates_count": b["unused_candidates_count"],
                "unused_isolated_used_count": b["unused_isolated_used_count"],
                "multi_anomaly_count": b["multi_anomaly_count"],
                "critical_count": b["critical_count"],
            }
        )
    support_group_rollup.sort(
        key=lambda r: (-r["critical_count"], -r["multi_anomaly_count"], -r["total_cis_impacted"], r["support_group"].lower())
    )

    return {
        "health_score": health,
        "signals_by_ci": dict(signals_by_ci),
        "badges_by_ci": badges_by_ci,
        "multi_anomaly_cis": multi_anomaly_cis,
        "support_group_rollup": support_group_rollup,
    }
