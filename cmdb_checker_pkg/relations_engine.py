#!/usr/bin/env python3
"""Lifecycle (Retired) and Relationship Conformity (cmdb_rel_ci) audit engine."""

from __future__ import annotations

import collections
import difflib
import json
import re
from pathlib import Path
from typing import Any

from .servicenow_client import (
    assign_logical_classes,
    build_snow_ci_url,
    is_retired_status,
)


SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Info": 3,
}

STRUCTURE_CHECK_CATEGORY = "Structure Check"
ACTIONABLE_LIFECYCLE_CATEGORIES = {"Lifecycle", "Field Check", STRUCTURE_CHECK_CATEGORY}


def is_actionable_lifecycle_category(category: str) -> bool:
    """Return True for actionable lifecycle or field compliance categories."""
    return category in ACTIONABLE_LIFECYCLE_CATEGORIES

LIFECYCLE_CSV_COLUMNS = [
    "finding_id",
    "rule_id",
    "rule_label",
    "category",
    "severity",
    "action_type",
    "ci_sys_id",
    "ci_name",
    "logical_class",
    "ci_class_label",
    "ci_raw_class",
    "operational_status",
    "support_group",
    "managed_by_group",
    "owned_by",
    "sys_updated_on",
    "snow_url",
    "related_total",
    "related_retired_count",
    "related_active_count",
    "related_retired_names",
    "related_active_names",
    "detail",
    "recommended_action",
]

RELATIONS_CSV_COLUMNS = [
    "finding_id",
    "rule_id",
    "rule_label",
    "severity",
    "rel_sys_id",
    "rel_snow_url",
    "actual_type",
    "expected_rule",
    "parent_sys_id",
    "parent_name",
    "parent_logical_class",
    "parent_class_label",
    "parent_status",
    "parent_support_group",
    "parent_snow_url",
    "child_sys_id",
    "child_name",
    "child_logical_class",
    "child_class_label",
    "child_status",
    "child_support_group",
    "child_snow_url",
    "endpoints_status_mix",
    "detail",
    "recommended_action",
]

RULE_DESCRIPTIONS = {
    "LC-BA-ALL-BS-RET": "Active Business Application whose linked Business Services are all Retired",
    "LC-BS-NO-BA": "Active Business Service without any linked Business Application",
    "LC-BS-ALL-BA-RET": "Active Business Service whose linked Business Applications are all Retired",
    "LC-BS-MIXED-BA-RET": "Active Business Service linked to at least one Retired Business Application (mixed)",
    "LC-BS-ALL-SRV-RET": "Active Business Service whose linked Servers are all Retired",
    "LC-INFRA-ALL-BS-RET": "Active Server / Network Device / Cloud Resource whose linked Business Services are all Retired",
    "LC-INFRA-MIXED-BS-RET": "Active Server / Network Device / Cloud Resource linked to at least one Retired Business Service (mixed)",
    "LC-DB-ALL-SRV-RET": "Active Database whose linked hosts (Server / Cloud Resource) are all Retired",
    "LC-DB-MIXED-SRV-RET": "Active Database linked to at least one Retired host (Server / Cloud Resource) (mixed)",
    "LC-DI-ALL-BA-RET": "Active Data Interface whose linked Business Applications are all Retired",
    "LC-DI-MIXED-BA-RET": "Active Data Interface linked to at least one Retired Business Application (mixed)",
    "LC-LBS-ALL-BS-RET": "Active Load Balancer Service whose linked Business Services are all Retired",
    "LC-LBS-MIXED-BS-RET": "Active Load Balancer Service linked to at least one Retired Business Service (mixed)",
    "LC-LBS-ALL-POOL-RET": "Active Load Balancer Service whose linked Load Balancer Pools are all Retired",
    "LC-LBS-MIXED-POOL-RET": "Active Load Balancer Service linked to at least one Retired Load Balancer Pool (mixed)",
    "LC-LBP-ALL-LBS-RET": "Active Load Balancer Pool whose linked Load Balancer Services are all Retired",
    "LC-LBP-MIXED-LBS-RET": "Active Load Balancer Pool linked to at least one Retired Load Balancer Service (mixed)",
    "LC-LBP-ALL-INFRA-RET": "Active Load Balancer Pool whose child members (Server / Cloud Resource / LB Service) are all Retired",
    "LC-LBP-MIXED-INFRA-RET": "Active Load Balancer Pool linked to at least one Retired child member (Server / Cloud Resource / LB Service) (mixed)",
    "LC-INFRA-ALL-LBP-RET": "Active Server / Cloud Resource / LB Service (without direct BS) whose parent Load Balancer Pools are all Retired",
    "LC-INFRA-MIXED-LBP-RET": "Active Server / Cloud Resource / LB Service linked to at least one Retired parent Load Balancer Pool (mixed)",
    "STR-INFRA-NO-PARENT": "Active Server / Cloud Resource without a parent Business Service or LB Pool, or Network Device without a parent Business Service or stack",
    "STR-DB-NO-HOST": "Active Database without a hosting Server or Cloud Resource",
    "STR-DI-NO-BA": "Active Data Interface without a linked Business Application",
    "STR-LBS-NO-PARENT": "Active Load Balancer Service without a parent Business Service or Load Balancer Pool",
    "STR-LBP-NO-PARENT": "Active Load Balancer Pool without a parent Load Balancer Service",
    "STR-NO-CHILD": "Active LB Service / LB Pool without any child of an allowed class (expected: LB Service → LB Pool; LB Pool → LB Service / Server / Cloud Resource)",
    "STR-INVALID-CHILD": "Active LB Service / LB Pool with child relationship(s) to a class not allowed by the schema",
    "STR-INVALID-PARENT": "Active LB Service / LB Pool with parent relationship(s) from a class not allowed by the schema (expected: Business Service / LB Pool → LB Service; LB Service → LB Pool)",
    "LC-LB-REF-RET": "Active LB Service / LB Pool whose load_balancer field references a Retired or missing CI",
    "FLD-LB-MISSING": "Active LB Service / LB Pool missing an associated Load Balancer (load_balancer field empty)",
    "FLD-LB-MISMATCH": "Active LB Pool / LB Service whose load_balancer differs from its parent active LB Service / LB Pool",
    "FLD-LB-WRONG-CLASS": "Active LB Service / LB Pool whose load_balancer references a CI outside allowed classes (Network Device / Cloud Resource)",
    "FLD-LB-WRONG-TYPE": "Active LB Service / LB Pool whose load_balancer references a Network Device / Cloud Resource of a non load-balancer type",
    "FLD-SG-NOT-ASSIGNABLE": "Active CI whose support_group cannot receive ticket assignments (inactive group, type without itsm, or no active member)",
    "REL-REVERSED-DIR": "Relationship with valid type but reversed Parent ↔ Child direction",
    "REL-WRONG-TYPE": "Relationship with wrong type for the class pair",
    "REL-WRONG-TYPE-AND-DIR": "Relationship with wrong type and reversed Parent ↔ Child direction",
    "REL-FORBIDDEN-PAIR": "Direct relationship between two model classes not allowed by the schema",
    "REL-DUPLICATE": "Exact duplicate relationship (same parent, same child, same type)",
    "REL-OUT-OF-SCOPE": "Relationship pointing to a class outside the relations model",
}


def load_relations_model(model_path: Path) -> dict[str, Any]:
    """Load and validate the JSON classes & relationships model file."""
    if not model_path.exists():
        raise FileNotFoundError(f"Relations model not found: {model_path}")
    data = json.loads(model_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "classes" not in data or "allowed_relations" not in data:
        raise ValueError(f"Invalid relations model format in {model_path}")
    return data


def normalize_rel_type(rel_type: str) -> str:
    """Normalize a ServiceNow relationship type label for comparison."""
    return " ".join((rel_type or "").replace("\xa0", " ").strip().split()).lower()


def extract_model_cis_from_unified(
    all_cis_by_id: dict[str, dict[str, Any]],
    model: dict[str, Any],
    ancestors_map: dict[str, list[str]] | None = None,
    fqdn: str = "",
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Extract the subset of CIs belonging to the 7 classes defined in the model."""
    assign_logical_classes(all_cis_by_id, model, ancestors_map or {})
    classes_cfg = model.get("classes") or {}
    retired_raw = str(model.get("retired_operational_status_raw", "6"))

    model_cis_by_id: dict[str, dict[str, Any]] = {}
    per_logical_class: dict[str, dict[str, Any]] = {
        lc: {
            "label": str(cfg.get("label") or lc),
            "table": str(cfg.get("table") or ""),
            "include_subclasses": bool(cfg.get("include_subclasses", True)),
            "total": 0,
            "active": 0,
            "retired": 0,
        }
        for lc, cfg in classes_cfg.items()
    }
    per_raw_class: collections.Counter[str] = collections.Counter()

    for sid, ci in all_cis_by_id.items():
        lc = (ci.get("logical_class") or "").strip()
        if not lc or lc not in classes_cfg:
            continue
        retired = bool(ci.get("is_retired")) or is_retired_status(
            ci.get("operational_status_raw", ""),
            ci.get("operational_status", ""),
            retired_raw=retired_raw,
        )
        entry = dict(ci)
        entry["is_retired"] = retired
        if not entry.get("logical_label"):
            entry["logical_label"] = str(classes_cfg[lc].get("label") or lc)
        model_cis_by_id[sid] = entry

        per_raw_class[entry.get("raw_class_name", "")] += 1
        bucket = per_logical_class[lc]
        bucket["total"] += 1
        if retired:
            bucket["retired"] += 1
        else:
            bucket["active"] += 1

    total_cis = len(model_cis_by_id)
    retired_cis = sum(1 for c in model_cis_by_id.values() if c["is_retired"])
    meta = {
        "fqdn": fqdn,
        "total_cis": total_cis,
        "active_cis": total_cis - retired_cis,
        "retired_cis": retired_cis,
        "per_logical_class": per_logical_class,
        "per_raw_class": dict(per_raw_class),
    }
    return model_cis_by_id, meta


def _format_ci_names(cis: list[dict[str, Any]], max_items: int = 12) -> str:
    ordered = sorted(cis, key=lambda c: (c.get("name", ""), c.get("sys_id", "")))
    names = [f"{c.get('name') or c.get('sys_id')} ({c.get('operational_status') or 'N/A'})" for c in ordered]
    if len(names) > max_items:
        extra = len(names) - max_items
        return " | ".join(names[:max_items]) + f" (+{extra} more)"
    return " | ".join(names)


def _make_lifecycle_finding(
    ci: dict[str, Any],
    rule_id: str,
    category: str,
    severity: str,
    action_type: str,
    related_all: list[dict[str, Any]],
    detail: str,
    recommended_action: str,
    pair_rels: dict[tuple[str, str], list[dict[str, str]]] | None = None,
    extra_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    retired_list = [x for x in related_all if x.get("is_retired")]
    active_list = [x for x in related_all if not x.get("is_retired")]
    retired_rel_ids: list[dict[str, str]] = []
    if pair_rels is not None and retired_list:
        seen_rel_ids: set[str] = set()
        for other in sorted(retired_list, key=lambda x: (x.get("name", ""), x.get("sys_id", ""))):
            key = (ci["sys_id"], other["sys_id"])
            for rel_info in pair_rels.get(key, []):
                rsid = rel_info.get("rel_sys_id", "")
                if rsid and rsid not in seen_rel_ids:
                    seen_rel_ids.add(rsid)
                    retired_rel_ids.append(
                        {
                            "rel_sys_id": rsid,
                            "other_sys_id": other["sys_id"],
                            "other_name": other["name"],
                            "type": rel_info.get("type", ""),
                        }
                    )
    finding: dict[str, Any] = {
        "finding_id": "",
        "rule_id": rule_id,
        "rule_label": RULE_DESCRIPTIONS.get(rule_id, rule_id),
        "category": category,
        "severity": severity,
        "action_type": action_type,
        "ci_sys_id": ci["sys_id"],
        "ci_name": ci["name"],
        "logical_class": ci["logical_class"],
        "ci_class_label": ci["sys_class_name"] or ci["logical_label"],
        "ci_raw_class": ci["raw_class_name"],
        "operational_status": ci["operational_status"],
        "support_group": ci.get("support_group", ""),
        "managed_by_group": ci.get("managed_by_group", ""),
        "owned_by": ci.get("owned_by", ""),
        "sys_updated_on": ci.get("sys_updated_on", ""),
        "snow_url": ci.get("snow_url", ""),
        "related_total": len(related_all),
        "related_retired_count": len(retired_list),
        "related_active_count": len(active_list),
        "related_retired_names": _format_ci_names(retired_list),
        "related_active_names": _format_ci_names(active_list),
        "related_retired_rel_ids": retired_rel_ids,
        "detail": detail,
        "recommended_action": recommended_action,
    }
    if extra_fields:
        finding.update(extra_fields)
    return finding


def _build_undirected_neighbors(
    cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, list[dict[str, Any]]]], dict[tuple[str, str], list[dict[str, str]]]]:
    neighbors: dict[str, dict[str, dict[str, dict[str, Any]]]] = collections.defaultdict(
        lambda: collections.defaultdict(dict)
    )
    pair_rels: dict[tuple[str, str], list[dict[str, str]]] = collections.defaultdict(list)
    for rel in relationships:
        p_id = (rel.get("parent_id") or "").strip()
        c_id = (rel.get("child_id") or "").strip()
        if not p_id or not c_id or p_id == c_id:
            continue
        p_ci = cis_by_id.get(p_id)
        c_ci = cis_by_id.get(c_id)
        if not p_ci or not c_ci:
            continue
        neighbors[p_id][c_ci["logical_class"]][c_id] = c_ci
        neighbors[c_id][p_ci["logical_class"]][p_id] = p_ci
        rel_entry = {
            "rel_sys_id": (rel.get("sys_id") or "").strip(),
            "type": (rel.get("type") or "").strip(),
            "parent_id": p_id,
            "child_id": c_id,
        }
        pair_rels[(p_id, c_id)].append(rel_entry)
        pair_rels[(c_id, p_id)].append(rel_entry)

    nbr_out = {
        ci_id: {cls_key: list(by_id.values()) for cls_key, by_id in cls_map.items()}
        for ci_id, cls_map in neighbors.items()
    }
    return nbr_out, pair_rels


def _build_directed_neighbors(
    cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, list[dict[str, Any]]]], dict[str, dict[str, list[dict[str, Any]]]]]:
    """Return (parents_by_ci, children_by_ci), each grouped by logical class (model CIs only)."""
    parents: dict[str, dict[str, dict[str, dict[str, Any]]]] = collections.defaultdict(
        lambda: collections.defaultdict(dict)
    )
    children: dict[str, dict[str, dict[str, dict[str, Any]]]] = collections.defaultdict(
        lambda: collections.defaultdict(dict)
    )
    for rel in relationships:
        p_id = (rel.get("parent_id") or "").strip()
        c_id = (rel.get("child_id") or "").strip()
        if not p_id or not c_id or p_id == c_id:
            continue
        p_ci = cis_by_id.get(p_id)
        c_ci = cis_by_id.get(c_id)
        if not p_ci or not c_ci:
            continue
        children[p_id][c_ci["logical_class"]][c_id] = c_ci
        parents[c_id][p_ci["logical_class"]][p_id] = p_ci

    def _flatten(src: dict[str, dict[str, dict[str, dict[str, Any]]]]) -> dict[str, dict[str, list[dict[str, Any]]]]:
        return {
            ci_id: {cls_key: list(by_id.values()) for cls_key, by_id in cls_map.items()}
            for ci_id, cls_map in src.items()
        }

    return _flatten(parents), _flatten(children)


def _build_constrained_relations(
    cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
    ci_ids: set[str],
    all_cis_by_id: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """List every child and parent relationship of the given CIs, including counterparts outside the model."""
    lookup = all_cis_by_id or {}
    children: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    parents: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)

    def _entry(rel: dict[str, Any], other_id: str, side: str) -> dict[str, Any]:
        o_ci = cis_by_id.get(other_id) or lookup.get(other_id) or {}
        return {
            "rel_sys_id": (rel.get("sys_id") or "").strip(),
            "type": (rel.get("type") or "").strip(),
            "other_id": other_id,
            "other_name": o_ci.get("name") or (rel.get(f"{side}_name") or "").strip() or other_id,
            "other_logical_class": (o_ci.get("logical_class") or "").strip(),
            "other_class_label": (
                o_ci.get("sys_class_name")
                or (rel.get(f"{side}_class_label") or "").strip()
                or o_ci.get("raw_class_name")
                or (rel.get(f"{side}_raw_class") or "").strip()
                or "Unknown"
            ),
            "other_ci": o_ci,
        }

    for rel in relationships:
        p_id = (rel.get("parent_id") or "").strip()
        c_id = (rel.get("child_id") or "").strip()
        if not p_id or not c_id or p_id == c_id:
            continue
        if p_id in ci_ids:
            children[p_id].append(_entry(rel, c_id, "child"))
        if c_id in ci_ids:
            parents[c_id].append(_entry(rel, p_id, "parent"))
    return children, parents


_LB_NOISE_TOKENS = {"lbs", "lb", "vip", "vs", "pool", "lbp", "service", "srv"}


def _lbs_name_similarity(lbs_name: str, bs_name: str) -> float:
    """Compute a normalized name similarity score (0..1) between an LB Service and a Business Service."""
    def _tokens(text: str) -> list[str]:
        raw = re.findall(r"[a-z0-9]+", (text or "").lower())
        filtered = [t for t in raw if t not in _LB_NOISE_TOKENS]
        return filtered or raw

    toks_a = _tokens(lbs_name)
    toks_b = _tokens(bs_name)
    norm_a = " ".join(toks_a)
    norm_b = " ".join(toks_b)
    seq = difflib.SequenceMatcher(None, norm_a, norm_b).ratio() if (norm_a or norm_b) else 0.0
    set_a, set_b = set(toks_a), set(toks_b)
    jacc = (len(set_a & set_b) / len(set_a | set_b)) if (set_a and set_b) else 0.0
    return round(0.5 * seq + 0.5 * jacc, 4)


def _infer_lbs_parent_business_services(
    lbs_ci: dict[str, Any],
    parents_map: dict[str, dict[str, list[dict[str, Any]]]],
    children_map: dict[str, dict[str, list[dict[str, Any]]]],
    neighbors: dict[str, dict[str, list[dict[str, Any]]]],
) -> tuple[list[dict[str, Any]], str]:
    """Trace lb_service -> lb_pool -> [lb_service -> lb_pool]* -> server/cloud_resource -> business_service."""
    start_id = lbs_ci["sys_id"]
    queue: collections.deque[str] = collections.deque([start_id])
    visited_lb: set[str] = {start_id}

    resources_by_id: dict[str, dict[str, Any]] = {}
    resource_to_pools: dict[str, set[str]] = collections.defaultdict(set)

    while queue:
        cur_lbs_id = queue.popleft()
        for pool in children_map.get(cur_lbs_id, {}).get("lb_pool", []):
            if pool.get("is_retired"):
                continue
            pool_id = pool["sys_id"]
            if pool_id in visited_lb:
                continue
            visited_lb.add(pool_id)

            pool_children = children_map.get(pool_id, {})
            pool_name = pool.get("name") or pool_id
            for res in pool_children.get("server", []) + pool_children.get("cloud_resource", []):
                if res.get("is_retired"):
                    continue
                res_id = res["sys_id"]
                resources_by_id[res_id] = res
                resource_to_pools[res_id].add(pool_name)

            for child_lbs in pool_children.get("lb_service", []):
                if child_lbs.get("is_retired"):
                    continue
                c_lbs_id = child_lbs["sys_id"]
                if c_lbs_id not in visited_lb:
                    visited_lb.add(c_lbs_id)
                    queue.append(c_lbs_id)

    total_resources = len(resources_by_id)
    if total_resources == 0:
        return [], ""

    bs_resources: dict[str, set[str]] = collections.defaultdict(set)
    bs_pools: dict[str, set[str]] = collections.defaultdict(set)
    bs_by_id: dict[str, dict[str, Any]] = {}

    for res_id in resources_by_id:
        seen_bs_for_res: set[str] = set()
        linked_bs = (
            parents_map.get(res_id, {}).get("business_service", [])
            + neighbors.get(res_id, {}).get("business_service", [])
        )
        for bs in linked_bs:
            if bs.get("is_retired"):
                continue
            bs_id = bs["sys_id"]
            if bs_id in seen_bs_for_res:
                continue
            seen_bs_for_res.add(bs_id)
            bs_by_id[bs_id] = bs
            bs_resources[bs_id].add(res_id)
            bs_pools[bs_id].update(resource_to_pools[res_id])

    if not bs_by_id:
        return [], ""

    candidates: list[dict[str, Any]] = []
    for bs_id, bs in bs_by_id.items():
        candidates.append(
            {
                "sys_id": bs_id,
                "name": bs["name"],
                "label": bs.get("sys_class_name") or bs.get("logical_label") or "Business Service",
                "resource_count": len(bs_resources[bs_id]),
                "total_resources": total_resources,
                "via_pools": sorted(bs_pools[bs_id])[:5],
                "name_similarity": _lbs_name_similarity(lbs_ci.get("name", ""), bs.get("name", "")),
                "is_clear_winner": False,
            }
        )

    candidates.sort(key=lambda c: (-c["resource_count"], -c["name_similarity"], c["name"].lower(), c["sys_id"]))
    is_clear = len(candidates) == 1 or candidates[0]["resource_count"] > candidates[1]["resource_count"]
    suggested_id = ""
    if is_clear:
        candidates[0]["is_clear_winner"] = True
        suggested_id = candidates[0]["sys_id"]
    return candidates, suggested_id


def _audit_business_app_ci(ci: dict[str, Any], nbrs: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    bs_list = nbrs.get("business_service", [])
    if bs_list and all(x["is_retired"] for x in bs_list):
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="LC-BA-ALL-BS-RET",
                category="Lifecycle",
                severity="Critical",
                action_type="Retirement candidate",
                related_all=bs_list,
                detail=(
                    f"Active Business Application ({ci['operational_status']}) linked to "
                    f"{len(bs_list)} Business Service(s), all in Retired status."
                ),
                recommended_action=(
                    "Verify whether the application should be set to Retired (operational_status=6) "
                    "or linked to new active Business Services."
                ),
                pair_rels=pair_rels,
            )
        )

    return findings


def _audit_business_service_ci(ci: dict[str, Any], ci_parents: dict[str, list[dict[str, Any]]], nbrs: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    ba_list = ci_parents.get("business_app", [])
    if not ba_list:
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="LC-BS-NO-BA",
                category="Lifecycle",
                severity="High",
                action_type="Critical orphan",
                related_all=[],
                detail="Active Business Service without any linked Business Application in cmdb_rel_ci.",
                recommended_action=(
                    "Attach this Business Service to its parent Business Application "
                    "(Instantiates::Instance of relationship) or retire it if obsolete."
                ),
            )
        )
    else:
        ba_ret = [x for x in ba_list if x["is_retired"]]
        ba_act = [x for x in ba_list if not x["is_retired"]]
        if ba_ret and not ba_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-BS-ALL-BA-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=ba_list,
                    detail=(
                        f"Active Business Service linked to {len(ba_ret)} Business Application(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Retire this Business Service (operational_status=6) or attach it "
                        "to the active replacement Business Application."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif ba_ret and ba_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-BS-MIXED-BA-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=ba_list,
                    detail=(
                        f"Active Business Service linked to {len(ba_ret)} Retired BA(s) and "
                        f"{len(ba_act)} active BA(s)."
                    ),
                    recommended_action=(
                        "Delete the obsolete cmdb_rel_ci relationship(s) pointing to Retired Business Applications."
                    ),
                    pair_rels=pair_rels,
                )
            )

    srv_list = nbrs.get("server", [])
    if srv_list and all(x["is_retired"] for x in srv_list):
        other_active_infra = [
            x
            for x in (
                nbrs.get("cloud_resource", [])
                + nbrs.get("network_device", [])
                + nbrs.get("lb_service", [])
            )
            if not x["is_retired"]
        ]
        if other_active_infra:
            severity = "High"
            action_type = "Migration check"
            extra_txt = (
                f" However, {len(other_active_infra)} active Cloud/Network/LB Service resource(s) "
                f"are still linked ({_format_ci_names(other_active_infra, max_items=5)})."
            )
            rec_txt = (
                "Confirm whether the service migrated to active Cloud/Network/LB Service resources "
                "and remove relationships to legacy Retired servers; otherwise retire the Business Service."
            )
        else:
            severity = "Critical"
            action_type = "Retirement candidate"
            extra_txt = " No other active Cloud, Network, or LB Service resource is linked."
            rec_txt = (
                "Verify whether the Business Service should be set to Retired (operational_status=6) "
                "or attached to new active servers."
            )
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="LC-BS-ALL-SRV-RET",
                category="Lifecycle",
                severity=severity,
                action_type=action_type,
                related_all=srv_list,
                detail=(
                    f"Active Business Service linked to {len(srv_list)} Server(s), all in Retired status."
                    + extra_txt
                ),
                recommended_action=rec_txt,
                pair_rels=pair_rels,
            )
        )

    return findings


def _audit_infra_ci(ci: dict[str, Any], ci_parents: dict[str, list[dict[str, Any]]], nbrs: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lcls = ci["logical_class"]
    # Parent checks are directed: a reversed link (CI as parent of a BS / LB Pool) does not count
    bs_list = ci_parents.get("business_service", [])
    lbp_list = ci_parents.get("lb_pool", []) if lcls in {"server", "cloud_resource"} else []
    # A switch member of a stack is attached through its parent stack (Members::Member of)
    stack_parents = ci_parents.get("network_device", []) if lcls == "network_device" else []
    if not bs_list and not lbp_list and not stack_parents:
        expected_parents = (
            "Business Service or Network Device stack"
            if lcls == "network_device"
            else "Business Service or Load Balancer Pool"
        )
        extra_detail = ""
        if lcls == "network_device":
            peer_net = nbrs.get("network_device", [])
            if peer_net:
                extra_detail = (
                    f" (Only linked as parent of {len(peer_net)} other Network Device(s): "
                    f"{_format_ci_names(peer_net, max_items=4)}.)"
                )
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="STR-INFRA-NO-PARENT",
                category=STRUCTURE_CHECK_CATEGORY,
                severity="High",
                action_type="Missing parent relationship",
                related_all=[],
                detail=(
                    f"Active {ci['logical_label']} without any parent {expected_parents} in cmdb_rel_ci."
                    + extra_detail
                ),
                recommended_action=(
                    f"Attach this {ci['logical_label']} to its parent {expected_parents} "
                    "or retire it if obsolete."
                ),
            )
        )
    elif bs_list:
        bs_ret = [x for x in bs_list if x["is_retired"]]
        bs_act = [x for x in bs_list if not x["is_retired"]]
        if bs_ret and not bs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-ALL-BS-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=bs_list,
                    detail=(
                        f"Active {ci['logical_label']} linked to {len(bs_ret)} Business Service(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Decommission / set this CI to Retired (operational_status=6) "
                        "or attach it to an active Business Service."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif bs_ret and bs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-MIXED-BS-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=bs_list,
                    detail=(
                        f"Active {ci['logical_label']} (shared CI) linked to {len(bs_ret)} Retired BS(s) "
                        f"and {len(bs_act)} active BS(s)."
                    ),
                    recommended_action=(
                        "Keep the CI active and delete cmdb_rel_ci relationships pointing to Retired Business Services."
                    ),
                    pair_rels=pair_rels,
                )
            )
    if lbp_list:
        lbp_ret = [x for x in lbp_list if x["is_retired"]]
        lbp_act = [x for x in lbp_list if not x["is_retired"]]
        if lbp_ret and not lbp_act and not bs_list:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-ALL-LBP-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=lbp_list,
                    detail=(
                        f"Active {ci['logical_label']} (without direct Business Service) linked to "
                        f"{len(lbp_ret)} Load Balancer Pool(s), all in Retired status."
                    ),
                    recommended_action=(
                        "Decommission / set this CI to Retired (operational_status=6) "
                        "or attach it to an active Load Balancer Pool / Business Service."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif lbp_ret and lbp_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-MIXED-LBP-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=lbp_list,
                    detail=(
                        f"Active {ci['logical_label']} linked to {len(lbp_ret)} Retired LB Pool(s) "
                        f"and {len(lbp_act)} active LB Pool(s)."
                    ),
                    recommended_action=(
                        "Keep the CI active and delete cmdb_rel_ci relationships pointing to Retired Load Balancer Pools."
                    ),
                    pair_rels=pair_rels,
                )
            )

    return findings


def _audit_database_ci(ci: dict[str, Any], ci_children: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Hosted on::Hosts is modelled Database (parent) -> host (child) in ServiceNow
    host_list = ci_children.get("server", []) + ci_children.get("cloud_resource", [])
    if not host_list:
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="STR-DB-NO-HOST",
                category=STRUCTURE_CHECK_CATEGORY,
                severity="High",
                action_type="Missing parent relationship",
                related_all=[],
                detail="Active Database without any hosting Server or Cloud Resource in cmdb_rel_ci.",
                recommended_action=(
                    "Verify where this database is hosted and create the Hosted on::Hosts relationship "
                    "to the Server or Cloud Resource (or retire it if obsolete)."
                ),
            )
        )
    else:
        host_ret = [x for x in host_list if x["is_retired"]]
        host_act = [x for x in host_list if not x["is_retired"]]
        if host_ret and not host_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-DB-ALL-SRV-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=host_list,
                    detail=(
                        f"Active Database linked to {len(host_ret)} host(s) (Server / Cloud Resource), all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Database to Retired (operational_status=6) "
                        "or update its Hosted on::Hosts relationship to the new active host (Server or Cloud Resource)."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif host_ret and host_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-DB-MIXED-SRV-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=host_list,
                    detail=(
                        f"Active Database linked to {len(host_ret)} Retired host(s) (Server / Cloud Resource) and "
                        f"{len(host_act)} active host(s)."
                    ),
                    recommended_action=(
                        "Delete obsolete cmdb_rel_ci relationships pointing to Retired hosts (Server / Cloud Resource)."
                    ),
                    pair_rels=pair_rels,
                )
            )

    return findings


def _audit_data_interface_ci(ci: dict[str, Any], nbrs: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    ba_list = nbrs.get("business_app", [])
    if not ba_list:
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="STR-DI-NO-BA",
                category=STRUCTURE_CHECK_CATEGORY,
                severity="High",
                action_type="Missing parent relationship",
                related_all=[],
                detail="Active Data Interface without any linked Business Application in cmdb_rel_ci.",
                recommended_action=(
                    "Attach this Data Interface to the sending and receiving Business Applications "
                    "(Receives data from::Sends data to) or retire it if obsolete."
                ),
            )
        )
    else:
        ba_ret = [x for x in ba_list if x["is_retired"]]
        ba_act = [x for x in ba_list if not x["is_retired"]]
        if ba_ret and not ba_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-DI-ALL-BA-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=ba_list,
                    detail=(
                        f"Active Data Interface linked to {len(ba_ret)} Business Application(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Data Interface to Retired (operational_status=6) "
                        "or update its links to active Business Applications."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif ba_ret and ba_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-DI-MIXED-BA-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=ba_list,
                    detail=(
                        f"Active Data Interface linked to {len(ba_ret)} Retired BA(s) and "
                        f"{len(ba_act)} active BA(s)."
                    ),
                    recommended_action=(
                        "Delete cmdb_rel_ci relationships pointing to Retired Business Applications."
                    ),
                    pair_rels=pair_rels,
                )
            )

    return findings


def _audit_lb_service_ci(ci: dict[str, Any], ci_parents: dict[str, list[dict[str, Any]]], ci_children: dict[str, list[dict[str, Any]]], parents_map: dict[str, dict[str, list[dict[str, Any]]]], children_map: dict[str, dict[str, list[dict[str, Any]]]], neighbors: dict[str, dict[str, list[dict[str, Any]]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    bs_list = ci_parents.get("business_service", [])
    parent_pools = ci_parents.get("lb_pool", [])
    if not bs_list:
        if not parent_pools:
            lbs_candidates, lbs_suggested_id = _infer_lbs_parent_business_services(
                ci, parents_map, children_map, neighbors
            )
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="STR-LBS-NO-PARENT",
                    category=STRUCTURE_CHECK_CATEGORY,
                    severity="High",
                    action_type="Missing parent relationship",
                    related_all=[],
                    detail=(
                        "Active Load Balancer Service without any parent Business Service "
                        "or Load Balancer Pool in cmdb_rel_ci."
                    ),
                    recommended_action=(
                        "Attach this LB Service to its parent Business Service(s) or Load Balancer Pool "
                        "(Depends on::Used by) or retire it if obsolete."
                    ),
                    extra_fields={
                        "suggested_parent_candidates": lbs_candidates,
                        "suggested_target_sys_id": lbs_suggested_id,
                    },
                )
            )
    else:
        bs_ret = [x for x in bs_list if x["is_retired"]]
        bs_act = [x for x in bs_list if not x["is_retired"]]
        if bs_ret and not bs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBS-ALL-BS-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=bs_list,
                    detail=(
                        f"Active Load Balancer Service linked to {len(bs_ret)} Business Service(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Load Balancer Service to Retired (operational_status=6) "
                        "or attach it to an active Business Service."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif bs_ret and bs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBS-MIXED-BS-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=bs_list,
                    detail=(
                        f"Active Load Balancer Service linked to {len(bs_ret)} Retired BS(s) and "
                        f"{len(bs_act)} active BS(s)."
                    ),
                    recommended_action=(
                        "Delete obsolete cmdb_rel_ci relationships pointing to Retired Business Services."
                    ),
                    pair_rels=pair_rels,
                )
            )

    if parent_pools:
        ppool_ret = [x for x in parent_pools if x["is_retired"]]
        ppool_act = [x for x in parent_pools if not x["is_retired"]]
        if ppool_ret and not ppool_act and not bs_list:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-ALL-LBP-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=parent_pools,
                    detail=(
                        f"Active Load Balancer Service (without direct Business Service) used by "
                        f"{len(ppool_ret)} parent Load Balancer Pool(s), all in Retired status."
                    ),
                    recommended_action=(
                        "Set this LB Service to Retired (operational_status=6) "
                        "or attach it to an active Load Balancer Pool / Business Service."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif ppool_ret and ppool_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-INFRA-MIXED-LBP-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=parent_pools,
                    detail=(
                        f"Active Load Balancer Service used by {len(ppool_ret)} Retired parent LB Pool(s) "
                        f"and {len(ppool_act)} active parent LB Pool(s)."
                    ),
                    recommended_action=(
                        "Keep the LB Service active and delete cmdb_rel_ci relationships pointing to Retired Load Balancer Pools."
                    ),
                    pair_rels=pair_rels,
                )
            )

    pool_list = ci_children.get("lb_pool", [])
    if pool_list:
        pool_ret = [x for x in pool_list if x["is_retired"]]
        pool_act = [x for x in pool_list if not x["is_retired"]]
        if pool_ret and not pool_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBS-ALL-POOL-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=pool_list,
                    detail=(
                        f"Active Load Balancer Service linked to {len(pool_ret)} child Load Balancer Pool(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Load Balancer Service to Retired (operational_status=6) "
                        "or attach it to active Load Balancer Pool(s)."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif pool_ret and pool_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBS-MIXED-POOL-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=pool_list,
                    detail=(
                        f"Active Load Balancer Service linked to {len(pool_ret)} Retired child LB Pool(s) and "
                        f"{len(pool_act)} active child LB Pool(s)."
                    ),
                    recommended_action=(
                        "Delete obsolete cmdb_rel_ci relationships pointing to Retired Load Balancer Pools."
                    ),
                    pair_rels=pair_rels,
                )
            )

    return findings


def _audit_lb_pool_ci(ci: dict[str, Any], ci_parents: dict[str, list[dict[str, Any]]], ci_children: dict[str, list[dict[str, Any]]], pair_rels: dict[tuple[str, str], list[dict[str, str]]]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    lbs_list = ci_parents.get("lb_service", [])
    if not lbs_list:
        findings.append(
            _make_lifecycle_finding(
                ci=ci,
                rule_id="STR-LBP-NO-PARENT",
                category=STRUCTURE_CHECK_CATEGORY,
                severity="High",
                action_type="Missing parent relationship",
                related_all=[],
                detail="Active Load Balancer Pool without any parent Load Balancer Service in cmdb_rel_ci.",
                recommended_action=(
                    "Attach this LB Pool to its parent Load Balancer Service(s) "
                    "(Depends on::Used by) or retire it if obsolete."
                ),
            )
        )
    else:
        lbs_ret = [x for x in lbs_list if x["is_retired"]]
        lbs_act = [x for x in lbs_list if not x["is_retired"]]
        if lbs_ret and not lbs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBP-ALL-LBS-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=lbs_list,
                    detail=(
                        f"Active Load Balancer Pool used by {len(lbs_ret)} parent Load Balancer Service(s), "
                        "all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Load Balancer Pool to Retired (operational_status=6) "
                        "or attach it to an active Load Balancer Service."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif lbs_ret and lbs_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBP-MIXED-LBS-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=lbs_list,
                    detail=(
                        f"Active Load Balancer Pool used by {len(lbs_ret)} Retired parent LB Service(s) and "
                        f"{len(lbs_act)} active parent LB Service(s)."
                    ),
                    recommended_action=(
                        "Delete obsolete cmdb_rel_ci relationships pointing to Retired Load Balancer Services."
                    ),
                    pair_rels=pair_rels,
                )
            )

    infra_list = (
        ci_children.get("server", [])
        + ci_children.get("cloud_resource", [])
        + ci_children.get("lb_service", [])
    )
    if infra_list:
        infra_ret = [x for x in infra_list if x["is_retired"]]
        infra_act = [x for x in infra_list if not x["is_retired"]]
        if infra_ret and not infra_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBP-ALL-INFRA-RET",
                    category="Lifecycle",
                    severity="Critical",
                    action_type="Retirement candidate",
                    related_all=infra_list,
                    detail=(
                        f"Active Load Balancer Pool linked to {len(infra_ret)} child member(s) "
                        "(Server / Cloud Resource / LB Service), all in Retired status."
                    ),
                    recommended_action=(
                        "Set this Load Balancer Pool to Retired (operational_status=6) "
                        "or attach it to active Server / Cloud Resource / LB Service member(s)."
                    ),
                    pair_rels=pair_rels,
                )
            )
        elif infra_ret and infra_act:
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="LC-LBP-MIXED-INFRA-RET",
                    category="Lifecycle",
                    severity="Medium",
                    action_type="Obsolete link to clean",
                    related_all=infra_list,
                    detail=(
                        f"Active Load Balancer Pool linked to {len(infra_ret)} Retired member(s) "
                        f"and {len(infra_act)} active member(s)."
                    ),
                    recommended_action=(
                        "Delete obsolete cmdb_rel_ci relationships pointing to Retired pool members."
                    ),
                    pair_rels=pair_rels,
                )
            )

    return findings


def _audit_child_constraints(
    cis_by_id: dict[str, dict[str, Any]],
    ordered_cis: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
    model: dict[str, Any],
    classes_cfg: dict[str, Any],
    all_cis_by_id: dict[str, dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Structural relationship whitelists (e.g., LB Service → LB Pool only; LB Pool → LB Service / Server / Cloud).
    # Children must match allowed_child_classes; parents must match allowed_parent_classes
    # (defaulting to the parent classes allowed by allowed_relations for that child class).
    model_parent_classes: dict[str, list[str]] = collections.defaultdict(list)
    expected_types: dict[tuple[str, str], str] = {}
    for rule in model.get("allowed_relations") or []:
        r_p = str(rule.get("parent_class") or "").strip()
        r_c = str(rule.get("child_class") or "").strip()
        expected_types.setdefault((r_p, r_c), str(rule.get("type") or "").strip())
        if r_p and r_p not in model_parent_classes[r_c]:
            model_parent_classes[r_c].append(r_p)
    child_constraints: dict[str, list[str]] = {}
    parent_constraints: dict[str, list[str]] = {}
    for cc in model.get("child_constraints") or []:
        cc_cls = str(cc.get("class") or "").strip()
        if cc_cls:
            child_constraints[cc_cls] = [
                str(x).strip() for x in (cc.get("allowed_child_classes") or []) if str(x).strip()
            ]
            raw_parents = cc.get("allowed_parent_classes")
            parent_constraints[cc_cls] = (
                [str(x).strip() for x in raw_parents if str(x).strip()]
                if isinstance(raw_parents, list)
                else list(model_parent_classes.get(cc_cls, []))
            )

    def _labels(cls_list: list[str]) -> list[str]:
        return [str((classes_cfg.get(x) or {}).get("label") or x) for x in cls_list]

    def _invalid_rel_finding(
        ci: dict[str, Any],
        rule_id: str,
        side: str,
        invalid: list[dict[str, Any]],
        allowed_labels: list[str],
        struct_meta: dict[str, Any],
    ) -> dict[str, Any]:
        invalid_related = [r["other_ci"] for r in invalid if r["other_ci"].get("sys_id")]
        invalid_desc = sorted(
            {f"{r['other_name']} ({r['other_class_label']}, {r['type'] or 'N/A'})" for r in invalid}
        )
        shown = invalid_desc[:10]
        if len(invalid_desc) > 10:
            shown.append(f"+{len(invalid_desc) - 10} more")
        allowed_txt = " / ".join(allowed_labels) or "none"
        return _make_lifecycle_finding(
            ci=ci,
            rule_id=rule_id,
            category=STRUCTURE_CHECK_CATEGORY,
            severity="Medium",
            action_type=f"Invalid {side} relationship",
            related_all=invalid_related,
            detail=(
                f"Active {ci['logical_label']} has {len(invalid)} {side} relationship(s) to class(es) "
                f"not allowed (expected {side}: {allowed_txt}): {' | '.join(shown)}."
            ),
            recommended_action=(
                f"Delete or re-model these relationships: a {ci['logical_label']} may only have "
                f"{allowed_txt} as {side}."
            ),
            extra_fields={
                **struct_meta,
                "invalid_side": side,
                "invalid_rel_ids": [
                    {
                        "rel_sys_id": r["rel_sys_id"],
                        "other_sys_id": r["other_id"],
                        "other_name": r["other_name"],
                        "type": r["type"],
                    }
                    for r in invalid
                    if r["rel_sys_id"]
                ],
            },
        )

    if child_constraints:
        constrained_ids = {
            c["sys_id"]
            for c in cis_by_id.values()
            if not c.get("is_retired") and c.get("logical_class") in child_constraints
        }
        child_rels_by_ci, parent_rels_by_ci = _build_constrained_relations(
            cis_by_id, relationships, constrained_ids, all_cis_by_id
        )
        for ci in ordered_cis:
            if ci["sys_id"] not in constrained_ids:
                continue
            lcls = ci["logical_class"]
            allowed_children = child_constraints[lcls]
            allowed_parents = parent_constraints.get(lcls, [])
            allowed_child_labels = _labels(allowed_children)
            child_rels = child_rels_by_ci.get(ci["sys_id"], [])
            parent_rels = parent_rels_by_ci.get(ci["sys_id"], [])
            expected_type = next(
                (expected_types[(lcls, x)] for x in allowed_children if (lcls, x) in expected_types),
                "",
            )
            struct_meta = {
                "allowed_child_classes": allowed_children,
                "allowed_parent_classes": allowed_parents,
                "expected_child_rel_type": expected_type,
            }
            invalid_parents = [r for r in parent_rels if r["other_logical_class"] not in allowed_parents]
            if invalid_parents:
                findings.append(
                    _invalid_rel_finding(
                        ci, "STR-INVALID-PARENT", "parent", invalid_parents, _labels(allowed_parents), struct_meta
                    )
                )
            invalid = [r for r in child_rels if r["other_logical_class"] not in allowed_children]
            # Children of a non-allowed class do not count: the CI must have at least one allowed child.
            # Allowed children that are all Retired are reported by the LC-*-ALL-*-RET lifecycle rules.
            if len(invalid) == len(child_rels):
                no_child_detail = (
                    f"Active {ci['logical_label']} has no child relationship in cmdb_rel_ci"
                    if not child_rels
                    else (
                        f"Active {ci['logical_label']} has {len(child_rels)} child relationship(s), "
                        "all to non-allowed class(es)"
                    )
                )
                findings.append(
                    _make_lifecycle_finding(
                        ci=ci,
                        rule_id="STR-NO-CHILD",
                        category=STRUCTURE_CHECK_CATEGORY,
                        severity="High",
                        action_type="Missing child relationship",
                        related_all=[],
                        detail=f"{no_child_detail}; expected child class: {' / '.join(allowed_child_labels)}.",
                        recommended_action=(
                            f"Link this {ci['logical_label']} to its child {' / '.join(allowed_child_labels)} "
                            f"({expected_type or 'Depends on::Used by'}) or retire it if obsolete."
                        ),
                        extra_fields=struct_meta,
                    )
                )
            if not invalid:
                continue
            findings.append(
                _invalid_rel_finding(ci, "STR-INVALID-CHILD", "child", invalid, allowed_child_labels, struct_meta)
            )

    return findings


def _audit_field_checks(
    ordered_cis: list[dict[str, Any]],
    parents_map: dict[str, dict[str, list[dict[str, Any]]]],
    ref_lookup: dict[str, dict[str, Any]],
    model: dict[str, Any],
    classes_cfg: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Declarative reference-field compliance checks (e.g., load_balancer on lb_service / lb_pool)
    for fc in model.get("field_checks") or []:
        field_name = str(fc.get("field") or "").strip()
        if not field_name:
            continue
        field_label = str(fc.get("field_label") or field_name).strip()
        applies_to = {str(c).strip() for c in (fc.get("applies_to_classes") or []) if str(c).strip()}
        allowed_target_specs = [t for t in (fc.get("allowed_targets") or []) if isinstance(t, dict)]
        allowed_targets = [str(c).strip() for c in (fc.get("allowed_target_classes") or []) if str(c).strip()]
        for spec in allowed_target_specs:
            spec_cls = str(spec.get("class") or "").strip()
            if spec_cls and spec_cls not in allowed_targets:
                allowed_targets.append(spec_cls)
        target_attr_rules: dict[str, dict[str, Any]] = {}
        for spec in allowed_target_specs:
            spec_cls = str(spec.get("class") or "").strip()
            attribute = str(spec.get("attribute") or "").strip()
            values = [str(v).strip() for v in (spec.get("allowed_values") or []) if str(v).strip()]
            if spec_cls and attribute and values:
                target_attr_rules[spec_cls] = {
                    "attribute": attribute,
                    "attribute_label": str(spec.get("attribute_label") or attribute),
                    "allowed_values": values,
                    "allowed_norm": {v.lower() for v in values},
                }
        allowed_labels = [
            str((classes_cfg.get(tc) or {}).get("label") or tc)
            for tc in allowed_targets
        ]
        allowed_desc = " / ".join(
            (
                f"{str((classes_cfg.get(tc) or {}).get('label') or tc)} "
                f"({target_attr_rules[tc]['attribute_label']} = {' | '.join(target_attr_rules[tc]['allowed_values'])})"
            )
            if tc in target_attr_rules
            else str((classes_cfg.get(tc) or {}).get("label") or tc)
            for tc in allowed_targets
        )
        consistency_pairs = list(fc.get("consistency_pairs") or [])
        id_key = f"{field_name}_sys_id"
        name_key = f"{field_name}_name"

        def _target_type_violation(ref: dict[str, Any]) -> str:
            """Return the offending attribute value when the target type is not allowed ('' if OK or unknown)."""
            rule = target_attr_rules.get((ref.get("logical_class") or "").strip())
            if not rule:
                return ""
            attribute = rule["attribute"]
            if attribute not in ref and f"{attribute}_value" not in ref:
                return ""
            disp = str(ref.get(attribute) or "").strip()
            raw = str(ref.get(f"{attribute}_value") or "").strip()
            if disp.lower() in rule["allowed_norm"] or raw.lower() in rule["allowed_norm"]:
                return ""
            return disp or raw or "(empty)"

        def _suggest_parent_field_id(ci_obj: dict[str, Any], lcls_name: str, parent_map: dict[str, list[dict[str, Any]]]) -> str:
            valid_parent_ids: set[str] = set()
            for pair in consistency_pairs:
                if str(pair.get("child_class") or "").strip() != lcls_name:
                    continue
                p_cls_name = str(pair.get("parent_class") or "").strip()
                for p_ci in parent_map.get(p_cls_name, []):
                    if p_ci.get("is_retired"):
                        continue
                    p_fid = (p_ci.get(id_key) or "").strip()
                    if not p_fid:
                        continue
                    p_ref = ref_lookup.get(p_fid)
                    if p_ref and not p_ref.get("is_retired"):
                        p_ref_cls = (p_ref.get("logical_class") or "").strip()
                        if (not allowed_targets or p_ref_cls in allowed_targets) and not _target_type_violation(p_ref):
                            valid_parent_ids.add(p_fid)
            return next(iter(valid_parent_ids)) if len(valid_parent_ids) == 1 else ""

        for ci in ordered_cis:
            if ci.get("is_retired"):
                continue
            lcls = ci["logical_class"]
            if lcls not in applies_to:
                continue
            cid = ci["sys_id"]
            ci_parents = parents_map.get(cid, {})
            field_id = (ci.get(id_key) or "").strip()
            field_val_name = (ci.get(name_key) or "").strip()
            suggested_id = _suggest_parent_field_id(ci, lcls, ci_parents)

            extra_meta = {
                "field_name": field_name,
                "current_field_sys_id": field_id,
                "current_field_name": field_val_name,
                "suggested_target_sys_id": suggested_id,
                "allowed_target_classes": allowed_targets,
                "allowed_target_rules": {
                    cls_key: {"attribute": r["attribute"], "allowed_values": r["allowed_values"]}
                    for cls_key, r in target_attr_rules.items()
                },
            }

            if not field_id:
                findings.append(
                    _make_lifecycle_finding(
                        ci=ci,
                        rule_id="FLD-LB-MISSING",
                        category="Field Check",
                        severity="High",
                        action_type="Missing required field",
                        related_all=[],
                        detail=(
                            f"Active {ci['logical_label']} has an empty '{field_name}' field."
                        ),
                        recommended_action=(
                            f"Populate the '{field_name}' field with an active "
                            f"{allowed_desc or 'target CI'}."
                        ),
                        extra_fields=extra_meta,
                    )
                )
                continue

            ref_ci = ref_lookup.get(field_id)
            if ref_ci is None:
                findings.append(
                    _make_lifecycle_finding(
                        ci=ci,
                        rule_id="LC-LB-REF-RET",
                        category="Field Check",
                        severity="Critical",
                        action_type="Broken/Retired LB reference",
                        related_all=[],
                        detail=(
                            f"Active {ci['logical_label']} references '{field_val_name or field_id}' in '{field_name}', "
                            "which was not found in the collected CMDB."
                        ),
                        recommended_action=(
                            f"Update '{field_name}' to point to an existing active "
                            f"{' / '.join(allowed_labels) or 'Load Balancer'} (or retire this CI)."
                        ),
                        extra_fields=extra_meta,
                    )
                )
            elif ref_ci.get("is_retired"):
                findings.append(
                    _make_lifecycle_finding(
                        ci=ci,
                        rule_id="LC-LB-REF-RET",
                        category="Field Check",
                        severity="Critical",
                        action_type="Broken/Retired LB reference",
                        related_all=[ref_ci],
                        detail=(
                            f"Active {ci['logical_label']} references {field_label} '{ref_ci['name']}' "
                            f"in '{field_name}', which is in Retired status."
                        ),
                        recommended_action=(
                            f"Update '{field_name}' to an active {' / '.join(allowed_labels) or 'Load Balancer'} "
                            "or set this CI to Retired (operational_status=6)."
                        ),
                        extra_fields=extra_meta,
                    )
                )
            else:
                ref_lcls = (ref_ci.get("logical_class") or "").strip()
                if allowed_targets and ref_lcls not in allowed_targets:
                    actual_cls_lbl = ref_ci.get("sys_class_name") or ref_ci.get("raw_class_name") or "Unknown"
                    findings.append(
                        _make_lifecycle_finding(
                            ci=ci,
                            rule_id="FLD-LB-WRONG-CLASS",
                            category="Field Check",
                            severity="Medium",
                            action_type="Invalid field target class",
                            related_all=[ref_ci],
                            detail=(
                                f"Active {ci['logical_label']} references '{ref_ci['name']}' ({actual_cls_lbl}) "
                                f"in '{field_name}'; expected class: {' / '.join(allowed_labels)}."
                            ),
                            recommended_action=(
                                f"Update '{field_name}' to reference an active {allowed_desc} CI."
                            ),
                            extra_fields=extra_meta,
                        )
                    )
                else:
                    bad_value = _target_type_violation(ref_ci)
                    if bad_value:
                        attr_rule = target_attr_rules[ref_lcls]
                        findings.append(
                            _make_lifecycle_finding(
                                ci=ci,
                                rule_id="FLD-LB-WRONG-TYPE",
                                category="Field Check",
                                severity="Medium",
                                action_type="Invalid field target type",
                                related_all=[ref_ci],
                                detail=(
                                    f"Active {ci['logical_label']} references '{ref_ci['name']}' "
                                    f"({ref_ci.get('logical_label') or ref_lcls}) in '{field_name}' whose "
                                    f"{attr_rule['attribute_label']} is '{bad_value}'; expected: "
                                    f"{' | '.join(attr_rule['allowed_values'])}."
                                ),
                                recommended_action=(
                                    f"Update '{field_name}' to reference an active {allowed_desc} CI, "
                                    f"or correct the {attr_rule['attribute_label']} of '{ref_ci['name']}'."
                                ),
                                extra_fields={
                                    **extra_meta,
                                    "target_attribute": attr_rule["attribute"],
                                    "target_attribute_value": bad_value,
                                },
                            )
                        )

            for pair in consistency_pairs:
                if str(pair.get("child_class") or "").strip() != lcls:
                    continue
                p_cls_name = str(pair.get("parent_class") or "").strip()
                mismatch_parents: list[dict[str, Any]] = []
                parent_lb_labels: list[str] = []
                for p_ci in ci_parents.get(p_cls_name, []):
                    if p_ci.get("is_retired"):
                        continue
                    p_fid = (p_ci.get(id_key) or "").strip()
                    if p_fid and p_fid != field_id:
                        mismatch_parents.append(p_ci)
                        p_ref = ref_lookup.get(p_fid)
                        p_lbl = (p_ref["name"] if p_ref else (p_ci.get(name_key) or p_fid))
                        parent_lb_labels.append(f"{p_ci['name']} → {p_lbl}")
                if mismatch_parents:
                    own_lbl = (ref_ci["name"] if ref_ci else (field_val_name or field_id))
                    p_cls_lbl = str((classes_cfg.get(p_cls_name) or {}).get("label") or p_cls_name)
                    findings.append(
                        _make_lifecycle_finding(
                            ci=ci,
                            rule_id="FLD-LB-MISMATCH",
                            category="Field Check",
                            severity="High",
                            action_type="LB inconsistency",
                            related_all=mismatch_parents,
                            detail=(
                                f"Active {ci['logical_label']} references {field_label} '{own_lbl}', "
                                f"which differs from linked active {p_cls_lbl}(s): {'; '.join(parent_lb_labels)}."
                            ),
                            recommended_action=(
                                f"Align '{field_name}' between {ci['logical_label']} and its linked {p_cls_lbl}(s)."
                            ),
                            extra_fields=extra_meta,
                        )
                    )

    return findings


def _audit_support_group_checks(
    ordered_cis: list[dict[str, Any]],
    model: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    sg_cfg = model.get("support_group_check") or {}
    if sg_cfg and sg_cfg.get("enabled", True):
        sg_allowed_types = {str(t).strip().lower() for t in (sg_cfg.get("allowed_types") or ["itsm"]) if str(t).strip()}
        sg_require_active = bool(sg_cfg.get("require_active", True))
        sg_require_member = bool(sg_cfg.get("require_active_member", True))
        sg_severity = str(sg_cfg.get("severity") or "Medium")
        for ci in ordered_cis:
            info = ci.get("support_group_info")
            if ci.get("is_retired") or not isinstance(info, dict) or not (ci.get("support_group") or "").strip():
                continue
            types = [str(t) for t in (info.get("types") or [])]
            reasons: list[str] = []
            if not info.get("found", True):
                reasons.append("group not found in sys_user_group")
            else:
                if sg_require_active and not info.get("active"):
                    reasons.append("group is inactive")
                if not any(t.strip().lower() in sg_allowed_types for t in types):
                    reasons.append(
                        f"type {('[' + ', '.join(types) + ']') if types else 'empty'} does not include "
                        f"{' | '.join(sorted(sg_allowed_types))}"
                    )
                members = info.get("active_members")
                if sg_require_member and members is not None and int(members) <= 0:
                    reasons.append("no active member")
            if not reasons:
                continue
            findings.append(
                _make_lifecycle_finding(
                    ci=ci,
                    rule_id="FLD-SG-NOT-ASSIGNABLE",
                    category="Field Check",
                    severity=sg_severity,
                    action_type="Support group not assignable",
                    related_all=[],
                    detail=(
                        f"Active {ci['logical_label']} has support_group '{ci['support_group']}' that cannot "
                        f"receive ticket assignments: {'; '.join(reasons)}."
                    ),
                    recommended_action=(
                        "Set support_group to an active group of type "
                        f"{' | '.join(sorted(sg_allowed_types))} with at least one active member, "
                        "or fix the group in sys_user_group."
                    ),
                    extra_fields={
                        "support_group_sys_id": ci.get("support_group_sys_id", ""),
                        "support_group_active": bool(info.get("active")),
                        "support_group_types": types,
                        "support_group_active_members": info.get("active_members"),
                        "support_group_issues": reasons,
                    },
                )
            )

    return findings


def audit_lifecycle(
    cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
    model: dict[str, Any],
    include_informative_orphans: bool = True,
    all_cis_by_id: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run all lifecycle (Retired), orphan, and declarative field compliance audit rules."""
    neighbors, pair_rels = _build_undirected_neighbors(cis_by_id, relationships)
    parents_map, children_map = _build_directed_neighbors(cis_by_id, relationships)
    ref_lookup = all_cis_by_id if all_cis_by_id is not None else cis_by_id
    classes_cfg = model.get("classes") or {}
    findings: list[dict[str, Any]] = []

    ordered_cis = sorted(
        cis_by_id.values(),
        key=lambda c: (c["logical_class"], c["name"].lower(), c["sys_id"]),
    )

    for ci in ordered_cis:
        if ci.get("is_retired"):
            continue
        cid = ci["sys_id"]
        lcls = ci["logical_class"]
        nbrs = neighbors.get(cid, {})
        ci_parents = parents_map.get(cid, {})
        ci_children = children_map.get(cid, {})

        if lcls == "business_app":
            findings.extend(_audit_business_app_ci(ci, nbrs, pair_rels))
        elif lcls == "business_service":
            findings.extend(_audit_business_service_ci(ci, ci_parents, nbrs, pair_rels))
        elif lcls in {"server", "network_device", "cloud_resource"}:
            findings.extend(_audit_infra_ci(ci, ci_parents, nbrs, pair_rels))
        elif lcls == "database":
            findings.extend(_audit_database_ci(ci, ci_children, pair_rels))
        elif lcls == "data_interface":
            findings.extend(_audit_data_interface_ci(ci, nbrs, pair_rels))
        elif lcls == "lb_service":
            findings.extend(_audit_lb_service_ci(ci, ci_parents, ci_children, parents_map, children_map, neighbors, pair_rels))
        elif lcls == "lb_pool":
            findings.extend(_audit_lb_pool_ci(ci, ci_parents, ci_children, pair_rels))

    findings.extend(_audit_child_constraints(cis_by_id, ordered_cis, relationships, model, classes_cfg, all_cis_by_id))
    findings.extend(_audit_field_checks(ordered_cis, parents_map, ref_lookup, model, classes_cfg))
    findings.extend(_audit_support_group_checks(ordered_cis, model))

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 99),
            f["rule_id"],
            f["ci_class_label"],
            f["ci_name"].lower(),
            f["ci_sys_id"],
        )
    )
    for idx, f in enumerate(findings, start=1):
        f["finding_id"] = f"LC-{idx:04d}"

    by_rule = collections.Counter(f["rule_id"] for f in findings)
    by_severity = collections.Counter(f["severity"] for f in findings)
    by_category = collections.Counter(f["category"] for f in findings)
    by_class = collections.Counter(f["ci_class_label"] for f in findings)

    stats = {
        "total_lifecycle_findings": len(findings),
        "lifecycle_core_findings": sum(1 for f in findings if is_actionable_lifecycle_category(f["category"])),
        "field_check_findings": sum(1 for f in findings if f["category"] == "Field Check"),
        "structure_check_findings": sum(1 for f in findings if f["category"] == STRUCTURE_CHECK_CATEGORY),
        "informative_orphans_findings": sum(1 for f in findings if not is_actionable_lifecycle_category(f["category"])),
        "distinct_impacted_cis": len({f["ci_sys_id"] for f in findings}),
        "distinct_core_impacted_cis": len({f["ci_sys_id"] for f in findings if is_actionable_lifecycle_category(f["category"])}),
        "by_rule": dict(by_rule),
        "by_severity": dict(by_severity),
        "by_category": dict(by_category),
        "by_class": dict(by_class),
    }
    return findings, stats


def _build_allowed_relation_index(
    model: dict[str, Any],
) -> tuple[set[tuple[str, str, str]], dict[tuple[str, str], list[str]]]:
    """Index allowed (parent_class, child_class, normalized_type) rules and pair types."""
    allowed_exact: set[tuple[str, str, str]] = set()
    allowed_pair_types: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for rule in model.get("allowed_relations") or []:
        p_cls = str(rule["parent_class"]).strip()
        c_cls = str(rule["child_class"]).strip()
        rel_type = str(rule["type"]).strip()
        allowed_exact.add((p_cls, c_cls, normalize_rel_type(rel_type)))
        if rel_type not in allowed_pair_types[(p_cls, c_cls)]:
            allowed_pair_types[(p_cls, c_cls)].append(rel_type)
    return allowed_exact, allowed_pair_types


def _make_relation_finding(
    *,
    rule_id: str,
    severity: str,
    rel_meta: dict[str, Any],
    expected_rule: str,
    expected_type_names: list[str],
    expected_parent_sys_id: str,
    expected_child_sys_id: str,
    detail: str,
    recommended_action: str,
) -> dict[str, Any]:
    return {
        "finding_id": "",
        "rule_id": rule_id,
        "rule_label": RULE_DESCRIPTIONS[rule_id],
        "severity": severity,
        "rel_sys_id": rel_meta["rel_sys_id"],
        "rel_snow_url": rel_meta["rel_url"],
        "actual_type": rel_meta["actual_type"] or "(empty)",
        "actual_type_sys_id": rel_meta["actual_type_sys_id"],
        "expected_rule": expected_rule,
        "expected_type_names": expected_type_names,
        "expected_parent_sys_id": expected_parent_sys_id,
        "expected_child_sys_id": expected_child_sys_id,
        "parent_sys_id": rel_meta["p_id"],
        "parent_name": rel_meta["p_name"],
        "parent_logical_class": rel_meta["p_cls"] or "out_of_scope",
        "parent_class_label": rel_meta["p_cls_label"],
        "parent_status": rel_meta["p_status"],
        "parent_support_group": rel_meta["p_sg"],
        "parent_snow_url": rel_meta["p_url"],
        "child_sys_id": rel_meta["c_id"],
        "child_name": rel_meta["c_name"],
        "child_logical_class": rel_meta["c_cls"] or "out_of_scope",
        "child_class_label": rel_meta["c_cls_label"],
        "child_status": rel_meta["c_status"],
        "child_support_group": rel_meta["c_sg"],
        "child_snow_url": rel_meta["c_url"],
        "endpoints_status_mix": rel_meta["mix_label"],
        "detail": detail,
        "recommended_action": recommended_action,
    }


def _evaluate_single_relationship(
    rel: dict[str, Any],
    cis_by_id: dict[str, dict[str, Any]],
    classes_cfg: dict[str, Any],
    retired_raw: str,
    allowed_exact: set[tuple[str, str, str]],
    allowed_pair_types: dict[tuple[str, str], list[str]],
    seen_edges: set[tuple[str, str, str]],
    fqdn: str,
    include_out_of_scope_relations: bool,
    include_retired_relations: bool,
) -> tuple[str, dict[str, Any] | None]:
    """Evaluate one cmdb_rel_ci row; returns (outcome_tag, finding_or_none)."""
    p_id = (rel.get("parent_id") or "").strip()
    c_id = (rel.get("child_id") or "").strip()
    if not p_id or not c_id:
        return "ignored", None

    p_ci = cis_by_id.get(p_id)
    c_ci = cis_by_id.get(c_id)
    if not p_ci and not c_ci:
        return "ignored", None

    p_cls = (p_ci.get("logical_class") or None) if p_ci else None
    c_cls = (c_ci.get("logical_class") or None) if c_ci else None

    p_retired = (
        p_ci["is_retired"]
        if p_ci
        else is_retired_status(rel.get("parent_op_raw", ""), rel.get("parent_op_label", ""), retired_raw)
    )
    c_retired = (
        c_ci["is_retired"]
        if c_ci
        else is_retired_status(rel.get("child_op_raw", ""), rel.get("child_op_label", ""), retired_raw)
    )
    if not include_retired_relations and (p_retired or c_retired):
        return "skipped_retired", None

    def _cls_label(logical_cls: str | None, fallback_label: str, fallback_raw: str) -> str:
        if logical_cls and logical_cls in classes_cfg:
            return str(classes_cfg[logical_cls].get("label") or logical_cls)
        return fallback_label or fallback_raw or "Out of schema"

    p_name = p_ci["name"] if p_ci else (rel.get("parent_name") or p_id)
    c_name = c_ci["name"] if c_ci else (rel.get("child_name") or c_id)
    p_cls_label = _cls_label(p_cls, rel.get("parent_class_label", ""), rel.get("parent_raw_class", ""))
    c_cls_label = _cls_label(c_cls, rel.get("child_class_label", ""), rel.get("child_raw_class", ""))
    actual_type = (rel.get("type") or "").strip()
    norm_type = normalize_rel_type(actual_type)
    rel_meta = {
        "rel_sys_id": (rel.get("sys_id") or "").strip(),
        "rel_url": rel.get("rel_snow_url", ""),
        "actual_type": actual_type,
        "actual_type_sys_id": (rel.get("type_sys_id") or "").strip(),
        "p_id": p_id,
        "p_name": p_name,
        "p_cls": p_cls,
        "p_cls_label": p_cls_label,
        "p_status": p_ci["operational_status"] if p_ci else (rel.get("parent_op_label") or "Unknown"),
        "p_sg": p_ci.get("support_group", "") if p_ci else "",
        "p_url": p_ci.get("snow_url", "") if p_ci else (build_snow_ci_url(fqdn, rel.get("parent_raw_class", ""), p_id) if fqdn else ""),
        "c_id": c_id,
        "c_name": c_name,
        "c_cls": c_cls,
        "c_cls_label": c_cls_label,
        "c_status": c_ci["operational_status"] if c_ci else (rel.get("child_op_label") or "Unknown"),
        "c_sg": c_ci.get("support_group", "") if c_ci else "",
        "c_url": c_ci.get("snow_url", "") if c_ci else (build_snow_ci_url(fqdn, rel.get("child_raw_class", ""), c_id) if fqdn else ""),
        "mix_label": (
            "2 Retired"
            if (p_retired and c_retired)
            else ("1 Active / 1 Retired" if (p_retired or c_retired) else "2 Active")
        ),
    }

    if p_cls is None or c_cls is None:
        if not include_out_of_scope_relations:
            return "skipped_out_of_scope", None
        return "out_of_scope", _make_relation_finding(
            rule_id="REL-OUT-OF-SCOPE",
            severity="Info",
            rel_meta=rel_meta,
            expected_rule="Class outside relations model",
            expected_type_names=[],
            expected_parent_sys_id="",
            expected_child_sys_id="",
            detail=(
                f"Relationship {p_cls_label} ({p_name}) → {c_cls_label} ({c_name}) "
                f"of type '{actual_type or '(empty)'}' involving a class outside the relations model."
            ),
            recommended_action="Verify whether this out-of-model relationship is legitimate (e.g., third-party technical dependency).",
        )

    edge_key = (p_id, c_id, norm_type)
    if edge_key in seen_edges:
        return "duplicate", _make_relation_finding(
            rule_id="REL-DUPLICATE",
            severity="Medium",
            rel_meta=rel_meta,
            expected_rule="Unique relationship",
            expected_type_names=[],
            expected_parent_sys_id="",
            expected_child_sys_id="",
            detail=(
                f"Exact duplicate in cmdb_rel_ci: {p_cls_label} ({p_name}) → "
                f"{c_cls_label} ({c_name}) [{actual_type}]."
            ),
            recommended_action="Delete this duplicate cmdb_rel_ci record.",
        )
    seen_edges.add(edge_key)

    if (p_cls, c_cls, norm_type) in allowed_exact:
        return "conformant", None

    if p_cls != c_cls and (c_cls, p_cls, norm_type) in allowed_exact:
        return "finding", _make_relation_finding(
            rule_id="REL-REVERSED-DIR",
            severity="High",
            rel_meta=rel_meta,
            expected_rule=f"Parent: {c_cls_label} → Child: {p_cls_label} [{actual_type}]",
            expected_type_names=[actual_type] if actual_type else [],
            expected_parent_sys_id=c_id,
            expected_child_sys_id=p_id,
            detail=(
                f"Reversed direction: currently Parent={p_cls_label} ({p_name}) → Child={c_cls_label} ({c_name}) "
                f"with type '{actual_type}'."
            ),
            recommended_action=(
                f"Swap Parent and Child: set {c_name} ({c_cls_label}) as Parent "
                f"and {p_name} ({p_cls_label}) as Child with type '{actual_type}'."
            ),
        )

    if (p_cls, c_cls) in allowed_pair_types:
        expected_types = allowed_pair_types[(p_cls, c_cls)]
        exp_joined = " / ".join(expected_types)
        return "finding", _make_relation_finding(
            rule_id="REL-WRONG-TYPE",
            severity="High",
            rel_meta=rel_meta,
            expected_rule=f"Parent: {p_cls_label} → Child: {c_cls_label} [{exp_joined}]",
            expected_type_names=list(expected_types),
            expected_parent_sys_id=p_id,
            expected_child_sys_id=c_id,
            detail=(
                f"Wrong type on {p_cls_label} ({p_name}) → {c_cls_label} ({c_name}): "
                f"found '{actual_type or '(empty)'}', expected '{exp_joined}'."
            ),
            recommended_action=(
                f"Replace relationship type with '{exp_joined}' "
                f"(keeping direction {p_cls_label} → {c_cls_label})."
            ),
        )

    if p_cls != c_cls and (c_cls, p_cls) in allowed_pair_types:
        expected_types = allowed_pair_types[(c_cls, p_cls)]
        exp_joined = " / ".join(expected_types)
        return "finding", _make_relation_finding(
            rule_id="REL-WRONG-TYPE-AND-DIR",
            severity="High",
            rel_meta=rel_meta,
            expected_rule=f"Parent: {c_cls_label} → Child: {p_cls_label} [{exp_joined}]",
            expected_type_names=list(expected_types),
            expected_parent_sys_id=c_id,
            expected_child_sys_id=p_id,
            detail=(
                f"Wrong type and reversed direction: found {p_cls_label} ({p_name}) → {c_cls_label} ({c_name}) "
                f"[{actual_type or '(empty)'}]."
            ),
            recommended_action=(
                f"Fix as Parent={c_name} ({c_cls_label}) → Child={p_name} ({p_cls_label}) "
                f"with type '{exp_joined}'."
            ),
        )

    return "finding", _make_relation_finding(
        rule_id="REL-FORBIDDEN-PAIR",
        severity="Medium",
        rel_meta=rel_meta,
        expected_rule="No direct relationship allowed between these 2 classes",
        expected_type_names=[],
        expected_parent_sys_id="",
        expected_child_sys_id="",
        detail=(
            f"Pair not allowed in model: {p_cls_label} ({p_name}) → "
            f"{c_cls_label} ({c_name}) [{actual_type or '(empty)'}]."
        ),
        recommended_action=(
            "Review the CSDM model (e.g., route through an intermediate Business Service between "
            "Business Application and Infrastructure) and delete/replace this direct link."
        ),
    )


def audit_relationships(
    cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
    model: dict[str, Any],
    fqdn: str = "",
    include_out_of_scope_relations: bool = False,
    include_retired_relations: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Audit cmdb_rel_ci conformity against the relations model."""
    classes_cfg = model.get("classes") or {}
    retired_raw = str(model.get("retired_operational_status_raw", "6"))
    allowed_exact, allowed_pair_types = _build_allowed_relation_index(model)

    findings: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    counts = {
        "skipped_retired": 0,
        "skipped_out_of_scope": 0,
        "evaluated_in_scope": 0,
        "conformant": 0,
        "duplicate": 0,
        "out_of_scope": 0,
    }

    ordered_rels = sorted(
        relationships,
        key=lambda r: (
            r.get("parent_id", ""),
            r.get("child_id", ""),
            r.get("type", ""),
            r.get("sys_id", ""),
        ),
    )

    for rel in ordered_rels:
        outcome, finding = _evaluate_single_relationship(
            rel,
            cis_by_id,
            classes_cfg,
            retired_raw,
            allowed_exact,
            allowed_pair_types,
            seen_edges,
            fqdn,
            include_out_of_scope_relations,
            include_retired_relations,
        )
        if outcome in ("ignored",):
            continue
        if outcome in ("skipped_retired", "skipped_out_of_scope"):
            counts[outcome] += 1
        elif outcome == "out_of_scope":
            counts["out_of_scope"] += 1
        else:
            counts["evaluated_in_scope"] += 1
            if outcome == "conformant":
                counts["conformant"] += 1
            elif outcome == "duplicate":
                counts["duplicate"] += 1
        if finding is not None:
            findings.append(finding)

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f["severity"], 99),
            f["rule_id"],
            f["parent_name"].lower(),
            f["child_name"].lower(),
            f["rel_sys_id"],
        )
    )
    for idx, f in enumerate(findings, start=1):
        f["finding_id"] = f"REL-{idx:04d}"

    evaluated_in_scope = counts["evaluated_in_scope"]
    conformant = counts["conformant"]
    compliance_rate_pct = round((conformant / evaluated_in_scope) * 100.0, 1) if evaluated_in_scope > 0 else 100.0

    stats = {
        "total_relationships_fetched": len(relationships),
        "skipped_retired_relations": counts["skipped_retired"],
        "skipped_out_of_scope_relations": counts["skipped_out_of_scope"],
        "evaluated_in_scope_relations": evaluated_in_scope,
        "conformant_relations": conformant,
        "non_conformant_in_scope_relations": evaluated_in_scope - conformant,
        "duplicate_relations": counts["duplicate"],
        "out_of_scope_findings": counts["out_of_scope"],
        "total_relation_findings": len(findings),
        "compliance_rate_pct": compliance_rate_pct,
        "by_rule": dict(collections.Counter(f["rule_id"] for f in findings)),
        "by_severity": dict(collections.Counter(f["severity"] for f in findings)),
    }
    return findings, stats


def compute_group_summary(
    lifecycle_findings: list[dict[str, Any]],
    relation_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Aggregate Relations & Lifecycle anomalies by Support Group."""
    acc: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {
            "lifecycle_crit": 0,
            "lifecycle_high": 0,
            "lifecycle_med": 0,
            "informative_orphans": 0,
            "relation_issues": 0,
        }
    )
    for f in lifecycle_findings:
        grp = (f.get("support_group") or f.get("managed_by_group") or "(Unassigned)").strip()
        if not is_actionable_lifecycle_category(f["category"]):
            acc[grp]["informative_orphans"] += 1
        elif f["severity"] == "Critical":
            acc[grp]["lifecycle_crit"] += 1
        elif f["severity"] == "High":
            acc[grp]["lifecycle_high"] += 1
        else:
            acc[grp]["lifecycle_med"] += 1

    for f in relation_findings:
        if f["rule_id"] == "REL-OUT-OF-SCOPE":
            continue
        p_grp = (f.get("parent_support_group") or "").strip()
        c_grp = (f.get("child_support_group") or "").strip()
        grps = {g for g in (p_grp, c_grp) if g}
        if not grps:
            grps = {"(Unassigned)"}
        for g in grps:
            acc[g]["relation_issues"] += 1

    rows = []
    for grp, counts in acc.items():
        actionable_total = (
            counts["lifecycle_crit"]
            + counts["lifecycle_high"]
            + counts["lifecycle_med"]
            + counts["relation_issues"]
        )
        rows.append(
            {
                "group_name": grp,
                "actionable_total": actionable_total,
                **counts,
                "grand_total": actionable_total + counts["informative_orphans"],
            }
        )
    rows.sort(key=lambda r: (-r["actionable_total"], -r["grand_total"], r["group_name"].lower()))
    return rows


def run_relations_audit(
    all_cis_by_id: dict[str, dict[str, Any]],
    relationships: list[dict[str, Any]],
    model: dict[str, Any],
    ancestors_map: dict[str, list[str]] | None = None,
    fqdn: str = "",
    include_informative_orphans: bool = True,
    include_retired_relations: bool = False,
    include_out_of_scope_relations: bool = False,
) -> dict[str, Any]:
    """Full entry point for the Relations & Lifecycle audit."""
    model_cis_by_id, model_meta = extract_model_cis_from_unified(
        all_cis_by_id=all_cis_by_id,
        model=model,
        ancestors_map=ancestors_map,
        fqdn=fqdn,
    )
    lifecycle_findings, lifecycle_stats = audit_lifecycle(
        cis_by_id=model_cis_by_id,
        relationships=relationships,
        model=model,
        include_informative_orphans=include_informative_orphans,
        all_cis_by_id=all_cis_by_id,
    )
    relation_findings, rel_stats = audit_relationships(
        cis_by_id=model_cis_by_id,
        relationships=relationships,
        model=model,
        fqdn=fqdn,
        include_out_of_scope_relations=include_out_of_scope_relations,
        include_retired_relations=include_retired_relations,
    )
    group_summary = compute_group_summary(lifecycle_findings, relation_findings)
    return {
        "model_cis_by_id": model_cis_by_id,
        "model_meta": model_meta,
        "lifecycle_findings": lifecycle_findings,
        "lifecycle_stats": lifecycle_stats,
        "relation_findings": relation_findings,
        "rel_stats": rel_stats,
        "group_summary": group_summary,
    }
