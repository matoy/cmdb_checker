#!/usr/bin/env python3
"""Unified CMDB remediation engine (Relations, Duplicates, Unused CIs) and local HTTP server."""

from __future__ import annotations

import datetime
import http.server
import json
import re
import secrets
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from .servicenow_client import (
    ServiceNowAPIError,
    ServiceNowOAuthClient,
    _extract_field,
    create_record,
    create_relationship,
    delete_record,
    delete_relationship,
    fetch_assignable_support_groups,
    fetch_relationship_types,
    find_ci_relationships,
    find_live_active_relationships_for_ci,
    find_live_open_tasks_for_ci,
    find_matching_relationships,
    get_record,
    patch_record,
)
from .unused_engine import STATUS_ISLAND, STATUS_ISOLATED_USED, STATUS_RETIRE


CREATED_BA_PLACEHOLDER = "$CREATED_BA_SYS_ID"
INSTANTIATES_TYPE_NAME = "Instantiates::Instance of"

ORPHAN_RULES = {
    "LC-BS-NO-BA",
    "STR-INFRA-NO-PARENT",
    "STR-DB-NO-HOST",
    "STR-DI-NO-BA",
    "STR-LBS-NO-PARENT",
    "STR-LBP-NO-PARENT",
    "STR-NO-CHILD",
}

INVALID_CHILD_RULES = {"STR-INVALID-CHILD", "STR-INVALID-PARENT"}

RETIRE_ALL_RULES = {
    "LC-BA-ALL-BS-RET",
    "LC-BS-ALL-BA-RET",
    "LC-BS-ALL-SRV-RET",
    "LC-INFRA-ALL-BS-RET",
    "LC-DB-ALL-SRV-RET",
    "LC-DI-ALL-BA-RET",
    "LC-LBS-ALL-BS-RET",
    "LC-LBS-ALL-POOL-RET",
    "LC-LBP-ALL-LBS-RET",
    "LC-LBP-ALL-INFRA-RET",
    "LC-INFRA-ALL-LBP-RET",
}

MIXED_RULES = {
    "LC-BS-MIXED-BA-RET",
    "LC-INFRA-MIXED-BS-RET",
    "LC-DB-MIXED-SRV-RET",
    "LC-DI-MIXED-BA-RET",
    "LC-LBS-MIXED-BS-RET",
    "LC-LBS-MIXED-POOL-RET",
    "LC-LBP-MIXED-LBS-RET",
    "LC-LBP-MIXED-INFRA-RET",
    "LC-INFRA-MIXED-LBP-RET",
}

LB_FIELD_RULES = {
    "FLD-LB-MISSING",
    "LC-LB-REF-RET",
    "FLD-LB-MISMATCH",
    "FLD-LB-WRONG-CLASS",
    "FLD-LB-WRONG-TYPE",
}


def _norm_text(name: str) -> str:
    return " ".join((name or "").replace("\xa0", " ").strip().split()).lower()


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def _ref_value(record: dict[str, Any], field: str) -> str:
    dv, rv = _extract_field(record, field)
    return (rv or dv).strip()


def _display_value(record: dict[str, Any], field: str) -> str:
    dv, rv = _extract_field(record, field)
    return (dv or rv).strip()


def _build_env_suffix_regex(kb: dict[str, Any] | None) -> re.Pattern[str]:
    suffixes = sorted(
        (kb or {}).get(
            "environment_suffixes",
            [
                "production", "prod", "prd", "uat", "test", "preproduction",
                "preprod", "pre-prod", "staging", "dev", "development", "recette",
                "ppr", "sandbox", "dr", "qa", "int", "integration", "lab",
            ],
        ),
        key=len,
        reverse=True,
    )
    joined = "|".join(re.escape(s) for s in suffixes)
    return re.compile(rf"\s*-\s*({joined})\s*$", re.I)


class UnifiedRemediationService:
    """Plans, pre-checks, executes, logs, and rolls back remediations across all 3 modules."""

    def __init__(
        self,
        client: ServiceNowOAuthClient,
        *,
        all_cis_by_id: dict[str, dict[str, Any]] | None = None,
        relations_model: dict[str, Any] | None = None,
        relations_result: dict[str, Any] | None = None,
        duplicates_result: dict[str, Any] | None = None,
        unused_result: dict[str, Any] | None = None,
        duplicates_kb: dict[str, Any] | None = None,
        rel_types_map: dict[str, dict[str, str]] | None = None,
        dry_run: bool = True,
        audit_log_path: Path = Path("output/remediation_audit_log.jsonl"),
    ) -> None:
        self.client = client
        self.dry_run = dry_run
        self.audit_log_path = Path(audit_log_path)
        self.relations_model = relations_model or {}
        self.kb = duplicates_kb or {}
        self._env_re = _build_env_suffix_regex(self.kb)
        self._lock = threading.Lock()
        self.rel_types_map: dict[str, dict[str, str]] | None = dict(rel_types_map) if rel_types_map else None
        self._assignable_groups: tuple[list[dict[str, Any]], list[str]] | None = None
        # Relations state
        self.cis_by_id: dict[str, dict[str, Any]] = {}
        self.model_cis_by_id: dict[str, dict[str, Any]] = {}
        self.lc_findings_by_id: dict[str, dict[str, Any]] = {}
        self.rel_findings_by_id: dict[str, dict[str, Any]] = {}

        # Duplicates state
        self.groups_by_id: dict[str, dict[str, Any]] = {}
        self.members_by_key: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}
        self.missing_rels_by_key: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}

        # Unused state
        self.unused_rows_by_id: dict[str, dict[str, Any]] = {}
        self.islands_by_id: dict[str, dict[str, Any]] = {}

        self.update_state(
            all_cis_by_id=all_cis_by_id or {},
            relations_result=relations_result,
            duplicates_result=duplicates_result,
            unused_result=unused_result,
        )

    def update_state(
        self,
        *,
        all_cis_by_id: dict[str, dict[str, Any]],
        relations_result: dict[str, Any] | None = None,
        duplicates_result: dict[str, Any] | None = None,
        unused_result: dict[str, Any] | None = None,
        rel_types_map: dict[str, dict[str, str]] | None = None,
    ) -> None:
        """Refresh in-memory state for all 3 modules after an audit or re-audit."""
        with self._lock:
            self.cis_by_id = dict(all_cis_by_id)
            self._assignable_groups = None
            if rel_types_map:
                self.rel_types_map = dict(rel_types_map)

            if relations_result is not None:
                self.model_cis_by_id = dict(relations_result.get("model_cis_by_id") or {})
                self.lc_findings_by_id = {
                    f["finding_id"]: f for f in (relations_result.get("lifecycle_findings") or [])
                }
                self.rel_findings_by_id = {
                    f["finding_id"]: f for f in (relations_result.get("relation_findings") or [])
                }
            else:
                self.model_cis_by_id = {}
                self.lc_findings_by_id = {}
                self.rel_findings_by_id = {}

            if duplicates_result is not None:
                groups = duplicates_result.get("enriched_groups") or []
                self.groups_by_id = {g["group_id"]: g for g in groups}
                members_map: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}
                for g in groups:
                    for m in g.get("members", []):
                        sid = (m.get("sys_id") or "").strip()
                        if sid:
                            members_map[(g["group_id"], sid)] = (g, m)
                self.members_by_key = members_map

                missing_map: dict[tuple[str, str], tuple[dict[str, Any], dict[str, Any]]] = {}
                for rel in duplicates_result.get("missing_relations") or []:
                    bs_id = (rel.get("bs_sys_id") or "").strip()
                    if not bs_id:
                        continue
                    for ba in rel.get("bas") or []:
                        ba_id = (ba.get("sys_id") or "").strip()
                        if ba_id:
                            missing_map[(bs_id, ba_id)] = (rel, ba)
                self.missing_rels_by_key = missing_map
            else:
                self.groups_by_id = {}
                self.members_by_key = {}
                self.missing_rels_by_key = {}

            if unused_result is not None:
                self.unused_rows_by_id = {
                    r["sys_id"]: r for r in (unused_result.get("rows") or []) if r.get("sys_id")
                }
                self.islands_by_id = {
                    isl["cluster_id"]: isl for isl in (unused_result.get("islands") or []) if isl.get("cluster_id")
                }
            else:
                self.unused_rows_by_id = {}
                self.islands_by_id = {}

    def ensure_rel_types(self) -> dict[str, dict[str, str]]:
        with self._lock:
            cached = self.rel_types_map
        if not cached:
            loaded = fetch_relationship_types(self.client)
            with self._lock:
                self.rel_types_map = loaded
                cached = self.rel_types_map
        return cached

    def get_rel_type_names(self) -> list[str]:
        mapping = self.ensure_rel_types()
        preferred = [
            "Instantiates::Instance of",
            "Depends on::Used by",
            "Hosted on::Hosts",
            "Receives data from::Sends data to",
            "Runs on::Runs",
            "Consumes::Consumed by",
            "Members::Member of",
        ]
        all_names = sorted({v["name"] for v in mapping.values()}, key=lambda s: s.lower())
        ordered: list[str] = []
        seen: set[str] = set()
        for p in preferred:
            entry = mapping.get(_norm_text(p))
            if entry and entry["name"] not in seen:
                ordered.append(entry["name"])
                seen.add(entry["name"])
        for nm in all_names:
            if nm not in seen:
                ordered.append(nm)
                seen.add(nm)
        return ordered

    def resolve_type_sys_id(self, type_name: str) -> tuple[str, str]:
        mapping = self.ensure_rel_types()
        entry = mapping.get(_norm_text(type_name))
        if not entry:
            raise ValueError(f"Relationship type '{type_name}' not found in cmdb_rel_type.")
        return entry["sys_id"], entry["name"]

    def get_assignable_groups(self) -> dict[str, Any]:
        """Assignable support groups (cached until the next audit refresh)."""
        with self._lock:
            cached = self._assignable_groups
        if cached is None:
            cached = fetch_assignable_support_groups(self.client, self.relations_model.get("support_group_check") or {})
            with self._lock:
                self._assignable_groups = cached
        groups, warnings = cached
        cfg = self.relations_model.get("support_group_check") or {}
        return {
            "ok": True,
            "groups": groups,
            "warnings": warnings,
            "allowed_types": [str(t) for t in (cfg.get("allowed_types") or ["itsm"])],
        }

    def build_candidates_payload(self) -> dict[str, Any]:
        """Build candidate active CI lists for Relations and Unused attachment dropdowns."""
        target_classes = (
            "business_app",
            "business_service",
            "server",
            "cloud_resource",
            "network_device",
            "lb_service",
            "lb_pool",
        )
        rel_out: dict[str, list[dict[str, str]]] = {cls: [] for cls in target_classes}
        unused_out: list[dict[str, str]] = []

        with self._lock:
            model_cis = list(self.model_cis_by_id.values())
            unused_rows = list(self.unused_rows_by_id.values())
            all_cis = list(self.cis_by_id.values())

        for ci in sorted(model_cis, key=lambda c: (c["name"].lower(), c["sys_id"])):
            lcls = ci.get("logical_class", "")
            if lcls in rel_out and not ci.get("is_retired"):
                rel_out[lcls].append(
                    {
                        "sys_id": ci["sys_id"],
                        "name": ci["name"],
                        "label": ci["sys_class_name"],
                        "status": ci["operational_status"],
                    }
                )

        source_for_unused = unused_rows if unused_rows else [c for c in all_cis if not c.get("is_retired")]
        for r in sorted(source_for_unused, key=lambda c: (str(c.get("name", "")).lower(), str(c.get("sys_id", "")))):
            if r.get("is_retired") or str(r.get("operational_status_raw") or r.get("operational_status_value") or "").strip() == "6":
                continue
            unused_out.append(
                {
                    "sys_id": str(r.get("sys_id") or ""),
                    "name": str(r.get("name") or ""),
                    "sys_class_name": str(r.get("sys_class_name") or ""),
                    "raw_class_name": str(r.get("raw_class_name") or ""),
                    "class_family": str(r.get("class_family") or ""),
                    "operational_status": str(r.get("operational_status") or ""),
                }
            )

        rel_type_names: list[str] = []
        try:
            if self.rel_types_map:
                rel_type_names = self.get_rel_type_names()
        except Exception:
            rel_type_names = []

        return {
            "relations": rel_out,
            "unused": unused_out,
            "rel_types": rel_type_names,
        }

    # --- Main dispatch ---
    def _infer_module(self, req: dict[str, Any]) -> str:
        mod = str(req.get("module") or "").strip().lower()
        if mod in ("relations", "duplicates", "unused"):
            return mod
        if req.get("finding_id"):
            return "relations"
        if req.get("target_kind") == "missing_relation" or req.get("group_id"):
            return "duplicates"
        if req.get("ci_sys_id") or req.get("cluster_id"):
            return "unused"
        raise ValueError("Missing 'module' parameter (relations | duplicates | unused).")

    def plan_remediation(self, req: dict[str, Any]) -> dict[str, Any]:
        module = self._infer_module(req)
        if module == "relations":
            plan = self._plan_relations_module(req)
        elif module == "duplicates":
            plan = self._plan_duplicates_module(req)
        else:
            plan = self._plan_unused_module(req)
        plan["module"] = module
        plan.setdefault("affected_ci_ids", [])
        plan.setdefault("affected_rel_ids", [])
        plan.setdefault("effect_summary", "")
        return plan

    # =========================================================================
    # MODULE 1: RELATIONS & LIFECYCLE
    # =========================================================================
    def suggest_ba_for_bs(self, bs_name: str) -> str:
        raw = (bs_name or "").strip()
        if not raw:
            return ""
        prefix = raw.split(" - ")[0].strip().lower()
        active_bas = [
            ci for ci in self.model_cis_by_id.values()
            if ci.get("logical_class") == "business_app" and not ci.get("is_retired")
        ]
        for ba in active_bas:
            if ba["name"].strip().lower() == prefix:
                return ba["sys_id"]
        for ba in active_bas:
            if prefix and ba["name"].strip().lower().startswith(prefix):
                return ba["sys_id"]
        return ""

    def _plan_relations_module(self, req: dict[str, Any]) -> dict[str, Any]:
        finding_id = str(req.get("finding_id") or "").strip()
        if not finding_id:
            raise ValueError("Parameter 'finding_id' is required.")
        if finding_id in self.rel_findings_by_id:
            return self._plan_relation_finding(self.rel_findings_by_id[finding_id], req)
        if finding_id in self.lc_findings_by_id:
            return self._plan_lifecycle_finding(self.lc_findings_by_id[finding_id], req)
        raise KeyError(f"Finding not found: {finding_id}")

    def _plan_relation_finding(self, f: dict[str, Any], req: dict[str, Any]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        rel_sys_id = (f.get("rel_sys_id") or "").strip()
        warnings: list[str] = []

        if rule_id == "REL-OUT-OF-SCOPE":
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "none",
                "summary": "Out-of-schema relationship: no automated remediation provided.",
                "warnings": ["This rule is strictly informative."],
                "operations": [],
                "available_actions": [],
            }

        if not rel_sys_id:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "none",
                "summary": "Missing relationship sys_id.",
                "warnings": ["Cannot modify a relationship without sys_id."],
                "operations": [],
                "available_actions": [],
            }

        live_rel = get_record(self.client, "cmdb_rel_ci", rel_sys_id, ["sys_id", "parent", "child", "type"])
        if live_rel is None:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "none",
                "summary": "This relationship no longer exists in ServiceNow.",
                "warnings": ["It was already deleted or modified; re-run the audit to refresh."],
                "operations": [],
                "available_actions": [],
            }

        live_parent = _ref_value(live_rel, "parent")
        live_child = _ref_value(live_rel, "child")
        live_type_id = _ref_value(live_rel, "type")
        live_type_label = _display_value(live_rel, "type")

        if rule_id == "REL-DUPLICATE":
            matches = find_matching_relationships(self.client, live_parent, live_child, live_type_id or None)
            if len(matches) < 2:
                return {
                    "ok": True,
                    "blocked": True,
                    "needs_input": False,
                    "dry_run": self.dry_run,
                    "target_id": f["finding_id"],
                    "finding_id": f["finding_id"],
                    "rule_id": rule_id,
                    "action_choice": "delete_duplicate",
                    "summary": "Deletion blocked by safety guard.",
                    "warnings": [
                        f"Only {len(matches)} matching relationship(s) remain in ServiceNow. "
                        "Deletion is blocked to avoid removing the last remaining link."
                    ],
                    "operations": [],
                    "available_actions": [{"id": "delete_duplicate", "label": "Delete this duplicate"}],
                }
            return {
                "ok": True,
                "blocked": False,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "delete_duplicate",
                "affected_rel_ids": [rel_sys_id],
                "effect_summary": "rel_deleted",
                "summary": f"Delete duplicate {f['parent_name']} → {f['child_name']} [{live_type_label}] ({len(matches)} copies found).",
                "warnings": [f"Safety guard passed: {len(matches) - 1} other copy(ies) will remain in CMDB."],
                "operations": [
                    {
                        "method": "DELETE",
                        "table": "cmdb_rel_ci",
                        "sys_id": rel_sys_id,
                        "path": f"/api/now/table/cmdb_rel_ci/{rel_sys_id}",
                        "payload": None,
                        "description": f"Delete duplicate cmdb_rel_ci relationship ({rel_sys_id})",
                        "before": {"parent": live_parent, "child": live_child, "type": live_type_id},
                    }
                ],
                "available_actions": [{"id": "delete_duplicate", "label": "Delete this duplicate"}],
            }

        if rule_id in {"REL-REVERSED-DIR", "REL-WRONG-TYPE", "REL-WRONG-TYPE-AND-DIR"}:
            exp_parent = f.get("expected_parent_sys_id") or live_parent
            exp_child = f.get("expected_child_sys_id") or live_child
            expected_type_names = list(f.get("expected_type_names") or [])

            if rule_id == "REL-REVERSED-DIR":
                target_type_id = live_type_id
                target_type_label = live_type_label or (expected_type_names[0] if expected_type_names else "")
                if not target_type_id and expected_type_names:
                    target_type_id, target_type_label = self.resolve_type_sys_id(expected_type_names[0])
            else:
                chosen_type_name = str(req.get("selected_type_name") or (expected_type_names[0] if expected_type_names else "")).strip()
                if not chosen_type_name:
                    return {
                        "ok": True,
                        "blocked": True,
                        "needs_input": False,
                        "dry_run": self.dry_run,
                        "target_id": f["finding_id"],
                        "finding_id": f["finding_id"],
                        "rule_id": rule_id,
                        "action_choice": "none",
                        "summary": "No target relationship type defined in the model.",
                        "warnings": ["Unable to determine expected relationship type."],
                        "operations": [],
                        "available_actions": [],
                    }
                target_type_id, target_type_label = self.resolve_type_sys_id(chosen_type_name)

            existing_same = [
                m for m in find_matching_relationships(self.client, exp_parent, exp_child, target_type_id or None)
                if _ref_value(m, "sys_id") != rel_sys_id
            ]
            if existing_same:
                warnings.append(
                    f"An identical conformant relationship ({len(existing_same)}) already exists for this pair and type; "
                    "to avoid creating a duplicate, this erroneous relationship will be deleted."
                )
                return {
                    "ok": True,
                    "blocked": False,
                    "needs_input": False,
                    "dry_run": self.dry_run,
                    "target_id": f["finding_id"],
                    "finding_id": f["finding_id"],
                    "rule_id": rule_id,
                    "action_choice": "delete_duplicate_instead",
                    "affected_rel_ids": [rel_sys_id],
                    "effect_summary": "rel_deleted",
                    "summary": f"Delete erroneous relationship {rel_sys_id} because the conformant relationship already exists.",
                    "warnings": warnings,
                    "operations": [
                        {
                            "method": "DELETE",
                            "table": "cmdb_rel_ci",
                            "sys_id": rel_sys_id,
                            "path": f"/api/now/table/cmdb_rel_ci/{rel_sys_id}",
                            "payload": None,
                            "description": "Delete erroneous relationship (duplicate of existing conformant relationship)",
                            "before": {"parent": live_parent, "child": live_child, "type": live_type_id},
                        }
                    ],
                    "available_actions": [{"id": "delete_duplicate_instead", "label": "Delete (conformant link already exists)"}],
                    "expected_type_names": expected_type_names,
                }

            patch_payload: dict[str, str] = {}
            before_state: dict[str, str] = {}
            if exp_parent != live_parent or exp_child != live_child:
                patch_payload["parent"] = exp_parent
                patch_payload["child"] = exp_child
                before_state["parent"] = live_parent
                before_state["child"] = live_child
            if target_type_id and target_type_id != live_type_id:
                patch_payload["type"] = target_type_id
                before_state["type"] = live_type_id

            if not patch_payload:
                return {
                    "ok": True,
                    "blocked": True,
                    "needs_input": False,
                    "dry_run": self.dry_run,
                    "target_id": f["finding_id"],
                    "finding_id": f["finding_id"],
                    "rule_id": rule_id,
                    "action_choice": "patch_relation",
                    "summary": "The relationship in ServiceNow already matches the expected values.",
                    "warnings": ["No change needed; refresh the audit."],
                    "operations": [],
                    "available_actions": [],
                }

            return {
                "ok": True,
                "blocked": False,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "patch_relation",
                "affected_rel_ids": [rel_sys_id],
                "effect_summary": "rel_fixed",
                "summary": f"Fix relationship {rel_sys_id} to: {f['expected_rule']} (type '{target_type_label}').",
                "warnings": warnings,
                "operations": [
                    {
                        "method": "PATCH",
                        "table": "cmdb_rel_ci",
                        "sys_id": rel_sys_id,
                        "path": f"/api/now/table/cmdb_rel_ci/{rel_sys_id}",
                        "payload": patch_payload,
                        "description": f"Update relationship {rel_sys_id}",
                        "before": before_state,
                    }
                ],
                "available_actions": [{"id": "patch_relation", "label": "Apply recommended fix"}],
                "expected_type_names": expected_type_names,
            }

        if rule_id == "REL-FORBIDDEN-PAIR":
            child_rels = find_ci_relationships(self.client, f["child_sys_id"], limit=50)
            other_rels = [r for r in child_rels if _ref_value(r, "sys_id") != rel_sys_id]
            if not other_rels:
                warnings.append(
                    f"Warning: {f['child_name']} ({f['child_class_label']}) has no other relationships in ServiceNow "
                    "and will become an orphan after removing this direct link."
                )
            else:
                warnings.append(
                    f"{f['child_name']} still has {len(other_rels)} other relationship(s) in ServiceNow."
                )
            return {
                "ok": True,
                "blocked": False,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "delete_forbidden",
                "affected_rel_ids": [rel_sys_id],
                "effect_summary": "rel_deleted",
                "summary": f"Delete disallowed relationship {f['parent_name']} → {f['child_name']}.",
                "warnings": warnings,
                "operations": [
                    {
                        "method": "DELETE",
                        "table": "cmdb_rel_ci",
                        "sys_id": rel_sys_id,
                        "path": f"/api/now/table/cmdb_rel_ci/{rel_sys_id}",
                        "payload": None,
                        "description": f"Delete out-of-model relationship ({f['parent_class_label']} → {f['child_class_label']})",
                        "before": {"parent": live_parent, "child": live_child, "type": live_type_id},
                    }
                ],
                "available_actions": [{"id": "delete_forbidden", "label": "Delete this disallowed relationship"}],
            }

        return {
            "ok": True,
            "blocked": True,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": rule_id,
            "action_choice": "none",
            "summary": f"Unsupported rule for remediation: {rule_id}",
            "warnings": [],
            "operations": [],
            "available_actions": [],
        }

    def _plan_set_support_group(
        self, f: dict[str, Any], req: dict[str, Any], available_actions: list[dict[str, str]]
    ) -> dict[str, Any]:
        base = {
            "ok": True,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": f["rule_id"],
            "action_choice": "set_support_group",
            "available_actions": available_actions,
            "current_support_group": f.get("support_group") or "",
            "current_support_group_sys_id": f.get("support_group_sys_id") or "",
        }
        group_id = str(req.get("support_group_sys_id") or "").strip()
        if not group_id:
            return {
                **base,
                "blocked": False,
                "needs_input": True,
                "summary": f"Select an assignable support group for {f['ci_name']} (current: '{f.get('support_group') or '—'}').",
                "warnings": [str(f.get("detail") or "")] if f.get("detail") else [],
                "operations": [],
            }

        groups = {g["sys_id"]: g for g in self.get_assignable_groups()["groups"]}
        target = groups.get(group_id)
        if target is None:
            return {
                **base,
                "blocked": True,
                "needs_input": False,
                "summary": "The selected group cannot receive ticket assignments.",
                "warnings": ["Choose an active group whose type allows ticket assignment and that has an active member."],
                "operations": [],
            }

        table = f["ci_raw_class"] or "cmdb_ci"
        ci_id = f["ci_sys_id"]
        live_ci = get_record(self.client, table, ci_id, ["sys_id", "name", "support_group"])
        if live_ci is None:
            return {
                **base,
                "blocked": True,
                "needs_input": False,
                "summary": f"CI {f['ci_name']} not found in {table}.",
                "warnings": ["This CI may have been deleted or moved."],
                "operations": [],
            }
        cur_raw = _ref_value(live_ci, "support_group")
        cur_label = _display_value(live_ci, "support_group") or cur_raw or "(empty)"
        if cur_raw == group_id:
            return {
                **base,
                "blocked": True,
                "needs_input": False,
                "summary": f"{f['ci_name']} already has support_group '{target['name']}'.",
                "warnings": ["Refresh the audit to update the view."],
                "operations": [],
            }
        return {
            **base,
            "blocked": False,
            "needs_input": False,
            "affected_ci_ids": [ci_id],
            "effect_summary": "sg_updated",
            "summary": f"Set support_group on {f['ci_name']} from '{cur_label}' to '{target['name']}'.",
            "warnings": [],
            "operations": [
                {
                    "method": "PATCH",
                    "table": table,
                    "sys_id": ci_id,
                    "path": f"/api/now/table/{table}/{ci_id}",
                    "payload": {"support_group": group_id},
                    "description": f"Update support_group on {f['ci_name']} to {target['name']}",
                    "before": {"support_group": cur_raw},
                }
            ],
        }

    def _plan_lifecycle_finding(self, f: dict[str, Any], req: dict[str, Any]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        warnings: list[str] = []
        available_actions = self._lifecycle_available_actions(rule_id)
        if not available_actions:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": "none",
                "summary": f"Unsupported rule: {rule_id}",
                "warnings": [],
                "operations": [],
                "available_actions": [],
            }

        req_choice = str(req.get("action_choice") or "").strip()
        if not req_choice or req_choice == "default":
            action_choice = available_actions[0]["id"]
        elif any(a["id"] == req_choice for a in available_actions):
            action_choice = req_choice
        else:
            raise ValueError(f"Invalid action '{req_choice}' for rule {rule_id}.")

        if action_choice in ("delete_retired_links", "delete_invalid_links"):
            return self._plan_delete_lifecycle_links(f, req, action_choice, available_actions, warnings)
        if action_choice == "retire_ci":
            return self._plan_retire_lifecycle_ci(f, available_actions, warnings)
        if action_choice == "set_support_group":
            return self._plan_set_support_group(f, req, available_actions)
        if action_choice == "set_load_balancer":
            return self._plan_set_load_balancer(f, req, available_actions, warnings)
        return self._plan_attach_parent(f, req, available_actions, warnings)

    @staticmethod
    def _lifecycle_available_actions(rule_id: str) -> list[dict[str, str]]:
        if rule_id in MIXED_RULES:
            return [{"id": "delete_retired_links", "label": "Delete relationships to Retired CIs"}]
        if rule_id == "LC-BS-ALL-SRV-RET":
            return [
                {"id": "retire_ci", "label": "Set Business Service to Retired (operational_status=6)"},
                {"id": "delete_retired_links", "label": "Delete links to Retired servers only"},
            ]
        if rule_id in RETIRE_ALL_RULES:
            return [{"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"}]
        if rule_id in INVALID_CHILD_RULES:
            return [
                {"id": "delete_invalid_links", "label": "Delete relationships to non-allowed classes"},
                {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
            ]
        if rule_id in ORPHAN_RULES:
            return [
                {"id": "attach_parent", "label": "Attach to a conformant CI"},
                {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
            ]
        if rule_id in LB_FIELD_RULES:
            return [
                {"id": "set_load_balancer", "label": "Set associated Load Balancer (PATCH load_balancer)"},
                {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
            ]
        if rule_id == "FLD-SG-NOT-ASSIGNABLE":
            return [{"id": "set_support_group", "label": "Set an assignable support group (PATCH support_group)"}]
        return []

    def _plan_delete_lifecycle_links(self, f: dict[str, Any], req: dict[str, Any], action_choice: str, available_actions: list[dict[str, str]], warnings: list[str]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        invalid_mode = action_choice == "delete_invalid_links"
        rel_source = list(f.get("invalid_rel_ids" if invalid_mode else "related_retired_rel_ids") or [])
        rel_entries = list(rel_source)
        wanted_ids = req.get("selected_rel_ids")
        if isinstance(wanted_ids, list) and wanted_ids:
            wanted_set = {str(x).strip() for x in wanted_ids if str(x).strip()}
            rel_entries = [r for r in rel_entries if r["rel_sys_id"] in wanted_set]

        operations: list[dict[str, Any]] = []
        affected_rels: list[str] = []
        for r in rel_entries:
            rsid = r["rel_sys_id"]
            live_rel = get_record(self.client, "cmdb_rel_ci", rsid, ["sys_id", "parent", "child", "type"])
            if live_rel is None:
                warnings.append(f"Relationship {rsid} ({r['other_name']}) already missing in ServiceNow.")
                continue
            affected_rels.append(rsid)
            operations.append(
                {
                    "method": "DELETE",
                    "table": "cmdb_rel_ci",
                    "sys_id": rsid,
                    "path": f"/api/now/table/cmdb_rel_ci/{rsid}",
                    "payload": None,
                    "description": (
                        f"Delete non-allowed {f.get('invalid_side') or 'child'} link to {r['other_name']} [{r['type']}]"
                        if invalid_mode
                        else f"Delete obsolete link to {r['other_name']} (Retired) [{r['type']}]"
                    ),
                    "before": {
                        "parent": _ref_value(live_rel, "parent"),
                        "child": _ref_value(live_rel, "child"),
                        "type": _ref_value(live_rel, "type"),
                    },
                }
            )
        if not operations:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": "No obsolete relationships to delete in ServiceNow.",
                "warnings": warnings or ["No matching relationship found."],
                "operations": [],
                "available_actions": available_actions,
                "retired_rel_options": rel_source,
            }
        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": rule_id,
            "action_choice": action_choice,
            "affected_rel_ids": affected_rels,
            "effect_summary": "rel_deleted",
            "summary": (
                f"Delete {len(operations)} non-allowed child relationship(s) on {f['ci_name']}."
                if invalid_mode
                else f"Delete {len(operations)} obsolete relationship(s) on {f['ci_name']}."
            ),
            "warnings": warnings,
            "operations": operations,
            "available_actions": available_actions,
            "retired_rel_options": rel_source,
        }

    def _plan_retire_lifecycle_ci(self, f: dict[str, Any], available_actions: list[dict[str, str]], warnings: list[str]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        action_choice = "retire_ci"
        table = f["ci_raw_class"] or "cmdb_ci"
        ci_id = f["ci_sys_id"]
        live_ci = get_record(self.client, table, ci_id, ["sys_id", "name", "operational_status"])
        if live_ci is None:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"CI {f['ci_name']} not found in {table}.",
                "warnings": ["This CI may have been deleted or moved."],
                "operations": [],
                "available_actions": available_actions,
            }
        cur_op_raw = _ref_value(live_ci, "operational_status")
        cur_op_label = _display_value(live_ci, "operational_status")
        if cur_op_raw == "6":
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"{f['ci_name']} is already in Retired status (6).",
                "warnings": ["Refresh the audit to update the view."],
                "operations": [],
                "available_actions": available_actions,
            }
        warnings.append(
            f"Current status: {cur_op_label} (code '{cur_op_raw}'). "
            "This action will set operational_status to '6' (Retired)."
        )
        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": rule_id,
            "action_choice": action_choice,
            "affected_ci_ids": [ci_id],
            "effect_summary": "retired",
            "summary": f"Set {f['ci_name']} ({f['ci_class_label']}) to Retired status (operational_status=6).",
            "warnings": warnings,
            "operations": [
                {
                    "method": "PATCH",
                    "table": table,
                    "sys_id": ci_id,
                    "path": f"/api/now/table/{table}/{ci_id}",
                    "payload": {"operational_status": "6"},
                    "description": f"Set {f['ci_name']} to Retired (operational_status=6)",
                    "before": {"operational_status": cur_op_raw or "1"},
                }
            ],
            "available_actions": available_actions,
        }

    def _plan_set_load_balancer(self, f: dict[str, Any], req: dict[str, Any], available_actions: list[dict[str, str]], warnings: list[str]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        action_choice = "set_load_balancer"
        field_name = str(f.get("field_name") or "load_balancer").strip()
        target_classes = list(f.get("allowed_target_classes") or ["network_device"])
        suggested_id = str(f.get("suggested_target_sys_id") or "").strip()
        target_id = str(req.get("target_ci_sys_id") or "").strip()
        if not target_id and suggested_id and rule_id == "FLD-LB-MISMATCH":
            target_id = suggested_id

        if not target_id:
            return {
                "ok": True,
                "blocked": False,
                "needs_input": True,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"Select an active Load Balancer ({', '.join(target_classes)}) for {f['ci_name']}.",
                "warnings": [],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
            }

        target_ci = self.model_cis_by_id.get(target_id)
        if not target_ci or target_ci.get("is_retired") or target_ci.get("logical_class") not in target_classes:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": "Invalid Load Balancer target CI for this rule.",
                "warnings": [f"Target CI must be active and belong to: {', '.join(target_classes)}."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
            }

        attr_rule = (f.get("allowed_target_rules") or {}).get(target_ci.get("logical_class") or "")
        if attr_rule and attr_rule.get("attribute"):
            attribute = str(attr_rule["attribute"])
            allowed_vals = [str(v) for v in (attr_rule.get("allowed_values") or [])]
            allowed_norm = {v.strip().lower() for v in allowed_vals}
            target_table = target_ci.get("raw_class_name") or "cmdb_ci"
            live_target = get_record(self.client, target_table, target_id, ["sys_id", attribute])
            if live_target is not None:
                attr_raw = _ref_value(live_target, attribute).strip()
                attr_disp = _display_value(live_target, attribute).strip()
                if attr_raw.lower() not in allowed_norm and attr_disp.lower() not in allowed_norm:
                    return {
                        "ok": True,
                        "blocked": True,
                        "needs_input": False,
                        "dry_run": self.dry_run,
                        "target_id": f["finding_id"],
                        "finding_id": f["finding_id"],
                        "rule_id": rule_id,
                        "action_choice": action_choice,
                        "summary": "Invalid Load Balancer target type for this rule.",
                        "warnings": [
                            f"{target_ci['name']} has {attribute}='{attr_disp or attr_raw or '(empty)'}'; "
                            f"expected one of: {', '.join(allowed_vals)}."
                        ],
                        "operations": [],
                        "available_actions": available_actions,
                        "target_classes": target_classes,
                        "suggested_target_id": suggested_id,
                    }

        table = f["ci_raw_class"] or "cmdb_ci"
        ci_id = f["ci_sys_id"]
        live_ci = get_record(self.client, table, ci_id, ["sys_id", "name", "operational_status", field_name])
        if live_ci is None:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"CI {f['ci_name']} not found in {table}.",
                "warnings": ["This CI may have been deleted or moved."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
            }
        cur_lb_raw = _ref_value(live_ci, field_name)
        if cur_lb_raw == target_id:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"{f['ci_name']} already references {target_ci['name']} in '{field_name}'.",
                "warnings": ["Refresh the audit to update the view."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
            }
        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": rule_id,
            "action_choice": action_choice,
            "affected_ci_ids": [ci_id],
            "effect_summary": "lb_updated",
            "summary": f"Set '{field_name}' on {f['ci_name']} to {target_ci['name']}.",
            "warnings": warnings,
            "operations": [
                {
                    "method": "PATCH",
                    "table": table,
                    "sys_id": ci_id,
                    "path": f"/api/now/table/{table}/{ci_id}",
                    "payload": {field_name: target_id},
                    "description": f"Update '{field_name}' on {f['ci_name']} to {target_ci['name']}",
                    "before": {field_name: cur_lb_raw},
                }
            ],
            "available_actions": available_actions,
            "target_classes": target_classes,
            "suggested_target_id": suggested_id,
        }

    def _plan_attach_parent(self, f: dict[str, Any], req: dict[str, Any], available_actions: list[dict[str, str]], warnings: list[str]) -> dict[str, Any]:
        rule_id = f["rule_id"]
        action_choice = "attach_parent"
        target_classes, rel_type_name = self._orphan_target_spec(rule_id, f)
        suggested_candidates = list(f.get("suggested_parent_candidates") or [])
        suggested_id = (
            self.suggest_ba_for_bs(f["ci_name"])
            if rule_id == "LC-BS-NO-BA"
            else str(f.get("suggested_target_sys_id") or "").strip()
        )
        suggestion_reason = ""
        if rule_id == "STR-LBS-NO-PARENT" and suggested_candidates:
            top = suggested_candidates[0]
            pools_str = ", ".join(top.get("via_pools") or [])
            if top.get("is_clear_winner"):
                suggestion_reason = (
                    f"Suggested Business Service '{top['name']}' inferred from "
                    f"{top['resource_count']}/{top['total_resources']} active backend resource(s)"
                    + (f" via {pools_str}." if pools_str else ".")
                )
            else:
                tied = [c for c in suggested_candidates if c["resource_count"] == top["resource_count"]]
                tied_names = ", ".join(c["name"] for c in tied[:4])
                suggestion_reason = (
                    f"Tie between {len(tied)} Business Services "
                    f"({top['resource_count']}/{top['total_resources']} active backend resource(s) each: {tied_names}). "
                    "Select the parent CI manually."
                )

        target_id = str(req.get("target_ci_sys_id") or "").strip()
        auto_selected = False
        if not target_id and suggested_id and rule_id == "STR-LBS-NO-PARENT":
            target_id = suggested_id
            auto_selected = True
        di_direction = str(req.get("di_direction") or "ba_parent").strip()

        if not target_id:
            if (
                rule_id == "STR-LBS-NO-PARENT"
                and len(suggested_candidates) >= 2
                and not suggested_candidates[0].get("is_clear_winner")
            ):
                warnings.append(suggestion_reason)
            return {
                "ok": True,
                "blocked": False,
                "needs_input": True,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"Select the target CI to attach {f['ci_name']} ({rel_type_name}).",
                "warnings": warnings,
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
                "suggested_candidates": suggested_candidates,
                "suggestion_reason": suggestion_reason,
                "expected_type_name": rel_type_name,
            }

        target_ci = self.model_cis_by_id.get(target_id)
        if not target_ci or target_ci.get("logical_class") not in target_classes:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": "Invalid target CI for this rule.",
                "warnings": [f"Target CI must belong to: {', '.join(target_classes)}."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
                "suggested_candidates": suggested_candidates,
                "suggestion_reason": suggestion_reason,
            }

        if target_id == f["ci_sys_id"]:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": "A CI cannot be attached to itself.",
                "warnings": ["Select another target CI."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
                "suggested_candidates": suggested_candidates,
                "suggestion_reason": suggestion_reason,
            }

        # A switch attached under a parent stack uses the stack membership type
        if rule_id == "STR-INFRA-NO-PARENT" and target_ci.get("logical_class") == "network_device":
            rel_type_name = "Members::Member of"

        if rule_id in {"LC-BS-NO-BA", "STR-INFRA-NO-PARENT", "STR-LBS-NO-PARENT", "STR-LBP-NO-PARENT"}:
            p_id, c_id = target_id, f["ci_sys_id"]
            p_name, c_name = target_ci["name"], f["ci_name"]
        elif rule_id in {"STR-DB-NO-HOST", "STR-NO-CHILD"}:
            p_id, c_id = f["ci_sys_id"], target_id
            p_name, c_name = f["ci_name"], target_ci["name"]
        else:
            if di_direction == "di_parent":
                p_id, c_id = f["ci_sys_id"], target_id
                p_name, c_name = f["ci_name"], target_ci["name"]
            else:
                p_id, c_id = target_id, f["ci_sys_id"]
                p_name, c_name = target_ci["name"], f["ci_name"]

        type_sys_id, canonical_type = self.resolve_type_sys_id(rel_type_name)
        existing = find_matching_relationships(self.client, p_id, c_id, type_sys_id)
        if existing:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": f["finding_id"],
                "finding_id": f["finding_id"],
                "rule_id": rule_id,
                "action_choice": action_choice,
                "summary": f"Relationship {p_name} → {c_name} [{canonical_type}] already exists.",
                "warnings": ["No creation needed; refresh the audit."],
                "operations": [],
                "available_actions": available_actions,
                "target_classes": target_classes,
                "suggested_target_id": suggested_id,
                "suggested_candidates": suggested_candidates,
                "suggestion_reason": suggestion_reason,
            }

        if auto_selected and len(suggested_candidates) > 1:
            others = ", ".join(
                f"{c['name']} ({c['resource_count']}/{c['total_resources']})"
                for c in suggested_candidates[1:4]
            )
            warnings.append(
                f"Other candidate Business Service(s) also found behind this LB Service: {others}. "
                "Verify before confirming."
            )

        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": f["finding_id"],
            "finding_id": f["finding_id"],
            "rule_id": rule_id,
            "action_choice": action_choice,
            "affected_ci_ids": [f["ci_sys_id"]],
            "effect_summary": "attached",
            "summary": f"Create relationship {p_name} → {c_name} [{canonical_type}].",
            "warnings": warnings,
            "operations": [
                {
                    "method": "POST",
                    "table": "cmdb_rel_ci",
                    "sys_id": "",
                    "path": "/api/now/table/cmdb_rel_ci",
                    "payload": {"parent": p_id, "child": c_id, "type": type_sys_id},
                    "description": f"Create {p_name} → {c_name} [{canonical_type}]",
                    "before": None,
                }
            ],
            "available_actions": available_actions,
            "target_classes": target_classes,
            "suggested_target_id": suggested_id,
            "suggested_candidates": suggested_candidates,
            "suggestion_reason": suggestion_reason,
        }

    @staticmethod
    def _orphan_target_spec(rule_id: str, finding: dict[str, Any] | None = None) -> tuple[list[str], str]:
        if rule_id == "LC-BS-NO-BA":
            return ["business_app"], "Instantiates::Instance of"
        if rule_id == "STR-INFRA-NO-PARENT":
            f = finding or {}
            if f.get("logical_class") == "network_device":
                return ["business_service", "network_device"], "Depends on::Used by"
            return ["business_service", "lb_pool"], "Depends on::Used by"
        if rule_id == "STR-DB-NO-HOST":
            return ["server", "cloud_resource"], "Hosted on::Hosts"
        if rule_id == "STR-DI-NO-BA":
            return ["business_app"], "Receives data from::Sends data to"
        if rule_id == "STR-LBS-NO-PARENT":
            return ["business_service", "lb_pool"], "Depends on::Used by"
        if rule_id == "STR-LBP-NO-PARENT":
            return ["lb_service"], "Depends on::Used by"
        if rule_id == "STR-NO-CHILD":
            f = finding or {}
            return (
                list(f.get("allowed_child_classes") or []),
                str(f.get("expected_child_rel_type") or "Depends on::Used by"),
            )
        raise ValueError(f"Unknown orphan rule: {rule_id}")

    # =========================================================================
    # MODULE 2: APPLICATION DUPLICATES
    # =========================================================================
    def _suggest_bs_name(self, bs_name: str, master_name: str) -> str:
        m = self._env_re.search((bs_name or "").strip())
        if m:
            return f"{master_name} - {m.group(1)}"
        return f"{master_name} - Production"

    def _determine_dup_actions(
        self, group: dict[str, Any], member: dict[str, Any]
    ) -> tuple[str, list[dict[str, str]]]:
        role_hint = member.get("role_hint", "auto")
        cls = member.get("sys_class_name", "")
        st = member.get("operational_status", "")
        is_master = bool(member.get("is_recommended_master"))
        cat = group.get("category", "")
        cat_num = int(cat.split()[0]) if cat and cat[0] in "123" else 1

        master_mem = next((m for m in group.get("members", []) if m.get("is_recommended_master")), None)
        master_is_ba = bool(master_mem and master_mem.get("sys_class_name") == "Business Application")
        has_distinct_master = bool(
            master_mem and master_mem.get("sys_id") and master_mem.get("sys_id") != member.get("sys_id")
        )

        actions: list[dict[str, str]] = []

        def add_act(aid: str, label: str) -> None:
            if not any(a["id"] == aid for a in actions):
                actions.append({"id": aid, "label": label})

        if role_hint == "bs_mismatch":
            add_act("rename_bs", "Rename Business Service to match master BA")
            if master_is_ba:
                add_act("link_bs_to_master", "Create Instantiates relationship to master BA")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            return "rename_bs", actions

        if is_master:
            if cls in ("Application Software", "Configuration Item"):
                add_act("promote_create_ba", "Create new Business Application + transfer links + retire old CI")
                add_act("reclassify_class", "Reclassify in-place (PATCH sys_class_name → Business Application)")
                add_act("rename_ci", "Rename this CI")
                add_act("retire_ci", "Set CI to Retired (status 6)")
                return "promote_create_ba", actions
            add_act("none", "No default remediation needed (master CI)")
            if cls == "Business Service" and master_is_ba and has_distinct_master:
                add_act("link_bs_to_master", "Create Instantiates relationship to master BA")
            add_act("rename_ci", "Rename this CI")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            return "none", actions

        if role_hint == "csdm_bs":
            add_act("none", "No destructive action recommended (conformant CSDM BS)")
            if master_is_ba:
                add_act("link_bs_to_master", "Verify / create Instantiates relationship to master BA")
            add_act("rename_bs", "Rename Business Service")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            return "none", actions

        if role_hint == "bs_anomaly":
            if st in ("Non-Operational", "Retired"):
                default_act = "retire_ci"
            elif cls == "Business Service" and master_is_ba:
                default_act = "link_bs_to_master"
            else:
                default_act = "merge_and_retire" if has_distinct_master else "retire_ci"
            if has_distinct_master:
                add_act("merge_and_retire", "Transfer links to master + set to Retired")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            if cls == "Business Service":
                add_act("rename_bs", "Rename Business Service")
                if master_is_ba:
                    add_act("link_bs_to_master", "Create Instantiates relationship to master BA")
            return default_act, actions

        if cat_num == 1:
            if st in ("Non-Operational", "Retired") or not has_distinct_master:
                default_act = "retire_ci"
            else:
                default_act = "merge_and_retire"
            if has_distinct_master:
                add_act("merge_and_retire", "Transfer links to master + set to Retired")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            add_act("rename_ci", "Rename this CI")
            return default_act, actions

        if cat_num == 2:
            if st in ("Non-Operational", "Retired"):
                default_act = "retire_ci"
            elif cls in ("Application Software", "Configuration Item"):
                default_act = "promote_create_ba"
            else:
                default_act = "none"
            if default_act == "none":
                add_act("none", "Keep if distinct entity/country (governance review)")
            if cls in ("Application Software", "Configuration Item"):
                add_act("promote_create_ba", "Create new Business Application + transfer links + retire old CI")
                add_act("reclassify_class", "Reclassify in-place (PATCH sys_class_name → Business Application)")
            if has_distinct_master:
                add_act("merge_and_retire", "Transfer links to master + set to Retired")
            add_act("retire_ci", "Set CI to Retired (status 6)")
            add_act("rename_ci", "Rename this CI")
            return default_act, actions

        if st in ("Non-Operational", "Retired") or cls == "Configuration Item":
            default_act = "retire_ci"
        else:
            default_act = "none"
        if default_act == "none":
            add_act("none", "Keep / link as CSDM module (manual review)")
        add_act("retire_ci", "Set CI to Retired (status 6)")
        if has_distinct_master:
            add_act("merge_and_retire", "Transfer links to master + set to Retired")
        if cls in ("Application Software", "Configuration Item"):
            add_act("promote_create_ba", "Create new Business Application + transfer links + retire old CI")
            add_act("reclassify_class", "Reclassify in-place (PATCH sys_class_name → Business Application)")
        add_act("rename_ci", "Rename this CI")
        return default_act, actions

    def _plan_transfer_relations(
        self,
        source_id: str,
        target_id: str,
        target_label: str,
        warnings: list[str],
    ) -> list[dict[str, Any]]:
        ops: list[dict[str, Any]] = []
        rels = find_ci_relationships(self.client, source_id)
        planned_new_edges: set[tuple[str, str, str]] = set()
        skipped_self = 0
        dedup_count = 0

        for rel in rels:
            rsid = _ref_value(rel, "sys_id")
            p_id = _ref_value(rel, "parent")
            c_id = _ref_value(rel, "child")
            t_id = _ref_value(rel, "type")
            t_lbl = _display_value(rel, "type") or t_id
            if not rsid or not p_id or not c_id or not t_id:
                continue

            new_p = target_id if p_id == source_id else p_id
            new_c = target_id if c_id == source_id else c_id

            if new_p == new_c:
                skipped_self += 1
            else:
                edge_key = (new_p, new_c, t_id)
                already_exists = edge_key in planned_new_edges
                if not already_exists and target_id != CREATED_BA_PLACEHOLDER:
                    existing = find_matching_relationships(self.client, new_p, new_c, t_id)
                    already_exists = bool(existing)

                if already_exists:
                    dedup_count += 1
                else:
                    planned_new_edges.add(edge_key)
                    ops.append(
                        {
                            "method": "POST",
                            "table": "cmdb_rel_ci",
                            "sys_id": "",
                            "path": "/api/now/table/cmdb_rel_ci",
                            "payload": {"parent": new_p, "child": new_c, "type": t_id},
                            "description": f"Transfer relationship [{t_lbl}] to {target_label}",
                            "before": {},
                        }
                    )

            ops.append(
                {
                    "method": "DELETE",
                    "table": "cmdb_rel_ci",
                    "sys_id": rsid,
                    "path": f"/api/now/table/cmdb_rel_ci/{rsid}",
                    "payload": None,
                    "description": f"Delete old relationship {rsid} on source CI [{t_lbl}]",
                    "before": {"parent": p_id, "child": c_id, "type": t_id},
                }
            )

        if skipped_self:
            warnings.append(f"{skipped_self} direct relationship(s) between CI and target skipped (self-loop avoided).")
        if dedup_count:
            warnings.append(f"{dedup_count} relationship(s) already present on target (automatically deduplicated).")
        return ops

    def _plan_duplicates_module(self, req: dict[str, Any]) -> dict[str, Any]:
        target_kind = str(req.get("target_kind") or "member").strip()
        if target_kind == "missing_relation":
            return self._plan_missing_relation(req)
        return self._plan_dup_member_remediation(req)

    def _plan_missing_relation(self, req: dict[str, Any]) -> dict[str, Any]:
        bs_id = str(req.get("bs_sys_id") or "").strip()
        ba_id = str(req.get("ba_sys_id") or "").strip()
        if (bs_id, ba_id) not in self.missing_rels_by_key:
            raise KeyError(f"Missing relationship not found: BS={bs_id}, BA={ba_id}")
        rel_info, ba_info = self.missing_rels_by_key[(bs_id, ba_id)]
        target_id = f"missing_rel:{bs_id}:{ba_id}"
        available = [{"id": "link_missing_bs_ba", "label": f"Create {INSTANTIATES_TYPE_NAME} relationship"}]

        live_ba = get_record(self.client, "cmdb_ci_business_app", ba_id, ["sys_id", "name", "operational_status"])
        live_bs = get_record(self.client, "cmdb_ci_service", bs_id, ["sys_id", "name", "operational_status"])
        if live_ba is None or live_bs is None:
            return {
                "ok": True,
                "blocked": True,
                "dry_run": self.dry_run,
                "target_kind": "missing_relation",
                "target_id": target_id,
                "action_choice": "link_missing_bs_ba",
                "summary": "BA or BS not found in ServiceNow.",
                "warnings": ["One of the two CIs no longer exists; refresh the audit."],
                "operations": [],
                "available_actions": available,
            }

        if _ref_value(live_ba, "operational_status") == "6" or _ref_value(live_bs, "operational_status") == "6":
            return {
                "ok": True,
                "blocked": True,
                "dry_run": self.dry_run,
                "target_kind": "missing_relation",
                "target_id": target_id,
                "action_choice": "link_missing_bs_ba",
                "summary": "Cannot link a CI already in Retired status (6).",
                "warnings": ["The BA or BS was set to Retired since the last audit."],
                "operations": [],
                "available_actions": available,
            }

        type_id, type_label = self.resolve_type_sys_id(INSTANTIATES_TYPE_NAME)
        existing = find_matching_relationships(self.client, ba_id, bs_id, type_id)
        if existing:
            return {
                "ok": True,
                "blocked": True,
                "dry_run": self.dry_run,
                "target_kind": "missing_relation",
                "target_id": target_id,
                "action_choice": "link_missing_bs_ba",
                "summary": f"Relationship {ba_info['name']} → {rel_info['bs_name']} [{type_label}] already exists.",
                "warnings": ["Duplicate guard: no creation needed."],
                "operations": [],
                "available_actions": available,
            }

        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "missing_relation",
            "target_id": target_id,
            "action_choice": "link_missing_bs_ba",
            "affected_ci_ids": [bs_id],
            "effect_summary": "linked",
            "summary": f"Create relationship {ba_info['name']} → {rel_info['bs_name']} [{type_label}].",
            "warnings": [],
            "operations": [
                {
                    "method": "POST",
                    "table": "cmdb_rel_ci",
                    "sys_id": "",
                    "path": "/api/now/table/cmdb_rel_ci",
                    "payload": {"parent": ba_id, "child": bs_id, "type": type_id},
                    "description": f"Create cmdb_rel_ci relationship {ba_info['name']} → {rel_info['bs_name']} [{type_label}]",
                    "before": {},
                }
            ],
            "available_actions": available,
        }

    def _dup_blocked_plan(
        self,
        *,
        target_id: str,
        group_id: str,
        sys_id: str,
        action_choice: str,
        available_actions: list[dict[str, Any]],
        summary: str,
        warnings: list[str],
        suggested_name: str | None = None,
    ) -> dict[str, Any]:
        plan: dict[str, Any] = {
            "ok": True,
            "blocked": True,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": target_id,
            "group_id": group_id,
            "sys_id": sys_id,
            "action_choice": action_choice,
            "summary": summary,
            "warnings": warnings,
            "operations": [],
            "available_actions": available_actions,
        }
        if suggested_name is not None:
            plan["suggested_name"] = suggested_name
        return plan

    def _plan_dup_none(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return self._dup_blocked_plan(
            target_id=ctx["target_id"],
            group_id=ctx["group_id"],
            sys_id=ctx["sys_id"],
            action_choice="none",
            available_actions=ctx["available_actions"],
            summary=f"No automatic default change recommended for '{ctx['member']['clean_name']}'.",
            warnings=[
                "Select another action from the dropdown if you want to rename, link, promote, or retire this CI."
            ],
        )

    def _plan_dup_retire_ci(self, ctx: dict[str, Any]) -> dict[str, Any]:
        live_name = ctx["live_name"]
        cur_op_raw = ctx["cur_op_raw"]
        cur_op_label = ctx["cur_op_label"]
        raw_class = ctx["raw_class"]
        sys_id = ctx["sys_id"]
        if cur_op_raw == "6":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"'{live_name}' is already in Retired status (6).",
                warnings=["No write operation needed."],
            )
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": ctx["action_choice"],
            "affected_ci_ids": [sys_id],
            "effect_summary": "retired",
            "summary": f"Set '{live_name}' ({ctx['member']['sys_class_name']}) to Retired status (6) (current: {cur_op_label or cur_op_raw}).",
            "warnings": ["Linked incidents or change requests are not modified by this action."],
            "operations": [
                {
                    "method": "PATCH",
                    "table": raw_class,
                    "sys_id": sys_id,
                    "path": f"/api/now/table/{raw_class}/{sys_id}",
                    "payload": {"operational_status": "6"},
                    "description": f"Set {raw_class}/{sys_id} ({live_name}) to operational_status=6 (Retired)",
                    "before": {"operational_status": cur_op_raw},
                }
            ],
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_merge_and_retire(self, ctx: dict[str, Any]) -> dict[str, Any]:
        sys_id = ctx["sys_id"]
        live_name = ctx["live_name"]
        cur_op_raw = ctx["cur_op_raw"]
        raw_class = ctx["raw_class"]
        master_id = ctx["master_id"]
        master_name = ctx["master_name"]
        warnings: list[str] = []
        if cur_op_raw == "6":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"'{live_name}' is already in Retired status (6).",
                warnings=["Merge blocked: source CI is already retired."],
            )
        if not master_id or master_id == sys_id:
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary="No distinct master CI available for merge.",
                warnings=["Use 'Set CI to Retired' instead."],
            )
        live_master = get_record(self.client, ctx["master_table"], master_id, ["sys_id", "name", "operational_status"])
        if live_master is None or _ref_value(live_master, "operational_status") == "6":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"Master CI '{master_name}' is missing or Retired.",
                warnings=["Cannot transfer relationships to an inactive/missing master."],
            )
        ops = self._plan_transfer_relations(sys_id, master_id, master_name, warnings)
        ops.append(
            {
                "method": "PATCH",
                "table": raw_class,
                "sys_id": sys_id,
                "path": f"/api/now/table/{raw_class}/{sys_id}",
                "payload": {"operational_status": "6"},
                "description": f"Set duplicate {raw_class}/{sys_id} ({live_name}) to operational_status=6 (Retired)",
                "before": {"operational_status": cur_op_raw},
            }
        )
        warnings.append("Tickets/incidents linked to the source CI are not automatically retargeted.")
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": ctx["action_choice"],
            "affected_ci_ids": [sys_id],
            "effect_summary": "retired_merged",
            "summary": f"Transfer relationships from '{live_name}' to '{master_name}' and set '{live_name}' to Retired (6).",
            "warnings": warnings,
            "operations": ops,
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_rename(self, ctx: dict[str, Any]) -> dict[str, Any]:
        req = ctx["req"]
        sys_id = ctx["sys_id"]
        live_name = ctx["live_name"]
        raw_class = ctx["raw_class"]
        master_id = ctx["master_id"]
        master_mem = ctx["master_mem"]
        master_name = ctx["master_name"]
        action_choice = ctx["action_choice"]
        suggested = self._suggest_bs_name(live_name, master_name) if action_choice == "rename_bs" else live_name
        new_name = str(req.get("new_name") if req.get("new_name") is not None else suggested).strip()
        link_to_master = bool(req.get("link_to_master"))
        warnings: list[str] = []
        ops: list[dict[str, Any]] = []
        if not new_name:
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=action_choice,
                available_actions=ctx["available_actions"],
                summary="The new name cannot be empty.",
                warnings=["Enter a valid name."],
                suggested_name=suggested,
            )
        if new_name != live_name:
            ops.append(
                {
                    "method": "PATCH",
                    "table": raw_class,
                    "sys_id": sys_id,
                    "path": f"/api/now/table/{raw_class}/{sys_id}",
                    "payload": {"name": new_name},
                    "description": f"Rename '{live_name}' to '{new_name}'",
                    "before": {"name": live_name},
                }
            )
        if link_to_master and master_id and master_mem and master_mem.get("sys_class_name") == "Business Application":
            type_id, type_label = self.resolve_type_sys_id(INSTANTIATES_TYPE_NAME)
            if not find_matching_relationships(self.client, master_id, sys_id, type_id):
                ops.append(
                    {
                        "method": "POST",
                        "table": "cmdb_rel_ci",
                        "sys_id": "",
                        "path": "/api/now/table/cmdb_rel_ci",
                        "payload": {"parent": master_id, "child": sys_id, "type": type_id},
                        "description": f"Link {master_name} → {new_name} [{type_label}]",
                        "before": {},
                    }
                )
            else:
                warnings.append("Instantiates relationship to master BA already exists.")

        if not ops:
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=action_choice,
                available_actions=ctx["available_actions"],
                summary=f"Name is already '{live_name}' and no new relationship needs to be created.",
                warnings=["Edit the new name to perform a rename."],
                suggested_name=suggested,
            )
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": action_choice,
            "affected_ci_ids": [sys_id],
            "effect_summary": "renamed",
            "suggested_name": new_name,
            "summary": f"Update '{live_name}' → '{new_name}'" + (" and link to master BA" if len(ops) > 1 else "."),
            "warnings": warnings,
            "operations": ops,
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_link_bs_to_master(self, ctx: dict[str, Any]) -> dict[str, Any]:
        sys_id = ctx["sys_id"]
        live_name = ctx["live_name"]
        master_id = ctx["master_id"]
        master_mem = ctx["master_mem"]
        master_name = ctx["master_name"]
        if not master_id or not master_mem or master_mem.get("sys_class_name") != "Business Application":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary="Group master CI is not a Business Application.",
                warnings=["Cannot create an Instantiates link without a master BA."],
            )
        type_id, type_label = self.resolve_type_sys_id(INSTANTIATES_TYPE_NAME)
        if find_matching_relationships(self.client, master_id, sys_id, type_id):
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"Relationship {master_name} → {live_name} [{type_label}] already exists.",
                warnings=["Duplicate guard: link already exists."],
            )
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": ctx["action_choice"],
            "affected_ci_ids": [sys_id],
            "effect_summary": "linked",
            "summary": f"Create link {master_name} → {live_name} [{type_label}].",
            "warnings": [],
            "operations": [
                {
                    "method": "POST",
                    "table": "cmdb_rel_ci",
                    "sys_id": "",
                    "path": "/api/now/table/cmdb_rel_ci",
                    "payload": {"parent": master_id, "child": sys_id, "type": type_id},
                    "description": f"Create cmdb_rel_ci relationship {master_name} → {live_name} [{type_label}]",
                    "before": {},
                }
            ],
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_promote_create_ba(self, ctx: dict[str, Any]) -> dict[str, Any]:
        sys_id = ctx["sys_id"]
        live_ci = ctx["live_ci"]
        live_name = ctx["live_name"]
        cur_cls_raw = ctx["cur_cls_raw"]
        cur_op_raw = ctx["cur_op_raw"]
        raw_class = ctx["raw_class"]
        if cur_cls_raw == "cmdb_ci_business_app":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"'{live_name}' is already a Business Application.",
                warnings=["No promotion needed."],
            )
        if cur_op_raw == "6":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"'{live_name}' is already in Retired status (6).",
                warnings=["Promotion blocked: source CI is already retired."],
            )
        warnings: list[str] = []
        req = ctx["req"]
        new_name = str(req.get("new_name") if req.get("new_name") is not None else live_name).strip() or live_name
        ba_payload: dict[str, Any] = {"name": new_name, "operational_status": "1"}
        for fld in ("support_group", "managed_by_group", "owned_by", "manufacturer", "short_description"):
            val = _ref_value(live_ci, fld)
            if val:
                ba_payload[fld] = val

        ops: list[dict[str, Any]] = [
            {
                "method": "POST",
                "table": "cmdb_ci_business_app",
                "sys_id": "",
                "path": "/api/now/table/cmdb_ci_business_app",
                "payload": ba_payload,
                "description": f"Create Business Application '{new_name}' from '{live_name}'",
                "before": {},
                "creates_ba": True,
            }
        ]
        ops.extend(
            self._plan_transfer_relations(
                sys_id,
                CREATED_BA_PLACEHOLDER,
                f"new BA '{new_name}'",
                warnings,
            )
        )
        ops.append(
            {
                "method": "PATCH",
                "table": raw_class,
                "sys_id": sys_id,
                "path": f"/api/now/table/{raw_class}/{sys_id}",
                "payload": {"operational_status": "6"},
                "description": f"Set legacy CI {raw_class}/{sys_id} ({live_name}) to operational_status=6 (Retired)",
                "before": {"operational_status": cur_op_raw},
            }
        )
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": ctx["action_choice"],
            "affected_ci_ids": [sys_id],
            "effect_summary": "promoted",
            "suggested_name": new_name,
            "summary": f"Create Business Application '{new_name}', transfer relationships, and set '{live_name}' to Retired (6).",
            "warnings": warnings,
            "operations": ops,
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_reclassify_class(self, ctx: dict[str, Any]) -> dict[str, Any]:
        sys_id = ctx["sys_id"]
        live_name = ctx["live_name"]
        cur_cls_raw = ctx["cur_cls_raw"]
        if cur_cls_raw == "cmdb_ci_business_app":
            return self._dup_blocked_plan(
                target_id=ctx["target_id"],
                group_id=ctx["group_id"],
                sys_id=sys_id,
                action_choice=ctx["action_choice"],
                available_actions=ctx["available_actions"],
                summary=f"'{live_name}' is already in class cmdb_ci_business_app.",
                warnings=["No change needed."],
            )
        return {
            "ok": True,
            "blocked": False,
            "dry_run": self.dry_run,
            "target_kind": "member",
            "target_id": ctx["target_id"],
            "group_id": ctx["group_id"],
            "sys_id": sys_id,
            "action_choice": ctx["action_choice"],
            "affected_ci_ids": [sys_id],
            "effect_summary": "reclassified",
            "summary": f"Reclassify '{live_name}' from {cur_cls_raw} to cmdb_ci_business_app.",
            "warnings": [
                "Warning: a direct PATCH on sys_class_name may be blocked by ServiceNow ACLs or reset class-specific attributes."
            ],
            "operations": [
                {
                    "method": "PATCH",
                    "table": "cmdb_ci",
                    "sys_id": sys_id,
                    "path": f"/api/now/table/cmdb_ci/{sys_id}",
                    "payload": {"sys_class_name": "cmdb_ci_business_app"},
                    "description": f"Change sys_class_name from '{cur_cls_raw}' to 'cmdb_ci_business_app' on {sys_id}",
                    "before": {"sys_class_name": cur_cls_raw},
                }
            ],
            "available_actions": ctx["available_actions"],
        }

    def _plan_dup_member_remediation(self, req: dict[str, Any]) -> dict[str, Any]:
        group_id = str(req.get("group_id") or "").strip()
        sys_id = str(req.get("sys_id") or "").strip()
        if (group_id, sys_id) not in self.members_by_key:
            raise KeyError(f"CI not found in group {group_id}: {sys_id}")

        group, member = self.members_by_key[(group_id, sys_id)]
        default_action, available_actions = self._determine_dup_actions(group, member)
        action_choice = str(req.get("action_choice") or default_action).strip()
        valid_ids = {a["id"] for a in available_actions}
        if action_choice not in valid_ids:
            action_choice = default_action

        target_id = f"{group_id}:{sys_id}"
        raw_class = (member.get("raw_class_name") or "").strip() or "cmdb_ci"
        master_mem = next((m for m in group.get("members", []) if m.get("is_recommended_master")), None)
        master_id = (master_mem.get("sys_id") or "").strip() if master_mem else ""
        master_table = ((master_mem.get("raw_class_name") or "").strip() or "cmdb_ci") if master_mem else "cmdb_ci"
        master_name = master_mem["clean_name"] if master_mem else group["recommended_master_name"]

        ctx: dict[str, Any] = {
            "req": req,
            "group": group,
            "member": member,
            "group_id": group_id,
            "sys_id": sys_id,
            "target_id": target_id,
            "action_choice": action_choice,
            "available_actions": available_actions,
            "raw_class": raw_class,
            "master_mem": master_mem,
            "master_id": master_id,
            "master_table": master_table,
            "master_name": master_name,
        }
        if action_choice == "none":
            return self._plan_dup_none(ctx)

        live_ci = get_record(
            self.client,
            raw_class,
            sys_id,
            [
                "sys_id", "name", "sys_class_name", "operational_status",
                "support_group", "managed_by_group", "owned_by", "manufacturer", "short_description",
            ],
        )
        if live_ci is None:
            return self._dup_blocked_plan(
                target_id=target_id,
                group_id=group_id,
                sys_id=sys_id,
                action_choice=action_choice,
                available_actions=available_actions,
                summary=f"CI '{member['clean_name']}' not found in {raw_class}.",
                warnings=["This CI may have been deleted or moved; refresh the audit."],
            )

        ctx["live_ci"] = live_ci
        ctx["live_name"] = _display_value(live_ci, "name")
        ctx["cur_op_raw"] = _ref_value(live_ci, "operational_status")
        ctx["cur_op_label"] = _display_value(live_ci, "operational_status")
        ctx["cur_cls_raw"] = _ref_value(live_ci, "sys_class_name") or raw_class

        handlers = {
            "retire_ci": self._plan_dup_retire_ci,
            "merge_and_retire": self._plan_dup_merge_and_retire,
            "rename_bs": self._plan_dup_rename,
            "rename_ci": self._plan_dup_rename,
            "link_bs_to_master": self._plan_dup_link_bs_to_master,
            "promote_create_ba": self._plan_dup_promote_create_ba,
            "reclassify_class": self._plan_dup_reclassify_class,
        }
        handler = handlers.get(action_choice)
        if handler is not None:
            return handler(ctx)
        return self._dup_blocked_plan(
            target_id=target_id,
            group_id=group_id,
            sys_id=sys_id,
            action_choice=action_choice,
            available_actions=available_actions,
            summary=f"Unsupported action: {action_choice}",
            warnings=[],
        )

    # =========================================================================
    # MODULE 3: UNUSED CIs
    # =========================================================================
    def suggest_attachment_defaults(self, row: dict[str, Any]) -> dict[str, str]:
        raw_cls = str(row.get("raw_class_name") or "").lower()
        fam = str(row.get("class_family") or "")
        ci_id = str(row.get("sys_id") or "")
        name = str(row.get("name") or "").strip()

        suggested_target_id = ""
        suggested_rel_type = "Depends on::Used by"
        suggested_direction = "target_parent"

        with self._lock:
            rows = list(self.unused_rows_by_id.values())

        if raw_cls == "cmdb_ci_service":
            suggested_rel_type = "Instantiates::Instance of"
            suggested_direction = "target_parent"
            prefix = name.split(" - ")[0].strip().lower()
            bas = [
                r for r in rows
                if str(r.get("raw_class_name") or "").lower() == "cmdb_ci_business_app"
                and r.get("sys_id") != ci_id
            ]
            for ba in bas:
                if str(ba.get("name") or "").strip().lower() == prefix:
                    suggested_target_id = str(ba["sys_id"])
                    break
            if not suggested_target_id and prefix:
                for ba in bas:
                    if str(ba.get("name") or "").strip().lower().startswith(prefix):
                        suggested_target_id = str(ba["sys_id"])
                        break
        elif "database" in raw_cls or "db_instance" in raw_cls:
            suggested_rel_type = "Hosted on::Hosts"
            suggested_direction = "ci_parent"
        elif "data_interface" in raw_cls:
            suggested_rel_type = "Receives data from::Sends data to"
            suggested_direction = "target_parent"
        elif fam in ("Infrastructure & Servers", "Network & Security"):
            suggested_rel_type = "Depends on::Used by"
            suggested_direction = "target_parent"

        return {
            "suggested_target_id": suggested_target_id,
            "suggested_rel_type": suggested_rel_type,
            "suggested_direction": suggested_direction,
        }

    def _plan_unused_module(self, req: dict[str, Any]) -> dict[str, Any]:
        ci_sys_id = str(req.get("ci_sys_id") or "").strip()
        cluster_id = str(req.get("cluster_id") or "").strip()
        with self._lock:
            row = self.unused_rows_by_id.get(ci_sys_id) if ci_sys_id else None
            if not cluster_id and row and row.get("cluster_id"):
                cluster_id = str(row["cluster_id"])
            island = self.islands_by_id.get(cluster_id) if cluster_id else None

        if ci_sys_id and row is None:
            raise KeyError(f"CI not found in audit: {ci_sys_id}")
        if cluster_id and island is None and row is None:
            raise KeyError(f"Island not found in audit: {cluster_id}")
        if row is None and island is None:
            raise ValueError("Parameter 'ci_sys_id' or 'cluster_id' is required.")

        if row is None and island is not None:
            available_actions = [
                {"id": "retire_island", "label": f"Set island {island['cluster_id']} ({island['size']} CIs) to Retired (operational_status=6)"}
            ]
        else:
            assert row is not None
            verdict = str(row.get("verdict") or "")
            if verdict == STATUS_RETIRE:
                available_actions = [
                    {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
                    {"id": "attach_ci", "label": "Attach in cmdb_rel_ci to an active CI"},
                ]
            elif verdict == STATUS_ISLAND:
                available_actions = [
                    {"id": "retire_ci", "label": "Set this CI only to Retired (operational_status=6)"},
                ]
                if island is not None:
                    available_actions.append(
                        {"id": "retire_island", "label": f"Set entire island {island['cluster_id']} ({island['size']} CIs) to Retired"}
                    )
                available_actions.append({"id": "attach_ci", "label": "Attach in cmdb_rel_ci to an active CI"})
            elif verdict == STATUS_ISOLATED_USED:
                available_actions = [
                    {"id": "attach_ci", "label": "Attach in cmdb_rel_ci to an active CI"},
                    {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
                ]
            else:
                available_actions = [
                    {"id": "retire_ci", "label": "Set this CI to Retired (operational_status=6)"},
                    {"id": "attach_ci", "label": "Attach in cmdb_rel_ci to an active CI"},
                ]

        req_choice = str(req.get("action_choice") or "").strip()
        if not req_choice or req_choice == "default":
            action_choice = available_actions[0]["id"]
        elif any(a["id"] == req_choice for a in available_actions):
            action_choice = req_choice
        else:
            raise ValueError(f"Invalid action '{req_choice}' for this target.")

        if action_choice == "retire_ci":
            assert row is not None
            return self._plan_unused_retire_ci(row, available_actions)
        if action_choice == "retire_island":
            assert island is not None
            return self._plan_unused_retire_island(island, row, req, available_actions)
        assert row is not None
        return self._plan_unused_attach_ci(row, req, available_actions)

    def _plan_unused_retire_ci(
        self, row: dict[str, Any], available_actions: list[dict[str, str]]
    ) -> dict[str, Any]:
        ci_id = str(row["sys_id"])
        table = str(row.get("raw_class_name") or "cmdb_ci")
        warnings: list[str] = []

        if row.get("verdict") not in (STATUS_RETIRE, STATUS_ISLAND, STATUS_ISOLATED_USED):
            warnings.append(
                f"WARNING: this CI is classified as '{row.get('verdict', '')}' "
                f"(recommendation: {row.get('recommended_action', 'Keep')}). "
                "Confirm only if you want to force retirement."
            )
        if row.get("caution_flags"):
            warnings.append(f"Audit caution: {row['caution_flags']}.")

        live_ci = get_record(self.client, table, ci_id, ["sys_id", "name", "operational_status"])
        if live_ci is None:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": row.get("cluster_id", ""),
                "verdict": row.get("verdict", ""),
                "action_choice": "retire_ci",
                "summary": f"CI {row['name']} not found in {table}.",
                "warnings": ["This CI may have been deleted or moved to another class."],
                "operations": [],
                "available_actions": available_actions,
            }

        cur_op_raw = _ref_value(live_ci, "operational_status")
        cur_op_label = _display_value(live_ci, "operational_status")
        if cur_op_raw == "6" or cur_op_label.lower() == "retired":
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": row.get("cluster_id", ""),
                "verdict": row.get("verdict", ""),
                "action_choice": "retire_ci",
                "summary": f"{row['name']} is already in Retired status (6) in ServiceNow.",
                "warnings": ["Refresh the audit to update the view."],
                "operations": [],
                "available_actions": available_actions,
            }

        open_tasks = find_live_open_tasks_for_ci(self.client, ci_id, limit=5)
        if open_tasks:
            nums = ", ".join(t["number"] or t["sys_id"] for t in open_tasks)
            warnings.append(f"WARNING: {len(open_tasks)} open ticket(s) detected live ({nums}).")

        if row.get("verdict") != STATUS_ISLAND:
            live_rels = find_live_active_relationships_for_ci(self.client, ci_id, limit=10)
            if live_rels:
                warnings.append(f"WARNING: {len(live_rels)} active relationship(s) detected live in cmdb_rel_ci.")

        warnings.append(
            f"Current status: {cur_op_label} (code '{cur_op_raw}'). Only operational_status will be set to '6' (Retired)."
        )

        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": ci_id,
            "ci_sys_id": ci_id,
            "cluster_id": row.get("cluster_id", ""),
            "verdict": row.get("verdict", ""),
            "action_choice": "retire_ci",
            "affected_ci_ids": [ci_id],
            "effect_summary": "retired",
            "summary": f"Set {row['name']} ({row['sys_class_name']}) to Retired status (operational_status=6).",
            "warnings": warnings,
            "operations": [
                {
                    "method": "PATCH",
                    "table": table,
                    "sys_id": ci_id,
                    "path": f"/api/now/table/{table}/{ci_id}",
                    "payload": {"operational_status": "6"},
                    "description": f"Set {row['name']} to Retired (operational_status=6)",
                    "before": {"operational_status": cur_op_raw or "1"},
                }
            ],
            "available_actions": available_actions,
        }

    def _plan_unused_retire_island(
        self,
        island: dict[str, Any],
        row: dict[str, Any] | None,
        req: dict[str, Any],
        available_actions: list[dict[str, str]],
    ) -> dict[str, Any]:
        cid = str(island["cluster_id"])
        target_id = str(row["sys_id"]) if row else cid
        all_members = list(island.get("members") or [])
        with self._lock:
            member_rows = [self.unused_rows_by_id.get(m["sys_id"], m) for m in all_members]

        wanted_raw = req.get("selected_ci_ids")
        if isinstance(wanted_raw, list):
            wanted_set = {str(x).strip() for x in wanted_raw if str(x).strip()}
            selected_members = [m for m in member_rows if m["sys_id"] in wanted_set]
        else:
            selected_members = list(member_rows)

        island_member_options = [
            {
                "sys_id": m["sys_id"],
                "name": m["name"],
                "sys_class_name": m["sys_class_name"],
                "operational_status": m["operational_status"],
                "retirement_score": m.get("retirement_score", 0),
            }
            for m in member_rows
        ]

        warnings: list[str] = []
        operations: list[dict[str, Any]] = []
        affected_ids: list[str] = []
        for m in selected_members:
            mid = str(m["sys_id"])
            table = str(m.get("raw_class_name") or "cmdb_ci")
            live_ci = get_record(self.client, table, mid, ["sys_id", "name", "operational_status"])
            if live_ci is None:
                warnings.append(f"{m['name']} not found in {table} (skipped).")
                continue
            cur_op_raw = _ref_value(live_ci, "operational_status")
            cur_op_lbl = _display_value(live_ci, "operational_status")
            if cur_op_raw == "6" or cur_op_lbl.lower() == "retired":
                warnings.append(f"{m['name']} already Retired (skipped).")
                continue
            open_tasks = find_live_open_tasks_for_ci(self.client, mid, limit=3)
            if open_tasks:
                nums = ", ".join(t["number"] or t["sys_id"] for t in open_tasks)
                warnings.append(f"WARNING: {m['name']} has {len(open_tasks)} open ticket(s) detected live ({nums}).")
            affected_ids.append(mid)
            operations.append(
                {
                    "method": "PATCH",
                    "table": table,
                    "sys_id": mid,
                    "path": f"/api/now/table/{table}/{mid}",
                    "payload": {"operational_status": "6"},
                    "description": f"Set {m['name']} ({m['sys_class_name']}) to Retired (operational_status=6)",
                    "before": {"operational_status": cur_op_raw or "1"},
                }
            )

        if not operations:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": target_id,
                "ci_sys_id": row["sys_id"] if row else "",
                "cluster_id": cid,
                "verdict": STATUS_ISLAND,
                "action_choice": "retire_island",
                "summary": f"No eligible CI to retire in island {cid}.",
                "warnings": warnings or ["Select at least one active CI in the island."],
                "operations": [],
                "available_actions": available_actions,
                "island_members": island_member_options,
            }

        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": target_id,
            "ci_sys_id": row["sys_id"] if row else "",
            "cluster_id": cid,
            "verdict": STATUS_ISLAND,
            "action_choice": "retire_island",
            "affected_ci_ids": affected_ids,
            "effect_summary": "retired",
            "summary": f"Set {len(operations)} CI(s) in island {cid} to Retired status (operational_status=6).",
            "warnings": warnings,
            "operations": operations,
            "available_actions": available_actions,
            "island_members": island_member_options,
        }

    def _plan_unused_attach_ci(
        self,
        row: dict[str, Any],
        req: dict[str, Any],
        available_actions: list[dict[str, str]],
    ) -> dict[str, Any]:
        ci_id = str(row["sys_id"])
        defaults = self.suggest_attachment_defaults(row)
        target_ci_id = str(req.get("target_ci_sys_id") or "").strip()
        rel_type_name = str(req.get("rel_type_name") or defaults["suggested_rel_type"]).strip()
        direction = str(req.get("direction") or defaults["suggested_direction"]).strip()
        if direction not in ("target_parent", "ci_parent"):
            direction = "target_parent"

        try:
            rel_type_names = self.get_rel_type_names()
        except Exception:
            rel_type_names = [defaults["suggested_rel_type"]]

        if not target_ci_id:
            return {
                "ok": True,
                "blocked": False,
                "needs_input": True,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": "",
                "verdict": row.get("verdict", ""),
                "action_choice": "attach_ci",
                "summary": f"Select the target CI and relationship type to attach {row['name']}.",
                "warnings": [],
                "operations": [],
                "available_actions": available_actions,
                "suggested_target_id": defaults["suggested_target_id"],
                "suggested_rel_type": defaults["suggested_rel_type"],
                "suggested_direction": defaults["suggested_direction"],
                "rel_type_names": rel_type_names,
            }

        if target_ci_id == ci_id:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": "",
                "verdict": row.get("verdict", ""),
                "action_choice": "attach_ci",
                "summary": "A CI cannot be linked to itself.",
                "warnings": ["Choose a different target CI."],
                "operations": [],
                "available_actions": available_actions,
                "suggested_target_id": defaults["suggested_target_id"],
                "suggested_rel_type": defaults["suggested_rel_type"],
                "suggested_direction": defaults["suggested_direction"],
                "rel_type_names": rel_type_names,
            }

        with self._lock:
            target_row = self.unused_rows_by_id.get(target_ci_id) or self.cis_by_id.get(target_ci_id)
        if not target_row:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": "",
                "verdict": row.get("verdict", ""),
                "action_choice": "attach_ci",
                "summary": f"Target CI not found: {target_ci_id}.",
                "warnings": ["Select a target CI within the current scope."],
                "operations": [],
                "available_actions": available_actions,
                "rel_type_names": rel_type_names,
            }

        target_table = str(target_row.get("raw_class_name") or "cmdb_ci")
        live_target = get_record(self.client, target_table, target_ci_id, ["sys_id", "operational_status"])
        if live_target is None or _ref_value(live_target, "operational_status") == "6":
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": "",
                "verdict": row.get("verdict", ""),
                "action_choice": "attach_ci",
                "summary": f"Target CI {target_row['name']} is missing or Retired.",
                "warnings": ["Choose an active target CI."],
                "operations": [],
                "available_actions": available_actions,
                "rel_type_names": rel_type_names,
            }

        type_sys_id, canonical_type = self.resolve_type_sys_id(rel_type_name)
        if direction == "ci_parent":
            p_id, c_id = ci_id, target_ci_id
            p_name, c_name = row["name"], target_row["name"]
        else:
            p_id, c_id = target_ci_id, ci_id
            p_name, c_name = target_row["name"], row["name"]

        existing = find_matching_relationships(self.client, p_id, c_id, type_sys_id)
        if existing:
            return {
                "ok": True,
                "blocked": True,
                "needs_input": False,
                "dry_run": self.dry_run,
                "target_id": ci_id,
                "ci_sys_id": ci_id,
                "cluster_id": "",
                "verdict": row.get("verdict", ""),
                "action_choice": "attach_ci",
                "summary": f"Relationship {p_name} → {c_name} [{canonical_type}] already exists in ServiceNow.",
                "warnings": ["No creation needed; refresh the audit."],
                "operations": [],
                "available_actions": available_actions,
                "suggested_target_id": defaults["suggested_target_id"],
                "suggested_rel_type": canonical_type,
                "suggested_direction": direction,
                "rel_type_names": rel_type_names,
            }

        return {
            "ok": True,
            "blocked": False,
            "needs_input": False,
            "dry_run": self.dry_run,
            "target_id": ci_id,
            "ci_sys_id": ci_id,
            "cluster_id": "",
            "verdict": row.get("verdict", ""),
            "action_choice": "attach_ci",
            "affected_ci_ids": [ci_id],
            "effect_summary": "attached",
            "summary": f"Create relationship {p_name} → {c_name} [{canonical_type}].",
            "warnings": [],
            "operations": [
                {
                    "method": "POST",
                    "table": "cmdb_rel_ci",
                    "sys_id": "",
                    "path": "/api/now/table/cmdb_rel_ci",
                    "payload": {"parent": p_id, "child": c_id, "type": type_sys_id},
                    "description": f"Create {p_name} → {c_name} [{canonical_type}]",
                    "before": None,
                }
            ],
            "available_actions": available_actions,
            "suggested_target_id": defaults["suggested_target_id"],
            "suggested_rel_type": canonical_type,
            "suggested_direction": direction,
            "rel_type_names": rel_type_names,
        }

    # =========================================================================
    # EXECUTION, JSONL AUDIT LOG & GLOBAL ROLLBACK
    # =========================================================================
    def _append_log_entry(self, entry: dict[str, Any]) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with self.audit_log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def read_audit_log(self) -> list[dict[str, Any]]:
        """Read the JSONL remediation audit log and mark rolled-back entries."""
        if not self.audit_log_path.exists():
            return []
        raw_entries: list[dict[str, Any]] = []
        with self._lock:
            for line in self.audit_log_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    raw_entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        rolled_back_targets = {
            e.get("target_remediation_id")
            for e in raw_entries
            if e.get("kind") == "rollback" and e.get("target_remediation_id")
        }
        for e in raw_entries:
            if e.get("kind") == "remediation":
                e["rolled_back"] = e.get("remediation_id") in rolled_back_targets
                e["rollback_available"] = bool(
                    not e.get("dry_run") and not e["rolled_back"] and e.get("rollback_operations")
                )
        return raw_entries

    def execute_remediation(self, req: dict[str, Any]) -> dict[str, Any]:
        """Execute the remediation (or simulate it when dry_run=True) and log before/after state."""
        plan = self.plan_remediation(req)
        if plan["blocked"] or not plan["operations"]:
            return {
                "ok": False,
                "module": plan["module"],
                "blocked": plan["blocked"],
                "dry_run": self.dry_run,
                "target_id": plan["target_id"],
                "action_choice": plan["action_choice"],
                "summary": plan["summary"],
                "warnings": plan["warnings"],
                "operations": plan["operations"],
                "affected_ci_ids": [],
                "affected_rel_ids": [],
                "effect_summary": "",
            }

        remediation_id = f"REM-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
        if self.dry_run:
            entry = {
                "kind": "remediation",
                "module": plan["module"],
                "remediation_id": remediation_id,
                "timestamp": _utc_now_iso(),
                "dry_run": True,
                "target_id": plan["target_id"],
                "action_choice": plan["action_choice"],
                "summary": plan["summary"],
                "affected_ci_ids": plan["affected_ci_ids"],
                "affected_rel_ids": plan["affected_rel_ids"],
                "effect_summary": plan["effect_summary"],
                "operations": plan["operations"],
                "rollback_operations": [],
            }
            self._append_log_entry(entry)
            return {
                "ok": True,
                "module": plan["module"],
                "dry_run": True,
                "remediation_id": remediation_id,
                "rollback_available": False,
                "target_id": plan["target_id"],
                "action_choice": plan["action_choice"],
                "summary": plan["summary"],
                "warnings": plan["warnings"],
                "operations": plan["operations"],
                "affected_ci_ids": plan["affected_ci_ids"],
                "affected_rel_ids": plan["affected_rel_ids"],
                "effect_summary": plan["effect_summary"],
            }

        rollback_ops: list[dict[str, Any]] = []
        executed_ops: list[dict[str, Any]] = []
        created_ba_id = ""

        for op in plan["operations"]:
            method = op["method"]
            table = op["table"]
            sys_id = op["sys_id"]
            payload = dict(op["payload"]) if isinstance(op.get("payload"), dict) else None
            before = op.get("before") or {}

            if payload and created_ba_id:
                for k, v in list(payload.items()):
                    if v == CREATED_BA_PLACEHOLDER:
                        payload[k] = created_ba_id

            if method == "POST" and table == "cmdb_rel_ci":
                created = create_relationship(
                    self.client,
                    str((payload or {})["parent"]),
                    str((payload or {})["child"]),
                    str((payload or {})["type"]),
                )
                created_id = _ref_value(created, "sys_id")
                executed_ops.append({**op, "payload": payload, "created_sys_id": created_id, "status": "created"})
                if created_id:
                    rollback_ops.append(
                        {
                            "method": "DELETE",
                            "table": "cmdb_rel_ci",
                            "sys_id": created_id,
                            "path": f"/api/now/table/cmdb_rel_ci/{created_id}",
                            "payload": None,
                            "description": f"Delete created relationship ({created_id})",
                        }
                    )
            elif method == "POST":
                created = create_record(self.client, table, payload or {})
                created_id = _ref_value(created, "sys_id")
                if op.get("creates_ba") and created_id:
                    created_ba_id = created_id
                executed_ops.append({**op, "payload": payload, "created_sys_id": created_id, "status": "created"})
                if created_id:
                    rollback_ops.append(
                        {
                            "method": "DELETE",
                            "table": table,
                            "sys_id": created_id,
                            "path": f"/api/now/table/{table}/{created_id}",
                            "payload": None,
                            "fallback_patch": {"operational_status": "6"},
                            "description": f"Delete (or retire) created CI {table}/{created_id}",
                        }
                    )
            elif method == "PATCH":
                patch_record(self.client, table, sys_id, payload or {})
                executed_ops.append({**op, "payload": payload, "status": "updated"})
                if before:
                    rollback_ops.append(
                        {
                            "method": "PATCH",
                            "table": table,
                            "sys_id": sys_id,
                            "path": f"/api/now/table/{table}/{sys_id}",
                            "payload": before,
                            "description": f"Restore previous state of {table}/{sys_id}",
                        }
                    )
            elif method == "DELETE":
                delete_relationship(self.client, sys_id)
                executed_ops.append({**op, "status": "deleted"})
                if before.get("parent") and before.get("child") and before.get("type"):
                    rollback_ops.append(
                        {
                            "method": "POST",
                            "table": "cmdb_rel_ci",
                            "sys_id": "",
                            "path": "/api/now/table/cmdb_rel_ci",
                            "payload": {
                                "parent": before["parent"],
                                "child": before["child"],
                                "type": before["type"],
                            },
                            "description": f"Recreate deleted relationship ({sys_id})",
                        }
                    )

        entry = {
            "kind": "remediation",
            "module": plan["module"],
            "remediation_id": remediation_id,
            "timestamp": _utc_now_iso(),
            "dry_run": False,
            "target_id": plan["target_id"],
            "action_choice": plan["action_choice"],
            "summary": plan["summary"],
            "created_ba_sys_id": created_ba_id,
            "affected_ci_ids": plan["affected_ci_ids"],
            "affected_rel_ids": plan["affected_rel_ids"],
            "effect_summary": plan["effect_summary"],
            "operations": executed_ops,
            "rollback_operations": rollback_ops,
        }
        self._append_log_entry(entry)
        return {
            "ok": True,
            "module": plan["module"],
            "dry_run": False,
            "remediation_id": remediation_id,
            "rollback_available": bool(rollback_ops),
            "target_id": plan["target_id"],
            "action_choice": plan["action_choice"],
            "created_ba_sys_id": created_ba_id,
            "summary": plan["summary"],
            "warnings": plan["warnings"],
            "operations": executed_ops,
            "affected_ci_ids": plan["affected_ci_ids"],
            "affected_rel_ids": plan["affected_rel_ids"],
            "effect_summary": plan["effect_summary"],
        }

    def rollback_remediation(self, remediation_id: str) -> dict[str, Any]:
        """Roll back a previously executed and logged live remediation."""
        entries = self.read_audit_log()
        target = next(
            (e for e in entries if e.get("kind") == "remediation" and e.get("remediation_id") == remediation_id),
            None,
        )
        if target is None:
            raise KeyError(f"Remediation not found in audit log: {remediation_id}")
        if target.get("dry_run"):
            raise ValueError("Cannot roll back a dry-run simulation.")
        if target.get("rolled_back"):
            raise ValueError(f"Remediation {remediation_id} has already been rolled back.")
        rollback_ops = list(target.get("rollback_operations") or [])
        if not rollback_ops:
            raise ValueError(f"No rollback operations recorded for {remediation_id}.")

        restored: list[dict[str, Any]] = []
        for op in reversed(rollback_ops):
            method = op["method"]
            table = op["table"]
            sys_id = op["sys_id"]
            payload = op.get("payload") or {}
            if method == "PATCH":
                patch_record(self.client, table, sys_id, payload)
                restored.append({**op, "status": "restored"})
            elif method == "POST" and table == "cmdb_rel_ci":
                created = create_relationship(
                    self.client,
                    str(payload["parent"]),
                    str(payload["child"]),
                    str(payload["type"]),
                )
                restored.append({**op, "restored_sys_id": _ref_value(created, "sys_id"), "status": "recreated"})
            elif method == "DELETE":
                try:
                    delete_record(self.client, table, sys_id)
                    restored.append({**op, "status": "deleted"})
                except ServiceNowAPIError as exc:
                    if exc.status_code in (403, 405) and op.get("fallback_patch"):
                        patch_record(self.client, table, sys_id, dict(op["fallback_patch"]))
                        restored.append({**op, "status": "retired_fallback"})
                    else:
                        raise

        rb_id = f"RB-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}-{secrets.token_hex(3)}"
        self._append_log_entry(
            {
                "kind": "rollback",
                "module": target.get("module", ""),
                "rollback_id": rb_id,
                "target_remediation_id": remediation_id,
                "target_id": target.get("target_id", ""),
                "affected_ci_ids": list(target.get("affected_ci_ids") or []),
                "affected_rel_ids": list(target.get("affected_rel_ids") or []),
                "timestamp": _utc_now_iso(),
                "operations": restored,
            }
        )
        return {
            "ok": True,
            "module": target.get("module", ""),
            "rollback_id": rb_id,
            "target_remediation_id": remediation_id,
            "target_id": target.get("target_id", ""),
            "affected_ci_ids": list(target.get("affected_ci_ids") or []),
            "affected_rel_ids": list(target.get("affected_rel_ids") or []),
            "effect_summary": "rolled_back",
            "operations": restored,
        }


class LocalUnifiedAuditServer:
    """Local 127.0.0.1 HTTP server protected by CSRF token for interactive unified remediation."""

    def __init__(
        self,
        service: UnifiedRemediationService,
        html_builder: Callable[[dict[str, Any]], str],
        refresh_callback: Callable[[], dict[str, Any] | None] | None = None,
        host: str = "127.0.0.1",
        port: int = 8410,
        progress_logger: Any = None,
    ) -> None:
        self.service = service
        self.html_builder = html_builder
        self.refresh_callback = refresh_callback
        # Any object exposing add_listener(cb) / remove_listener(cb) (e.g. ProgressLogger).
        self.progress_logger = progress_logger
        self.csrf_token = secrets.token_urlsafe(32)
        self._refresh_lock = threading.Lock()
        self._refresh_job: dict[str, Any] = {
            "job_id": 0,
            "status": "idle",
            "lines": [],
            "lines_offset": 0,
            "started_monotonic": None,
            "finished_monotonic": None,
            "started_at": None,
            "error": None,
            "result": None,
        }
        self._httpd = self._build_server(host, port)
        self.host, self.port = self._httpd.server_address[:2]

    _MAX_REFRESH_LINES = 2000

    def _append_refresh_line(self, message: str) -> None:
        with self._refresh_lock:
            job = self._refresh_job
            started = job["started_monotonic"] or time.monotonic()
            job["lines"].append({"t": round(time.monotonic() - started, 1), "msg": str(message)})
            overflow = len(job["lines"]) - self._MAX_REFRESH_LINES
            if overflow > 0:
                del job["lines"][:overflow]
                job["lines_offset"] += overflow

    def start_refresh(self) -> dict[str, Any]:
        """Start a background re-audit (no-op if one is already running)."""
        if self.refresh_callback is None:
            raise ValueError("Refresh callback not configured.")
        with self._refresh_lock:
            job = self._refresh_job
            if job["status"] == "running":
                return {"ok": True, "started": False, "job_id": job["job_id"]}
            self._refresh_job = {
                "job_id": job["job_id"] + 1,
                "status": "running",
                "lines": [],
                "lines_offset": 0,
                "started_monotonic": time.monotonic(),
                "finished_monotonic": None,
                "started_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "error": None,
                "result": None,
            }
            job_id = self._refresh_job["job_id"]
        threading.Thread(target=self._run_refresh, name=f"cmdb-reaudit-{job_id}", daemon=True).start()
        return {"ok": True, "started": True, "job_id": job_id}

    def _run_refresh(self) -> None:
        listener = self._append_refresh_line
        if self.progress_logger is not None:
            self.progress_logger.add_listener(listener)
        status, error, result = "done", None, None
        try:
            assert self.refresh_callback is not None
            result = self.refresh_callback() or {}
        except Exception as exc:
            status, error = "error", str(exc) or exc.__class__.__name__
        finally:
            if self.progress_logger is not None:
                self.progress_logger.remove_listener(listener)
            with self._refresh_lock:
                self._refresh_job.update(
                    status=status,
                    error=error,
                    result=result,
                    finished_monotonic=time.monotonic(),
                )

    def refresh_status(self, since: int = 0) -> dict[str, Any]:
        """Snapshot of the current/last re-audit job; returns log lines with index >= since."""
        with self._refresh_lock:
            job = self._refresh_job
            offset = job["lines_offset"]
            start_idx = max(0, int(since) - offset)
            started = job["started_monotonic"]
            end = job["finished_monotonic"] or time.monotonic()
            return {
                "ok": True,
                "job_id": job["job_id"],
                "status": job["status"],
                "started_at": job["started_at"],
                "elapsed_s": round(end - started, 1) if started else 0,
                "lines": list(job["lines"][start_idx:]),
                "next_since": offset + len(job["lines"]),
                "error": job["error"],
                "result": job["result"],
            }

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def _build_server(self, host: str, port: int) -> http.server.ThreadingHTTPServer:
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: dict[str, Any]) -> None:
                data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def _send_html(self, code: int, html_text: str) -> None:
                data = html_text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def _check_csrf(self) -> bool:
                token = self.headers.get("X-CSRF-Token", "")
                if not token or not secrets.compare_digest(token, parent.csrf_token):
                    self._send_json(403, {"ok": False, "error": "Invalid or missing CSRF token."})
                    return False
                return True

            def _read_json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
                parsed = json.loads(raw or "{}")
                return parsed if isinstance(parsed, dict) else {}

            def do_GET(self) -> None:  # noqa: N802
                path = urllib.parse.urlparse(self.path).path
                if path == "/":
                    live_cfg = {
                        "enabled": True,
                        "dry_run": parent.service.dry_run,
                        "csrf_token": parent.csrf_token,
                        "candidates": parent.service.build_candidates_payload(),
                    }
                    self._send_html(200, parent.html_builder(live_cfg))
                    return
                if path == "/api/health":
                    self._send_json(200, {"ok": True, "dry_run": parent.service.dry_run})
                    return
                if path == "/api/audit-log":
                    self._send_json(200, {"ok": True, "entries": parent.service.read_audit_log()})
                    return
                if path == "/api/rel-types":
                    try:
                        names = parent.service.get_rel_type_names()
                        self._send_json(200, {"ok": True, "rel_types": names})
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": str(exc)})
                    return
                self._send_json(404, {"ok": False, "error": "Route not found."})

            def do_POST(self) -> None:  # noqa: N802
                if not self._check_csrf():
                    return
                path = urllib.parse.urlparse(self.path).path
                try:
                    body = self._read_json_body()
                    if path == "/api/preview":
                        self._send_json(200, parent.service.plan_remediation(body))
                        return
                    if path == "/api/remediate":
                        self._send_json(200, parent.service.execute_remediation(body))
                        return
                    if path == "/api/rollback":
                        rem_id = str(body.get("remediation_id") or "").strip()
                        self._send_json(200, parent.service.rollback_remediation(rem_id))
                        return
                    if path == "/api/support-groups":
                        self._send_json(200, parent.service.get_assignable_groups())
                        return
                    if path == "/api/refresh":
                        self._send_json(200, parent.start_refresh())
                        return
                    if path == "/api/refresh/status":
                        try:
                            since = int(body.get("since") or 0)
                        except (TypeError, ValueError):
                            since = 0
                        self._send_json(200, parent.refresh_status(since))
                        return
                    self._send_json(404, {"ok": False, "error": "Route not found."})
                except KeyError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})

        class ReusableThreadingServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        return ReusableThreadingServer((host, port), Handler)

    def start_in_background(self) -> threading.Thread:
        t = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        t.start()
        return t

    def serve_forever(self) -> None:
        self._httpd.serve_forever()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
