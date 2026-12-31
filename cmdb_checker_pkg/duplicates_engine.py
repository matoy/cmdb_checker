#!/usr/bin/env python3
"""Contextual and semantic CMDB application duplicates audit engine."""

from __future__ import annotations

import collections
import csv
import datetime
import difflib
import json
import os
import re
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


CLASS_WEIGHTS = {
    "Business Application": 100,
    "Business Service": 60,
    "Application Software": 25,
    "Configuration Item": 10,
}

STATUS_WEIGHTS = {
    "Operational": 40,
    "Ready": 20,
    "DR Standby": 15,
    "Under development": 10,
    "Repair in Progress": 5,
    "Non-Operational": 0,
    "Retired": 0,
}

DUPLICATES_CSV_COLUMNS = [
    "group_id",
    "canonical_app",
    "category",
    "scope_type",
    "confidence",
    "status_mix",
    "csdm_anomaly",
    "csdm_anomaly_detail",
    "classes_involved",
    "member_count",
    "csv_line",
    "sys_id",
    "name",
    "sys_class_name",
    "operational_status",
    "install_status",
    "category_field",
    "manufacturer",
    "support_group",
    "managed_by_group",
    "owned_by",
    "sys_updated_on",
    "short_description",
    "snow_url",
    "is_recommended_master",
    "master_score",
    "recommended_action",
    "rationale",
]

DESC_STOPWORDS = {
    "application", "service", "business", "system", "software", "platform",
    "outil", "gestion", "management", "solution", "server", "serveur",
    "pour", "avec", "dans", "from", "that", "this", "used", "using",
    "group", "groupe", "prod", "production", "test", "uat",
}

RAW_CLASS_TO_LABEL_FALLBACK = {
    "cmdb_ci_business_app": "Business Application",
    "cmdb_ci_service": "Business Service",
    "cmdb_ci_appl": "Application Software",
    "cmdb_ci": "Configuration Item",
}


def strip_accents(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch))


def normalize_spaces(text: str) -> str:
    return " ".join(text.replace("\xa0", " ").strip().split())


def normalize_key(text: str) -> str:
    cleaned = strip_accents(text.replace("\xa0", " ")).lower()
    return re.sub(r"[^a-z0-9]+", " ", cleaned).strip()


def compact_key(text: str) -> str:
    return normalize_key(text).replace(" ", "")


DUP_CATEGORY_MAP = {
    "1 - doublon strict / synonyme": "1 - Strict Duplicate / Synonym",
    "1 - strict duplicate / synonym": "1 - Strict Duplicate / Synonym",
    "2 - variante géographique / entité / marque": "2 - Geo / Entity / Brand Variant",
    "2 - variante geographique / entite / marque": "2 - Geo / Entity / Brand Variant",
    "2 - geo / entity / brand variant": "2 - Geo / Entity / Brand Variant",
    "3 - suite / parent vs module ou sous-ci": "3 - Suite / Parent vs Module or Sub-CI",
    "3 - suite / parent vs module or sub-ci": "3 - Suite / Parent vs Module or Sub-CI",
}

DUP_CONFIDENCE_MAP = {
    "haute": "High",
    "high": "High",
    "moyenne": "Medium",
    "medium": "Medium",
    "à vérifier": "To Review",
    "a verifier": "To Review",
    "to review": "To Review",
}


def normalize_dup_category(raw: str | None) -> str:
    val = normalize_spaces(raw or "")
    return DUP_CATEGORY_MAP.get(val.lower(), val or "1 - Strict Duplicate / Synonym")


def normalize_dup_confidence(raw: str | None) -> str:
    val = normalize_spaces(raw or "")
    return DUP_CONFIDENCE_MAP.get(val.lower(), val or "Medium")


def load_synonyms_kb(kb_path: Path) -> dict[str, Any]:
    if not kb_path.exists():
        raise FileNotFoundError(f"Synonyms knowledge base not found: {kb_path}")
    with kb_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def detect_delimiter(sample: str) -> str:
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        return dialect.delimiter
    except csv.Error:
        return ";" if sample.count(";") > sample.count(",") else ","


def load_cmdb_csv(csv_path: Path, scope_classes: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load a CMDB CSV export and filter on target classes while preserving csv_line (index 2+)."""
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    raw_bytes = csv_path.read_bytes()
    decoded = None
    encoding_used = "utf-8-sig"
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            decoded = raw_bytes.decode(enc)
            encoding_used = enc
            break
        except UnicodeDecodeError:
            continue
    if decoded is None:
        raise ValueError(f"Unable to decode {csv_path}")

    delimiter = detect_delimiter(decoded[:8192])
    lines = decoded.splitlines(keepends=True)
    reader = csv.DictReader(lines, delimiter=delimiter)

    scope_set = set(scope_classes)
    class_counts: dict[str, int] = collections.Counter()
    scoped_rows: list[dict[str, Any]] = []
    total_rows = 0

    for idx, row in enumerate(reader, start=2):
        total_rows += 1
        cls = (row.get("sys_class_name") or "").strip()
        class_counts[cls] += 1
        if cls in scope_set:
            scoped_rows.append(
                {
                    "csv_line": idx,
                    "sys_id": normalize_spaces(row.get("sys_id") or ""),
                    "raw_class_name": normalize_spaces(row.get("raw_class_name") or ""),
                    "snow_url": normalize_spaces(row.get("snow_url") or ""),
                    "name": row.get("name") or "",
                    "clean_name": normalize_spaces(row.get("name") or ""),
                    "sys_class_name": cls,
                    "category": normalize_spaces(row.get("category") or ""),
                    "manufacturer": normalize_spaces(row.get("manufacturer") or ""),
                    "location": normalize_spaces(row.get("location") or ""),
                    "operational_status": normalize_spaces(row.get("operational_status") or ""),
                    "install_status": normalize_spaces(row.get("install_status") or ""),
                    "short_description": normalize_spaces(row.get("short_description") or ""),
                    "support_group": normalize_spaces(row.get("support_group") or ""),
                    "owned_by": normalize_spaces(row.get("owned_by") or ""),
                    "sys_updated_by": normalize_spaces(row.get("sys_updated_by") or ""),
                    "sys_updated_on": normalize_spaces(row.get("sys_updated_on") or ""),
                    "sys_created_by": normalize_spaces(row.get("sys_created_by") or ""),
                    "sys_created_on": normalize_spaces(row.get("sys_created_on") or ""),
                    "managed_by_group": normalize_spaces(row.get("managed_by_group") or ""),
                    "u_bastion_status": normalize_spaces(row.get("u_bastion_status") or ""),
                }
            )

    meta = {
        "total_csv_rows": total_rows,
        "scoped_rows": len(scoped_rows),
        "source": "csv",
        "input_label": str(csv_path),
        "include_retired": True,
        "encoding": encoding_used,
        "delimiter": delimiter,
        "class_counts": dict(class_counts),
    }
    return scoped_rows, meta


def extract_duplicate_rows_from_unified(
    all_cis_by_id: dict[str, dict[str, Any]],
    kb: dict[str, Any],
    include_retired: bool = False,
    hierarchy: dict[str, dict[str, str]] | None = None,
    fqdn: str = "",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Extract in-scope application CIs for duplicate detection from the unified collection."""
    scope_labels = list(kb.get("scope_classes") or [])
    scope_label_low = {s.strip().lower(): s.strip() for s in scope_labels if s.strip()}

    raw_to_canonical_label = dict(RAW_CLASS_TO_LABEL_FALLBACK)
    if hierarchy:
        for cls_name, info in hierarchy.items():
            lbl = (info.get("label") or "").strip()
            if lbl.lower() in scope_label_low:
                raw_to_canonical_label[cls_name.lower()] = scope_label_low[lbl.lower()]

    scoped_rows: list[dict[str, Any]] = []
    class_counts: dict[str, int] = collections.Counter()

    ordered_cis = sorted(all_cis_by_id.values(), key=lambda c: c.get("sys_id", ""))
    idx = 2
    for ci in ordered_cis:
        if not include_retired and ci.get("is_retired"):
            continue
        raw_cls = (ci.get("raw_class_name") or "").strip().lower()
        lbl_cls = (ci.get("sys_class_name") or "").strip()
        canonical_lbl = ""
        if lbl_cls.lower() in scope_label_low:
            canonical_lbl = scope_label_low[lbl_cls.lower()]
        elif raw_cls in raw_to_canonical_label:
            canonical_lbl = raw_to_canonical_label[raw_cls]

        if not canonical_lbl:
            continue

        class_counts[canonical_lbl] += 1
        raw_name = ci.get("raw_name") or ci.get("name") or ""
        scoped_rows.append(
            {
                "csv_line": idx,
                "sys_id": ci.get("sys_id", ""),
                "raw_class_name": ci.get("raw_class_name", ""),
                "snow_url": ci.get("snow_url", ""),
                "name": raw_name,
                "clean_name": ci.get("clean_name") or normalize_spaces(raw_name),
                "sys_class_name": canonical_lbl,
                "category": ci.get("category", ""),
                "manufacturer": ci.get("manufacturer", ""),
                "location": ci.get("location", ""),
                "operational_status": ci.get("operational_status", ""),
                "install_status": ci.get("install_status", ""),
                "short_description": ci.get("short_description", ""),
                "support_group": ci.get("support_group", ""),
                "owned_by": ci.get("owned_by", ""),
                "sys_updated_by": ci.get("sys_updated_by", ""),
                "sys_updated_on": ci.get("sys_updated_on", ""),
                "sys_created_by": ci.get("sys_created_by", ""),
                "sys_created_on": ci.get("sys_created_on", ""),
                "managed_by_group": ci.get("managed_by_group", ""),
                "u_bastion_status": ci.get("u_bastion_status", ""),
            }
        )
        idx += 1

    meta = {
        "total_csv_rows": len(all_cis_by_id),
        "scoped_rows": len(scoped_rows),
        "source": "servicenow",
        "fqdn": fqdn,
        "include_retired": include_retired,
        "class_counts": dict(class_counts),
    }
    return scoped_rows, meta


def build_dup_relations_map(
    relationships: list[dict[str, Any]],
    scoped_sys_ids: set[str],
) -> dict[str, list[dict[str, str]]]:
    """Build the deduplicated bidirectional adjacency map for the CSDM BA <-> BS check."""
    relations: dict[str, list[dict[str, str]]] = collections.defaultdict(list)
    seen_edges: set[tuple[str, str, str]] = set()
    for rel in relationships:
        p_id = (rel.get("parent_id") or "").strip()
        c_id = (rel.get("child_id") or "").strip()
        t_dv = (rel.get("type") or "").strip()
        if p_id in scoped_sys_ids and c_id in scoped_sys_ids:
            edge_key = (p_id, c_id, t_dv)
            if edge_key not in seen_edges:
                seen_edges.add(edge_key)
                relations[p_id].append({"other_sys_id": c_id, "direction": "parent", "type": t_dv})
                relations[c_id].append({"other_sys_id": p_id, "direction": "child", "type": t_dv})
    return dict(relations)


def classify_non_app_noise(
    scoped_rows: list[dict[str, Any]], kb: dict[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate application CIs from non-application noise in Configuration Item."""
    filt = kb.get("non_app_ci_filter", {})
    excluded_cats = {c.strip().lower() for c in filt.get("excluded_categories", [])}
    excluded_prefixes = [p.lower() for p in filt.get("excluded_name_prefixes", [])]
    excluded_exact = {normalize_key(n) for n in filt.get("excluded_exact_names", [])}
    allowlist_subs = [s.lower() for s in filt.get("app_allowlist_substrings", [])]

    known_app_tokens = set(allowlist_subs)
    for row in scoped_rows:
        if row["sys_class_name"] in ("Business Application", "Application Software"):
            nk = normalize_key(row["clean_name"])
            if len(nk) >= 4:
                known_app_tokens.add(nk)

    app_rows: list[dict[str, Any]] = []
    noise_rows: list[dict[str, Any]] = []

    for row in scoped_rows:
        if row["sys_class_name"] != "Configuration Item":
            app_rows.append(row)
            continue

        nm = row["clean_name"]
        nm_lower = nm.lower()
        nk = normalize_key(nm)
        cat_lower = row["category"].lower()

        reason = ""
        if cat_lower in excluded_cats:
            reason = f"Category out of application scope ({row['category']})"
        elif any(nm_lower.startswith(pref) for pref in excluded_prefixes):
            reason = "Network/hardware/VPN prefix out of application scope"
        elif nk in excluded_exact:
            reason = "Hardware, peripheral, or generic ticket label"

        if reason and not cat_lower.startswith("vpn") and not nm_lower.startswith("vpn"):
            if any(sub in nm_lower for sub in allowlist_subs if len(sub) >= 3):
                if any(
                    re.search(rf"(?<![a-z0-9]){re.escape(sub)}(?![a-z0-9])", nm_lower)
                    for sub in allowlist_subs
                ):
                    reason = ""

        if reason:
            noise_rows.append({**row, "exclusion_reason": reason})
        else:
            app_rows.append(row)

    return app_rows, noise_rows


def build_env_regex(kb: dict[str, Any]) -> re.Pattern[str]:
    suffixes = sorted(kb.get("environment_suffixes", []), key=len, reverse=True)
    joined = "|".join(re.escape(s) for s in suffixes)
    return re.compile(rf"\s*-\s*({joined})\s*$", re.I)


def detect_csdm_pairs_and_bs_anomalies(
    app_rows: list[dict[str, Any]],
    kb: dict[str, Any],
    relations_map: dict[str, list[dict[str, str]]] | None = None,
) -> dict[str, Any]:
    """Analyze the CSDM Business Application <-> Business Service relationship."""
    env_re = build_env_regex(kb)

    ba_by_norm: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    ba_by_sys_id: dict[str, dict[str, Any]] = {}
    non_bs_other_norms: set[str] = set()
    bs_rows: list[dict[str, Any]] = []

    for r in app_rows:
        cls = r["sys_class_name"]
        nk = normalize_key(r["clean_name"])
        if cls == "Business Application":
            ba_by_norm[nk].append(r)
            if r.get("sys_id"):
                ba_by_sys_id[r["sys_id"]] = r
        elif cls in ("Application Software", "Configuration Item"):
            non_bs_other_norms.add(nk)
        elif cls == "Business Service":
            bs_rows.append(r)

    by_base_env: dict[tuple[str, str], list[dict[str, Any]]] = collections.defaultdict(list)
    bs_parsed: list[tuple[dict[str, Any], str, str, bool]] = []
    for r in bs_rows:
        nm = r["clean_name"]
        m = env_re.search(nm)
        env = m.group(1).lower() if m else ""
        base = env_re.sub("", nm).strip() if m else nm
        base_nk = normalize_key(base)
        bs_parsed.append((r, base_nk, env, bool(m)))
        by_base_env[(base_nk, env)].append(r)

    clean_csdm_bs_lines: set[int] = set()
    clean_csdm_pairs: list[dict[str, Any]] = []
    bs_anomalies: list[dict[str, Any]] = []
    missing_csdm_relations: list[dict[str, Any]] = []

    for r, base_nk, env, has_env in bs_parsed:
        full_collides_as_ci = normalize_key(r["clean_name"]) in non_bs_other_norms
        dup_same_env = len(by_base_env[(base_nk, env)]) > 1
        matches_ba = base_nk in ba_by_norm

        linked_ba_names: list[str] = []
        if relations_map and r.get("sys_id"):
            for edge in relations_map.get(r["sys_id"], []):
                other = ba_by_sys_id.get(edge.get("other_sys_id", ""))
                if other:
                    linked_ba_names.append(other["clean_name"])

        if has_env and matches_ba and not full_collides_as_ci and not dup_same_env:
            clean_csdm_bs_lines.add(r["csv_line"])
            ba_list = ba_by_norm[base_nk]
            has_rel_link = False
            if relations_map is not None and r.get("sys_id"):
                ba_ids = {b.get("sys_id") for b in ba_list if b.get("sys_id")}
                bs_edges = {e.get("other_sys_id") for e in relations_map.get(r["sys_id"], [])}
                has_rel_link = bool(ba_ids & bs_edges)
                if ba_ids and not has_rel_link:
                    missing_csdm_relations.append(
                        {
                            "bs_name": r["clean_name"],
                            "bs_sys_id": r.get("sys_id", ""),
                            "bs_url": r.get("snow_url", ""),
                            "ba_names": [b["clean_name"] for b in ba_list],
                            "bas": [
                                {
                                    "name": b["clean_name"],
                                    "sys_id": b.get("sys_id", ""),
                                    "url": b.get("snow_url", ""),
                                }
                                for b in ba_list
                            ],
                        }
                    )
            clean_csdm_pairs.append(
                {
                    "bs_line": r["csv_line"],
                    "bs_name": r["clean_name"],
                    "ba_names": [b["clean_name"] for b in ba_list],
                    "env": env,
                    "has_rel_link": has_rel_link if relations_map is not None else None,
                }
            )
        else:
            anomaly_type = []
            if dup_same_env:
                anomaly_type.append("Duplicate BS on the same environment")
            if full_collides_as_ci:
                anomaly_type.append("BS exact name collision with Application Software / Configuration Item")
            if not matches_ba:
                anomaly_type.append("BS without matching exact BA (naming gap or missing BA)")
            if not has_env:
                anomaly_type.append("BS missing standard environment suffix")
            bs_anomalies.append(
                {
                    "csv_line": r["csv_line"],
                    "sys_id": r.get("sys_id", ""),
                    "snow_url": r.get("snow_url", ""),
                    "name": r["clean_name"],
                    "operational_status": r["operational_status"],
                    "support_group": r["support_group"],
                    "base_key": base_nk,
                    "env": env,
                    "linked_ba_names": sorted(set(linked_ba_names)),
                    "reasons": anomaly_type,
                }
            )

    return {
        "clean_csdm_bs_lines": clean_csdm_bs_lines,
        "clean_csdm_pairs": clean_csdm_pairs,
        "bs_anomalies": bs_anomalies,
        "missing_csdm_relations": missing_csdm_relations,
    }


def strip_geo_and_sub_tokens(
    name: str, env_re: re.Pattern[str], geo_tokens: set[str], sub_patterns: list[str]
) -> tuple[str, bool, bool]:
    base = env_re.sub("", name).strip()
    had_geo = False
    had_sub = False

    paren_m = re.search(r"\(([^)]+)\)", base)
    if paren_m:
        inside = normalize_key(paren_m.group(1))
        if any(tok in inside.split() for tok in geo_tokens) or inside in {
            "cegid", "digibridge", "burgeon", "nextcont", "wafer", "alibaba", "shopex", "weaver", "online", "onprem"
        }:
            had_geo = True

    tokens = normalize_key(base).split()
    kept: list[str] = []
    for tok in tokens:
        if tok in geo_tokens:
            had_geo = True
            continue
        if tok in sub_patterns:
            had_sub = True
            continue
        kept.append(tok)

    root = " ".join(kept).strip()
    return root, had_geo, had_sub


def run_heuristic_detection(
    app_rows: list[dict[str, Any]], kb: dict[str, Any], csdm_info: dict[str, Any]
) -> list[dict[str, Any]]:
    """Heuristic engine (exact rules + synonyms + suite hierarchy + fuzzy similarity)."""
    env_re = build_env_regex(kb)
    clean_bs_lines: set[int] = csdm_info["clean_csdm_bs_lines"]

    pool = [r for r in app_rows if r["csv_line"] not in clean_bs_lines]
    rows_by_line = {r["csv_line"]: r for r in pool}

    alias_lookup: dict[str, tuple[str, str]] = {}
    alias_compact_lookup: dict[str, tuple[str, str]] = {}
    for entry in kb.get("canonical_aliases", []):
        canon = entry["canonical"]
        cat_hint = normalize_dup_category(entry.get("category_hint", "1 - Strict Duplicate / Synonym"))
        for al in entry.get("aliases", []):
            nk = normalize_key(al)
            ck = compact_key(al)
            alias_lookup[nk] = (canon, cat_hint)
            alias_compact_lookup[ck] = (canon, cat_hint)

    suite_lookup: dict[str, str] = {}
    for suite_name, members in kb.get("suite_hierarchy", {}).items():
        for mem in members:
            suite_lookup[normalize_key(mem)] = suite_name

    parent: dict[int, int] = {r["csv_line"]: r["csv_line"] for r in pool}
    group_meta: dict[int, dict[str, Any]] = {}

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int, canonical: str, category: str, confidence: str, reason: str) -> None:
        ra, rb = find(a), find(b)
        if ra == rb:
            return
        parent[rb] = ra
        existing = group_meta.get(ra) or group_meta.get(rb)
        if existing:
            if category < existing["category"]:
                existing["category"] = category
                existing["canonical_app"] = canonical
            if reason not in existing["reasons"]:
                existing["reasons"].append(reason)
            group_meta[ra] = existing
        else:
            group_meta[ra] = {
                "canonical_app": canonical,
                "category": category,
                "confidence": confidence,
                "reasons": [reason],
            }

    # Pass 1: Exact collisions
    by_compact: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in pool:
        base = env_re.sub("", r["clean_name"]).strip()
        ck = compact_key(base)
        if len(ck) >= 2:
            by_compact[ck].append(r)

    for ck, items in by_compact.items():
        if len(items) > 1:
            if all(it["sys_class_name"] == "Business Service" for it in items):
                envs = []
                for it in items:
                    m = env_re.search(it["clean_name"])
                    envs.append(m.group(1).lower() if m else it["clean_name"].lower())
                if len(set(envs)) == len(items):
                    continue
            canon = items[0]["clean_name"]
            for other in items[1:]:
                union(
                    items[0]["csv_line"],
                    other["csv_line"],
                    canon,
                    "1 - Strict Duplicate / Synonym",
                    "High",
                    "Exact match after normalization (case, accents, spacing, punctuation, or environment suffix)",
                )

    # Pass 2: Synonyms / acronyms
    long_aliases = [
        (nk, canon, cat_hint)
        for nk, (canon, cat_hint) in alias_lookup.items()
        if len(nk) >= 6
    ]
    by_alias_canon: dict[str, tuple[str, list[dict[str, Any]]]] = {}
    for r in pool:
        nm_base = env_re.sub("", r["clean_name"]).strip()
        nk_full = normalize_key(r["clean_name"])
        nk_base = normalize_key(nm_base)
        ck_base = compact_key(nm_base)
        match = (
            alias_lookup.get(nk_full)
            or alias_lookup.get(nk_base)
            or alias_compact_lookup.get(ck_base)
        )
        if not match and r.get("short_description") and (len(nk_base) <= 6 or len(nk_base.split()) == 1):
            desc_nk = f" {normalize_key(r['short_description'])} "
            desc_hits = {
                (canon, cat_hint)
                for al_nk, canon, cat_hint in long_aliases
                if f" {al_nk} " in desc_nk
            }
            if len(desc_hits) == 1:
                match = next(iter(desc_hits))
        if match:
            canon, cat_hint = match
            if canon not in by_alias_canon:
                by_alias_canon[canon] = (cat_hint, [])
            by_alias_canon[canon][1].append(r)

    for canon, (cat_hint, items) in by_alias_canon.items():
        if len(items) > 1:
            for other in items[1:]:
                union(
                    items[0]["csv_line"],
                    other["csv_line"],
                    canon,
                    cat_hint,
                    "High",
                    f"Semantic match via synonyms knowledge base ({canon})",
                )

    # Pass 3: Suite / Parent vs Module hierarchy
    by_suite: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in pool:
        nm_base = env_re.sub("", r["clean_name"]).strip()
        nk_full = normalize_key(r["clean_name"])
        nk_base = normalize_key(nm_base)
        suite = suite_lookup.get(nk_full) or suite_lookup.get(nk_base)
        if suite:
            by_suite[suite].append(r)

    for suite_name, items in by_suite.items():
        if len(items) > 1:
            for other in items[1:]:
                ra, rb = find(items[0]["csv_line"]), find(other["csv_line"])
                if ra != rb:
                    ma, mb = group_meta.get(ra), group_meta.get(rb)
                    if (ma and ma["category"].startswith("1")) or (mb and mb["category"].startswith("1")):
                        continue
                    union(
                        items[0]["csv_line"],
                        other["csv_line"],
                        suite_name,
                        "3 - Suite / Parent vs Module or Sub-CI",
                        "High",
                        f"Belongs to the same application suite or family ({suite_name})",
                    )

    # Pass 4: Geo / entity / sub-CI root
    geo_tokens = {normalize_key(t) for t in kb.get("geo_entity_tokens", []) if normalize_key(t)}
    sub_patterns = [normalize_key(t) for t in kb.get("sub_ci_noise_patterns", []) if normalize_key(t)]

    by_root: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in pool:
        if find(r["csv_line"]) in group_meta:
            continue
        root, had_geo, had_sub = strip_geo_and_sub_tokens(r["clean_name"], env_re, geo_tokens, sub_patterns)
        if len(root) >= 3 and (had_geo or had_sub):
            by_root[root].append(r)

    for root, items in by_root.items():
        if len(items) > 1:
            canon = root.upper() if len(root) <= 5 else root.title()
            for other in items[1:]:
                union(
                    items[0]["csv_line"],
                    other["csv_line"],
                    canon,
                    "2 - Geo / Entity / Brand Variant",
                    "Medium",
                    "Same application root split by geography, legal entity, or brand",
                )

    # Pass 5: Residual fuzzy similarity
    desc_stopwords = DESC_STOPWORDS | {
        normalize_key(w) for w in kb.get("description_stopwords", []) if normalize_key(w)
    }

    def _desc_tokens(row: dict[str, Any]) -> set[str]:
        sd = row.get("short_description") or ""
        if not sd:
            return set()
        return {t for t in normalize_key(sd).split() if len(t) >= 4 and t not in desc_stopwords}

    ungrouped = [r for r in pool if find(r["csv_line"]) not in group_meta]
    for i in range(len(ungrouped)):
        r1 = ungrouped[i]
        n1 = normalize_key(env_re.sub("", r1["clean_name"]).strip())
        if len(n1) < 5:
            continue
        d1 = _desc_tokens(r1)
        for j in range(i + 1, len(ungrouped)):
            r2 = ungrouped[j]
            if r1["sys_class_name"] == "Business Service" and r2["sys_class_name"] == "Business Service":
                m1, m2 = env_re.search(r1["clean_name"]), env_re.search(r2["clean_name"])
                if m1 and m2 and m1.group(1).lower() != m2.group(1).lower():
                    continue
            n2 = normalize_key(env_re.sub("", r2["clean_name"]).strip())
            if len(n2) < 5:
                continue
            ratio = difflib.SequenceMatcher(None, n1, n2).ratio()
            same_sg = bool(r1["support_group"] and r1["support_group"] == r2["support_group"])
            desc_overlap = d1 & _desc_tokens(r2) if d1 else set()
            strong_desc = len(desc_overlap) >= 2
            if ratio >= 0.90 or (ratio >= 0.84 and same_sg) or (ratio >= 0.78 and strong_desc):
                t1, t2 = n1.split(), n2.split()
                if t1 and t2 and t1[0] != t2[0] and len(t1[0]) <= 4 and len(t2[0]) <= 4:
                    continue
                diff = set(t1) ^ set(t2)
                if diff <= {"lan", "wan", "wlan", "eu", "us", "uk", "fr", "cn", "tw", "kr", "jp", "br", "ar", "mx"}:
                    if diff & {"lan", "wan", "wlan"}:
                        continue
                reason_parts = [f"High text similarity ({ratio:.0%})"]
                if same_sg:
                    reason_parts.append("same support_group")
                if strong_desc:
                    reason_parts.append(f"shared short_description ({', '.join(sorted(desc_overlap)[:3])})")
                union(
                    r1["csv_line"],
                    r2["csv_line"],
                    r1["clean_name"],
                    "1 - Strict Duplicate / Synonym",
                    "To Review",
                    " and ".join(reason_parts),
                )

    clusters: dict[int, list[int]] = collections.defaultdict(list)
    for r in pool:
        clusters[find(r["csv_line"])].append(r["csv_line"])

    groups: list[dict[str, Any]] = []
    idx_by_cat = {1: 0, 2: 0, 3: 0}
    prefix_by_cat = {1: "DUP", 2: "VAR", 3: "MOD"}
    bs_anom_lines = {a["csv_line"] for a in csdm_info["bs_anomalies"]}

    for root_id, member_lines in sorted(clusters.items(), key=lambda kv: min(kv[1])):
        if len(member_lines) < 2:
            continue
        meta = group_meta.get(root_id, {})
        cat = normalize_dup_category(meta.get("category", "1 - Strict Duplicate / Synonym"))
        cat_num = int(cat.split()[0]) if cat[0] in "123" else 1
        idx_by_cat[cat_num] += 1
        gid = f"{prefix_by_cat[cat_num]}-{idx_by_cat[cat_num]:03d}"

        has_bs_anom = any(ln in bs_anom_lines for ln in member_lines)
        anom_reasons = []
        for a in csdm_info["bs_anomalies"]:
            if a["csv_line"] in member_lines:
                txt = f"{a['name']}: {', '.join(a['reasons'])}"
                if a.get("linked_ba_names"):
                    txt += f" (linked in cmdb_rel_ci to: {', '.join(a['linked_ba_names'])})"
                anom_reasons.append(txt)

        groups.append(
            {
                "group_id": gid,
                "canonical_app": meta.get("canonical_app", rows_by_line[member_lines[0]]["clean_name"]),
                "category": cat,
                "confidence": normalize_dup_confidence(meta.get("confidence", "Medium")),
                "csdm_anomaly": has_bs_anom,
                "csdm_anomaly_detail": " | ".join(anom_reasons),
                "rationale": " ; ".join(meta.get("reasons", ["Heuristic detection"])),
                "members": [
                    {
                        "csv_line": ln,
                        "name": rows_by_line[ln]["name"],
                        "role_hint": "bs_anomaly" if ln in bs_anom_lines else "auto",
                    }
                    for ln in sorted(member_lines)
                ],
            }
        )

    return groups


def run_llm_refinement(
    app_rows: list[dict[str, Any]],
    heuristic_groups: list[dict[str, Any]],
    provider: str,
    model: str,
    base_url: str | None,
) -> list[dict[str, Any]]:
    """Optional semantic enrichment via LLM (OpenAI-compatible or Gemini)."""
    grouped_lines = {m["csv_line"] for g in heuristic_groups for m in g["members"]}
    ungrouped = [r for r in app_rows if r["csv_line"] not in grouped_lines and r["sys_class_name"] != "Business Service"]

    if not ungrouped:
        return heuristic_groups

    compact_items = [
        {
            "line": r["csv_line"],
            "cls": r["sys_class_name"],
            "name": r["clean_name"],
            "st": r["operational_status"],
            "sg": r["support_group"],
            "mfg": r["manufacturer"],
            "desc": r.get("short_description", "")[:120],
        }
        for r in ungrouped[:250]
    ]

    prompt = (
        "You are a ServiceNow CMDB/CSDM architect. Below are ungrouped application CIs.\n"
        "Identify only missed contextual/semantic duplicate groups (e.g., product renames, acronyms, EN/FR translations).\n"
        "Respond in strict JSON: {\"groups\": [{\"canonical_app\": str, \"category\": \"1 - Strict Duplicate / Synonym\"|\"2 - Geo / Entity / Brand Variant\"|\"3 - Suite / Parent vs Module or Sub-CI\", \"confidence\": \"High\"|\"Medium\"|\"To Review\", \"rationale\": str, \"lines\": [int]}]}.\n"
        f"Data:\n{json.dumps(compact_items, ensure_ascii=False)}"
    )

    if provider == "openai":
        api_key = os.environ.get("OPENAI_API_KEY", "")
        if not api_key:
            raise RuntimeError("Missing OPENAI_API_KEY environment variable for --llm-provider openai.")
        url = (base_url or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
        payload = {
            "model": model or "gpt-4o-mini",
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": prompt}],
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        )
    elif provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            raise RuntimeError("Missing GEMINI_API_KEY environment variable for --llm-provider gemini.")
        mdl = model or "gemini-2.5-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent?key={api_key}"
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
    else:
        raise ValueError(f"Unsupported LLM provider: {provider}")

    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"LLM API error ({exc.code}): {err_text}") from exc

    if provider == "openai":
        content = body["choices"][0]["message"]["content"]
    else:
        content = body["candidates"][0]["content"]["parts"][0]["text"]

    parsed = json.loads(content)
    rows_by_line = {r["csv_line"]: r for r in app_rows}
    extra_groups = list(heuristic_groups)
    used = set(grouped_lines)
    next_idx = len(extra_groups) + 1

    for g in parsed.get("groups", []):
        lines_valid = [ln for ln in g.get("lines", []) if ln in rows_by_line and ln not in used]
        if len(lines_valid) < 2:
            continue
        for ln in lines_valid:
            used.add(ln)
        extra_groups.append(
            {
                "group_id": f"LLM-{next_idx:03d}",
                "canonical_app": g.get("canonical_app", rows_by_line[lines_valid[0]]["clean_name"]),
                "category": normalize_dup_category(g.get("category", "1 - Strict Duplicate / Synonym")),
                "confidence": normalize_dup_confidence(g.get("confidence", "Medium")),
                "csdm_anomaly": False,
                "csdm_anomaly_detail": "",
                "rationale": f"[LLM] {g.get('rationale', '')}",
                "members": [
                    {"csv_line": ln, "name": rows_by_line[ln]["name"], "role_hint": "auto"}
                    for ln in lines_valid
                ],
            }
        )
        next_idx += 1

    return extra_groups


def load_and_validate_curated_audit(
    audit_path: Path,
    rows_by_line: dict[int, dict[str, Any]],
    heuristic_groups: list[dict[str, Any]],
    match_by_identity: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load curated audit JSON, validate members, and compare against heuristics."""
    if not audit_path.exists():
        raise FileNotFoundError(f"Audit file not found: {audit_path}")
    with audit_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    groups = []
    for raw_g in data.get("groups", []):
        g_norm = dict(raw_g)
        g_norm["category"] = normalize_dup_category(raw_g.get("category"))
        g_norm["confidence"] = normalize_dup_confidence(raw_g.get("confidence"))
        groups.append(g_norm)

    seen_lines: dict[int, str] = {}

    if not match_by_identity:
        for g in groups:
            members = g.get("members", [])
            if len(members) < 2:
                raise ValueError(f"Invalid group {g.get('group_id')}: fewer than 2 members.")
            for mem in members:
                ln = mem["csv_line"]
                if ln not in rows_by_line:
                    raise ValueError(f"CSV line {ln} ({mem['name']}) missing from loaded scope.")
                actual_name = rows_by_line[ln]["name"]
                if actual_name != mem["name"]:
                    raise ValueError(
                        f"Line mismatch at {ln} in {g['group_id']}: expected {actual_name!r}, got {mem['name']!r}"
                    )
                if ln in seen_lines:
                    raise ValueError(
                        f"Overlap detected: line {ln} appears in both {seen_lines[ln]} and {g['group_id']}"
                    )
                seen_lines[ln] = g["group_id"]
        resolved_groups = groups
    else:
        exact_queues: dict[tuple[str, str], collections.deque[int]] = collections.defaultdict(collections.deque)
        norm_queues: dict[tuple[str, str], collections.deque[int]] = collections.defaultdict(collections.deque)
        by_name_only: dict[str, collections.deque[int]] = collections.defaultdict(collections.deque)
        for ln, row in sorted(rows_by_line.items()):
            exact_queues[(row["name"], row["sys_class_name"])].append(ln)
            norm_queues[(row["clean_name"].lower(), row["sys_class_name"])].append(ln)
            by_name_only[row["clean_name"].lower()].append(ln)

        resolved_groups = []
        for g in groups:
            matched_members: list[dict[str, Any]] = []
            for mem in g.get("members", []):
                nm = mem["name"]
                nm_clean = normalize_spaces(nm).lower()
                picked_line: int | None = None

                for cls in ("Business Application", "Business Service", "Application Software", "Configuration Item"):
                    q = exact_queues.get((nm, cls))
                    while q and q[0] in seen_lines:
                        q.popleft()
                    if q:
                        picked_line = q.popleft()
                        break
                if picked_line is None:
                    for cls in ("Business Application", "Business Service", "Application Software", "Configuration Item"):
                        q = norm_queues.get((nm_clean, cls))
                        while q and q[0] in seen_lines:
                            q.popleft()
                        if q:
                            picked_line = q.popleft()
                            break
                if picked_line is None:
                    q = by_name_only.get(nm_clean)
                    while q and q[0] in seen_lines:
                        q.popleft()
                    if q:
                        picked_line = q.popleft()

                if picked_line is not None:
                    seen_lines[picked_line] = g["group_id"]
                    matched_members.append(
                        {
                            "csv_line": picked_line,
                            "name": rows_by_line[picked_line]["name"],
                            "role_hint": mem.get("role_hint", "auto"),
                        }
                    )

            if len(matched_members) >= 2:
                resolved_groups.append({**g, "members": matched_members})

    uncovered_heuristics: list[dict[str, Any]] = []
    for hg in heuristic_groups:
        missing = [m for m in hg["members"] if m["csv_line"] not in seen_lines]
        if len(missing) >= 2:
            uncovered_heuristics.append(hg)

    return resolved_groups, uncovered_heuristics


def compute_member_score(row: dict[str, Any], recency_rank: int) -> int:
    score = CLASS_WEIGHTS.get(row["sys_class_name"], 0)
    score += STATUS_WEIGHTS.get(row["operational_status"], 0)
    if row["owned_by"]:
        score += 10
    if row["support_group"]:
        score += 10
    if row["managed_by_group"]:
        score += 8
    mfg = row["manufacturer"]
    if mfg and mfg != "?":
        score += 5
    score += recency_rank
    return score


def score_and_recommend_group(
    group_def: dict[str, Any], rows_by_line: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    members_raw = []
    for mem in group_def["members"]:
        row = rows_by_line[mem["csv_line"]]
        members_raw.append((mem, row))

    sorted_dates = sorted({r["sys_updated_on"] for _, r in members_raw})
    date_rank = {
        d: round(5 * i / max(1, len(sorted_dates) - 1)) if len(sorted_dates) > 1 else 3
        for i, d in enumerate(sorted_dates)
    }

    scored = []
    for mem, row in members_raw:
        sc = compute_member_score(row, date_rank.get(row["sys_updated_on"], 0))
        scored.append((sc, mem, row))

    master_candidates = [
        item for item in scored if item[1].get("role_hint") not in ("bs_mismatch", "bs_anomaly", "csdm_bs")
    ]
    if not master_candidates:
        master_candidates = scored
    explicit_masters = [item for item in master_candidates if item[1].get("role_hint") == "master_ba"]
    if explicit_masters:
        master_line = max(explicit_masters, key=lambda x: x[0])[2]["csv_line"]
    else:
        master_line = max(master_candidates, key=lambda x: x[0])[2]["csv_line"]

    classes = sorted({r["sys_class_name"] for _, _, r in scored})
    scope_type = "Cross-class" if len(classes) > 1 else "Single-class"

    statuses = {r["operational_status"] for _, _, r in scored}
    if statuses == {"Operational"}:
        status_mix = "Active"
    elif "Operational" in statuses:
        status_mix = "Mixed"
    else:
        status_mix = "Inactive"

    cat = normalize_dup_category(group_def["category"])
    cat_num = int(cat.split()[0]) if cat[0] in "123" else 1
    master_row = rows_by_line[master_line]

    enriched_members = []
    for sc, mem, row in sorted(
        scored, key=lambda x: (0 if x[2]["csv_line"] == master_line else 1, -x[0], x[2]["csv_line"])
    ):
        is_master = row["csv_line"] == master_line
        role_hint = mem.get("role_hint", "auto")
        cls = row["sys_class_name"]
        st = row["operational_status"]

        if is_master:
            if cat_num == 1:
                action = (
                    f"Keep as master CI ({cls})"
                    if cls == "Business Application"
                    else "Keep temporarily as master and promote/standardize as Business Application"
                )
            elif cat_num == 2:
                action = f"Primary reference / instance ({cls}) to retain"
            else:
                action = f"Keep as parent / pivot CI ({cls})"
        else:
            if role_hint == "csdm_bs":
                action = f"Keep (CSDM Business Service attached to '{master_row['clean_name']}')"
            elif role_hint == "bs_mismatch":
                action = f"Rename this Business Service to align prefix with '{master_row['clean_name']}'"
            elif role_hint == "bs_anomaly":
                if st == "Retired":
                    action = f"Confirm Retired status (already retired in ServiceNow) and verify removal of CSDM link to '{master_row['clean_name']}'"
                elif st == "Non-Operational":
                    action = f"Retire / archive this redundant Business Service and verify its link to '{master_row['clean_name']}'"
                else:
                    action = f"Remediate this Business Service (align name, support_group, and CSDM link to '{master_row['clean_name']}')"
            elif cat_num == 1:
                if st == "Retired":
                    action = f"Confirm Retired status (already retired in ServiceNow); master reference: '{master_row['clean_name']}'"
                elif st == "Non-Operational":
                    action = f"Close/archive permanently (already Non-Operational) and repoint references to '{master_row['clean_name']}'"
                elif cls in ("Configuration Item", "Application Software"):
                    action = f"Decommission or merge into '{master_row['clean_name']}' (retarget tickets/incidents)"
                else:
                    action = f"Merge this redundant {cls} into '{master_row['clean_name']}' after verifying relationships"
            elif cat_num == 2:
                if st == "Retired":
                    action = "Confirm Retired status (already retired in ServiceNow)"
                elif st == "Non-Operational":
                    action = "Archive this geo/entity variant already in Non-Operational status"
                elif cls in ("Application Software", "Configuration Item"):
                    action = f"Reclassify as local Business Application or consolidate with '{master_row['clean_name']}' depending on scope"
                else:
                    action = "Keep if distinct legal entity/instance, otherwise standardize country/brand naming"
            else:
                if st == "Retired":
                    action = "Confirm Retired status (already retired in ServiceNow)"
                elif st == "Non-Operational":
                    action = "Archive this Non-Operational module/sub-CI"
                elif cls == "Configuration Item":
                    action = f"Delete or convert into incident category/sub-service under '{master_row['clean_name']}' (do not keep as application CI)"
                elif cls == "Application Software":
                    action = f"Attach as component/module under '{master_row['clean_name']}' or promote to Business Application if standalone"
                else:
                    action = f"Verify functional autonomy; link as module/CSDM relationship with '{master_row['clean_name']}'"

        enriched_members.append(
            {
                **row,
                "role_hint": role_hint,
                "master_score": sc,
                "is_recommended_master": is_master,
                "recommended_action": action,
            }
        )

    return {
        "group_id": group_def["group_id"],
        "canonical_app": group_def["canonical_app"],
        "category": cat,
        "scope_type": scope_type,
        "confidence": normalize_dup_confidence(group_def["confidence"]),
        "status_mix": status_mix,
        "csdm_anomaly": bool(group_def.get("csdm_anomaly", False)),
        "csdm_anomaly_detail": group_def.get("csdm_anomaly_detail", ""),
        "classes_involved": classes,
        "member_count": len(enriched_members),
        "recommended_master_line": master_line,
        "recommended_master_name": master_row["clean_name"],
        "rationale": group_def["rationale"],
        "members": enriched_members,
    }


def compute_duplicate_stats(
    enriched_groups: list[dict[str, Any]],
    source_meta: dict[str, Any],
    app_rows: list[dict[str, Any]],
    noise_rows: list[dict[str, Any]],
    csdm_info: dict[str, Any],
    mode: str,
    relations_checked: bool = False,
) -> dict[str, Any]:
    by_cat = collections.Counter(g["category"] for g in enriched_groups)
    members_by_cat = collections.Counter()
    by_scope = collections.Counter(g["scope_type"] for g in enriched_groups)
    by_conf = collections.Counter(g["confidence"] for g in enriched_groups)
    by_status_mix = collections.Counter(g["status_mix"] for g in enriched_groups)
    distinct_lines = set()
    class_dist_in_groups = collections.Counter()

    for g in enriched_groups:
        members_by_cat[g["category"]] += g["member_count"]
        for mem in g["members"]:
            distinct_lines.add(mem["csv_line"])
            class_dist_in_groups[mem["sys_class_name"]] += 1

    orphan_bs = [a for a in csdm_info["bs_anomalies"] if a["csv_line"] not in distinct_lines]

    if source_meta.get("source") == "servicenow":
        source_label = f"ServiceNow ({source_meta.get('fqdn', '')})"
    elif source_meta.get("source") == "snapshot":
        source_label = f"Snapshot ({source_meta.get('fqdn', '')})"
    else:
        source_label = f"CSV ({source_meta.get('input_label', 'cmdb_ci.csv')})"

    return {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "mode": mode,
        "source": source_meta.get("source", "csv"),
        "source_label": source_label,
        "include_retired": bool(source_meta.get("include_retired", False)),
        "relations_checked": relations_checked,
        "total_csv_rows": source_meta.get("total_csv_rows", len(app_rows) + len(noise_rows)),
        "scoped_rows": source_meta.get("scoped_rows", len(app_rows) + len(noise_rows)),
        "app_relevant_rows": len(app_rows),
        "excluded_noise_rows": len(noise_rows),
        "clean_csdm_bs_count": len(csdm_info["clean_csdm_bs_lines"]),
        "missing_csdm_relations": csdm_info.get("missing_csdm_relations", []),
        "total_groups": len(enriched_groups),
        "total_impacted_cis": len(distinct_lines),
        "csdm_anomaly_groups": sum(1 for g in enriched_groups if g["csdm_anomaly"]),
        "by_category": dict(sorted(by_cat.items())),
        "members_by_category": dict(sorted(members_by_cat.items())),
        "by_scope": dict(by_scope),
        "by_confidence": dict(by_conf),
        "by_status_mix": dict(by_status_mix),
        "class_dist_in_groups": dict(class_dist_in_groups),
        "orphan_bs": orphan_bs,
    }


def run_duplicates_audit(
    scoped_rows: list[dict[str, Any]],
    source_meta: dict[str, Any],
    kb: dict[str, Any],
    *,
    relationships: list[dict[str, Any]] | None = None,
    relations_checked: bool = False,
    dup_mode: str = "heuristic",
    audit_file: Path | None = None,
    match_by_identity: bool = True,
    llm_provider: str = "openai",
    llm_model: str = "",
    llm_base_url: str | None = None,
) -> dict[str, Any]:
    """Full entry point for the Application Duplicates audit."""
    rows_by_line = {r["csv_line"]: r for r in scoped_rows}
    relations_map: dict[str, list[dict[str, str]]] | None = None
    if relations_checked and relationships is not None:
        scoped_ids = {r["sys_id"] for r in scoped_rows if r.get("sys_id")}
        relations_map = build_dup_relations_map(relationships, scoped_ids)

    app_rows, noise_rows = classify_non_app_noise(scoped_rows, kb)
    csdm_info = detect_csdm_pairs_and_bs_anomalies(app_rows, kb, relations_map=relations_map)
    heuristic_groups = run_heuristic_detection(app_rows, kb, csdm_info)

    uncovered_heuristics: list[dict[str, Any]] = []
    if dup_mode == "audit":
        if not audit_file:
            raise ValueError("audit_file is required for --dup-mode audit")
        raw_groups, uncovered_heuristics = load_and_validate_curated_audit(
            audit_file,
            rows_by_line,
            heuristic_groups,
            match_by_identity=match_by_identity,
        )
    elif dup_mode == "llm":
        raw_groups = run_llm_refinement(
            app_rows,
            heuristic_groups,
            provider=llm_provider,
            model=llm_model,
            base_url=llm_base_url,
        )
    else:
        raw_groups = heuristic_groups

    enriched_groups = [score_and_recommend_group(g, rows_by_line) for g in raw_groups]
    stats = compute_duplicate_stats(
        enriched_groups=enriched_groups,
        source_meta=source_meta,
        app_rows=app_rows,
        noise_rows=noise_rows,
        csdm_info=csdm_info,
        mode=dup_mode,
        relations_checked=relations_checked,
    )
    return {
        "scoped_rows": scoped_rows,
        "app_rows": app_rows,
        "noise_rows": noise_rows,
        "csdm_info": csdm_info,
        "enriched_groups": enriched_groups,
        "uncovered_heuristics": uncovered_heuristics,
        "stats": stats,
        "missing_relations": csdm_info.get("missing_csdm_relations", []),
    }
