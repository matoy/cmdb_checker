#!/usr/bin/env python3
"""Unified CSV (UTF-8 BOM, ';') and Markdown executive summary report generators."""

from __future__ import annotations

import csv
import datetime
from pathlib import Path
from typing import Any

from .correlation_engine import MULTI_ANOMALY_CSV_COLUMNS
from .duplicates_engine import DUPLICATES_CSV_COLUMNS
from .relations_engine import (
    LIFECYCLE_CSV_COLUMNS,
    RELATIONS_CSV_COLUMNS,
    RULE_DESCRIPTIONS,
)
from .unused_engine import (
    ALL_VERDICTS,
    STATUS_ISLAND,
    STATUS_RETIRE,
    UNUSED_CANDIDATES_CSV_COLUMNS,
    UNUSED_FULL_CSV_COLUMNS,
)


def _write_csv(rows: list[dict[str, Any]], columns: list[str], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for row in rows:
            writer.writerow({col: row.get(col, "") for col in columns})


def export_lifecycle_csv(lifecycle_findings: list[dict[str, Any]], out_path: Path) -> None:
    _write_csv(lifecycle_findings, LIFECYCLE_CSV_COLUMNS, out_path)


def export_relations_csv(relation_findings: list[dict[str, Any]], out_path: Path) -> None:
    _write_csv(relation_findings, RELATIONS_CSV_COLUMNS, out_path)


def export_duplicates_csv(enriched_groups: list[dict[str, Any]], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=DUPLICATES_CSV_COLUMNS, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        writer.writeheader()
        for g in enriched_groups:
            classes_str = " | ".join(g["classes_involved"])
            for mem in g["members"]:
                writer.writerow(
                    {
                        "group_id": g["group_id"],
                        "canonical_app": g["canonical_app"],
                        "category": g["category"],
                        "scope_type": g["scope_type"],
                        "confidence": g["confidence"],
                        "status_mix": g["status_mix"],
                        "csdm_anomaly": "Yes" if g["csdm_anomaly"] else "No",
                        "csdm_anomaly_detail": g["csdm_anomaly_detail"],
                        "classes_involved": classes_str,
                        "member_count": g["member_count"],
                        "csv_line": mem["csv_line"],
                        "sys_id": mem.get("sys_id", ""),
                        "name": mem["name"],
                        "sys_class_name": mem["sys_class_name"],
                        "operational_status": mem["operational_status"],
                        "install_status": mem.get("install_status", ""),
                        "category_field": mem["category"],
                        "manufacturer": mem["manufacturer"],
                        "support_group": mem["support_group"],
                        "managed_by_group": mem["managed_by_group"],
                        "owned_by": mem["owned_by"],
                        "sys_updated_on": mem["sys_updated_on"],
                        "short_description": mem.get("short_description", ""),
                        "snow_url": mem.get("snow_url", ""),
                        "is_recommended_master": "Yes" if mem["is_recommended_master"] else "No",
                        "master_score": mem["master_score"],
                        "recommended_action": mem["recommended_action"],
                        "rationale": g["rationale"],
                    }
                )


def export_unused_full_csv(rows: list[dict[str, Any]], out_path: Path) -> None:
    _write_csv(rows, UNUSED_FULL_CSV_COLUMNS, out_path)


def export_unused_candidates_csv(rows: list[dict[str, Any]], out_path: Path) -> int:
    candidates = [r for r in rows if r["verdict"] in (STATUS_RETIRE, STATUS_ISLAND)]
    candidates.sort(
        key=lambda r: (
            (r.get("support_group") or "zzzz_Unassigned").lower(),
            r.get("sys_class_name", "").lower(),
            -int(r.get("retirement_score", 0)),
            r.get("name", "").lower(),
        )
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=UNUSED_CANDIDATES_CSV_COLUMNS, delimiter=";")
        writer.writeheader()
        for r in candidates:
            row_out = {col: r.get(col, "") for col in UNUSED_CANDIDATES_CSV_COLUMNS}
            row_out["validation_status"] = ""
            row_out["validation_comment"] = ""
            writer.writerow(row_out)
    return len(candidates)


def export_multi_anomalies_csv(multi_anomaly_cis: list[dict[str, Any]], out_path: Path) -> int:
    _write_csv(multi_anomaly_cis, MULTI_ANOMALY_CSV_COLUMNS, out_path)
    return len(multi_anomaly_cis)


def export_unified_markdown(
    *,
    out_path: Path,
    fqdn: str,
    source_label: str,
    enabled_checks: set[str],
    collected_meta: dict[str, Any],
    correlations: dict[str, Any],
    relations_result: dict[str, Any] | None = None,
    duplicates_result: dict[str, Any] | None = None,
    unused_result: dict[str, Any] | None = None,
) -> None:
    """Generate the unified executive Markdown summary (overall health, correlations, 3 axes)."""
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    health = correlations["health_score"]
    multi = correlations["multi_anomaly_cis"]
    sg_rollup = correlations["support_group_rollup"]

    lines: list[str] = [
        "# Unified CMDB Audit Summary",
        "",
        f"- **Generated on**: {now_str}",
        f"- **Source**: `{source_label}`" + (f" (`{fqdn}`)" if fqdn else ""),
        f"- **Executed checks**: `{', '.join(sorted(enabled_checks))}`",
        f"- **Collected CIs (shared pool)**: **{collected_meta.get('total_cis', 0)}** "
        f"(active: {collected_meta.get('active_cis', 0)}, Retired: {collected_meta.get('retired_cis', 0)})",
        f"- **Collected `cmdb_rel_ci` relationships**: **{(collected_meta.get('rel_meta') or {}).get('kept_relations', 0)}**",
        "",
        "## 1. Overall CMDB Health Score",
        "",
        f"**Overall score: {health['global_score']} / 100 (Grade {health['grade']})**",
        "",
        "| Axis | Score | Grade | Detail / Formula |",
        "| --- | ---: | :---: | --- |",
    ]

    for _, ax in health["axes"].items():
        lines.append(f"| {ax['label']} | {ax['score']} / 100 | **{ax['grade']}** | {ax['formula']} |")

    lines.extend(["", "## 2. Cross-Audit Correlations & Multi-Anomaly CIs", ""])
    lines.append(f"- **CIs impacted across >= 2 axes simultaneously**: **{len(multi)}**")

    if multi:
        lines.extend([
            "",
            "### Top 20 Priority Multi-Anomaly CIs",
            "",
            "| Cross Score | Axes | CI | Class | Support Group | Combined Recommendation |",
            "| ---: | ---: | --- | --- | --- | --- |",
        ])
        for row in multi[:20]:
            lines.append(
                f"| {row['cross_priority_score']} | {row['axes_count']} ({row['axes_impacted']}) | "
                f"`{row['ci_name']}` | {row['sys_class_name']} | {row['support_group'] or '—'} | "
                f"{row['combined_recommendation']} |"
            )

    if sg_rollup:
        lines.extend([
            "",
            "### Top 15 Impacted Support Groups (Consolidated View)",
            "",
            "| Support Group | Impacted CIs | Critical | Multi-Axis | Lifecycle | Relations | Duplicates | Retirement Candidates |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for sg in sg_rollup[:15]:
            lines.append(
                f"| {sg['support_group']} | {sg['total_cis_impacted']} | {sg['critical_count']} | "
                f"{sg['multi_anomaly_count']} | {sg['lifecycle_count']} | {sg['relations_count']} | "
                f"{sg['duplicates_count']} | {sg['unused_candidates_count']} |"
            )

    if "relations" in enabled_checks and relations_result is not None:
        m_meta = relations_result["model_meta"]
        lc_stats = relations_result["lifecycle_stats"]
        rel_stats = relations_result["rel_stats"]
        lines.extend([
            "",
            "## 3. Relations & Lifecycle (`Retired`) Axis",
            "",
            f"- **Model CIs ({len(m_meta.get('per_logical_class') or {})} classes)**: **{m_meta['total_cis']}** (active: {m_meta['active_cis']}, Retired: {m_meta['retired_cis']})",
            f"- **Lifecycle, Field & Structure Check anomalies (`LC-*` / `FLD-*` / `STR-*`)**: **{lc_stats['lifecycle_core_findings']}** "
            f"(including {lc_stats.get('structure_check_findings', 0)} structure checks `STR-*`: missing parent / child, non-allowed links)",
            f"- **In-scope relationships evaluated**: **{rel_stats['evaluated_in_scope_relations']}** "
            f"— **Compliance rate: {rel_stats['compliance_rate_pct']}%**",
            f"- **`cmdb_rel_ci` non-conformities**: **{rel_stats['total_relation_findings']}**",
            "",
            "| Rule | Description | Count |",
            "| --- | --- | ---: |",
        ])
        all_rules = {**lc_stats["by_rule"], **rel_stats["by_rule"]}
        for rid, cnt in sorted(all_rules.items(), key=lambda x: (-x[1], x[0])):
            lines.append(f"| `{rid}` | {RULE_DESCRIPTIONS.get(rid, rid)} | {cnt} |")

    if "duplicates" in enabled_checks and duplicates_result is not None:
        d_stats = duplicates_result["stats"]
        groups = duplicates_result["enriched_groups"]
        lines.extend([
            "",
            "## 4. Application Duplicates Axis",
            "",
            f"- **Analyzed application CIs**: **{d_stats['app_relevant_rows']}** "
            f"(noise excluded: {d_stats['excluded_noise_rows']}, clean CSDM pairs: {d_stats['clean_csdm_bs_count']})",
            f"- **Detected duplicate groups**: **{d_stats['total_groups']}** (**{d_stats['total_impacted_cis']}** CIs involved)",
            f"- **Missing CSDM `BA → BS` relationships**: **{len(d_stats.get('missing_csdm_relations') or [])}**",
            "",
            "| Category | Groups | CIs |",
            "| --- | ---: | ---: |",
        ])
        for cat, cnt in d_stats["by_category"].items():
            lines.append(f"| {cat} | {cnt} | {d_stats['members_by_category'].get(cat, 0)} |")

        cat1 = [g for g in groups if g["category"].startswith("1")]
        if cat1:
            lines.extend(["", "### Top 10 Strict Duplicate Quick-Wins (Level 1)", ""])
            for g in cat1[:10]:
                lines.append(
                    f"- **{g['group_id']} — {g['canonical_app']}** ({g['member_count']} CIs, {g['scope_type']}) → "
                    f"Recommended Master: `{g['recommended_master_name']}`"
                )

    if "unused" in enabled_checks and unused_result is not None:
        u_stats = unused_result["stats"]
        islands = unused_result["islands"]
        rows = unused_result["rows"]
        lines.extend([
            "",
            "## 5. Potentially Unused CIs Axis",
            "",
            f"- **Analyzed CIs (`operational_status != 6`)**: **{u_stats['total_cis']}**",
            f"- **Inactivity / Grace window**: {u_stats['inactive_days']}d / {u_stats['grace_days']}d",
            f"- **Retirement candidates (statuses 1 + 2)**: **{u_stats['candidates_count']}** (including **{u_stats['islands_count']}** inactive island(s))",
            "",
            "| Verdict | CI Count | % |",
            "| --- | ---: | ---: |",
        ])
        tot_u = max(1, u_stats["total_cis"])
        for v in ALL_VERDICTS:
            cnt = u_stats["verdict_counts"].get(v, 0)
            lines.append(f"| {v} | {cnt} | {cnt * 100.0 / tot_u:.1f}% |")

        if islands:
            lines.extend(["", "### Top 10 Inactive Islands", ""])
            for isl in islands[:10]:
                lines.append(
                    f"- **{isl['cluster_id']}**: {isl['size']} CIs (max score {isl['max_score']}) — "
                    f"Classes: {', '.join(isl['classes'])}"
                )

        cands = [r for r in rows if r["verdict"] in (STATUS_RETIRE, STATUS_ISLAND)]
        if cands:
            lines.extend(["", "### Top 15 Priority Retirement Candidates", ""])
            for c in cands[:15]:
                lines.append(
                    f"- **{c['name']}** (`{c['sys_class_name']}`, score **{c['retirement_score']}**) — "
                    f"{c['verdict']} | {c['rationale']}"
                )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
