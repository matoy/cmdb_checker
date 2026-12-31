#!/usr/bin/env python3
"""Offline unified HTML dashboard generator (4 tabs + cross-audit correlations + remediation)."""

from __future__ import annotations

import base64
import datetime
import functools
import gzip
import json
from pathlib import Path
from typing import Any


_ASSETS_DIR = Path(__file__).resolve().parent / "assets"


@functools.lru_cache(maxsize=1)
def _load_dashboard_assets() -> tuple[str, str, str]:
    """Load HTML, CSS, and JS templates from cmdb_checker_pkg/assets/."""
    html_tmpl = (_ASSETS_DIR / "dashboard.html").read_text(encoding="utf-8")
    css_text = (_ASSETS_DIR / "dashboard.css").read_text(encoding="utf-8")
    js_text = (_ASSETS_DIR / "dashboard.js").read_text(encoding="utf-8")
    return html_tmpl, css_text, js_text


def safe_json_for_html(payload: Any) -> str:
    """Serialize payload into HTML-safe JSON for inline embedding inside a <script> tag."""
    raw = json.dumps(payload, ensure_ascii=False)
    return (
        raw.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def compress_json_for_html(payload: Any) -> str:
    """Serialize payload as compact JSON, gzip-compress it deterministically, and base64-encode."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    gz = gzip.compress(raw, compresslevel=6, mtime=0)
    return base64.b64encode(gz).decode("ascii")


def build_unified_html_dashboard(
    *,
    fqdn: str,
    source_label: str,
    enabled_checks: set[str],
    collected_meta: dict[str, Any],
    correlations: dict[str, Any],
    relations_result: dict[str, Any] | None = None,
    duplicates_result: dict[str, Any] | None = None,
    unused_result: dict[str, Any] | None = None,
    live_cfg: dict[str, Any] | None = None,
) -> str:
    """Build the self-contained offline HTML5 document (zero external dependencies)."""
    generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

    rel_payload = None
    if "relations" in enabled_checks and relations_result is not None:
        rel_payload = {
            "model_meta": relations_result.get("model_meta") or {},
            "lifecycle_stats": relations_result.get("lifecycle_stats") or {},
            "rel_stats": relations_result.get("rel_stats") or {},
            "lifecycle_findings": relations_result.get("lifecycle_findings") or [],
            "relation_findings": relations_result.get("relation_findings") or [],
        }

    dup_payload = None
    if "duplicates" in enabled_checks and duplicates_result is not None:
        dup_payload = {
            "stats": duplicates_result.get("stats") or {},
            "enriched_groups": duplicates_result.get("enriched_groups") or [],
            "missing_relations": duplicates_result.get("missing_relations") or [],
        }

    unused_payload = None
    if "unused" in enabled_checks and unused_result is not None:
        unused_payload = {
            "stats": unused_result.get("stats") or {},
            "islands": unused_result.get("islands") or [],
            "rows": unused_result.get("rows") or [],
        }

    data_obj = {
        "meta": {
            "fqdn": fqdn,
            "source_label": source_label,
            "generated_at": generated_at,
            "enabled_checks": sorted(enabled_checks),
            "total_cis": collected_meta.get("total_cis", 0),
            "active_cis": collected_meta.get("active_cis", 0),
            "retired_cis": collected_meta.get("retired_cis", 0),
            "kept_relations": (collected_meta.get("rel_meta") or {}).get("kept_relations", 0),
        },
        "health": correlations["health_score"],
        "badges_by_ci": correlations["badges_by_ci"],
        "multi_anomalies": correlations["multi_anomaly_cis"],
        "support_groups": correlations["support_group_rollup"],
        "relations": rel_payload,
        "duplicates": dup_payload,
        "unused": unused_payload,
    }

    effective_live_cfg = live_cfg or {
        "enabled": False,
        "dry_run": True,
        "csrf_token": "",
        "candidates": {},
    }

    data_gz_b64 = compress_json_for_html(data_obj)
    live_json = safe_json_for_html(effective_live_cfg)

    html_tmpl, css_text, js_text = _load_dashboard_assets()
    return (
        html_tmpl
        .replace("__STYLE_CSS__", css_text)
        .replace("__APP_JS__", js_text)
        .replace("__DATA_GZ_B64__", data_gz_b64)
        .replace("__LIVE_JSON__", live_json)
    )


def write_unified_html_dashboard(html_text: str, out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_text, encoding="utf-8")
