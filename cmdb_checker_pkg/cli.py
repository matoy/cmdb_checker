#!/usr/bin/env python3
"""Unified CLI orchestrating all 3 CMDB audit engines, correlation, and the local server."""

from __future__ import annotations

import argparse
import datetime
import os
import sys
import webbrowser
from pathlib import Path
from typing import Any

from .correlation_engine import compute_cross_audit_correlations
from .dashboard import build_unified_html_dashboard, write_unified_html_dashboard
from .duplicates_engine import (
    extract_duplicate_rows_from_unified,
    load_cmdb_csv,
    load_synonyms_kb,
    run_duplicates_audit,
)
from .relations_engine import load_relations_model, run_relations_audit
from .remediation_engine import LocalUnifiedAuditServer, UnifiedRemediationService
from .reports import (
    export_duplicates_csv,
    export_lifecycle_csv,
    export_multi_anomalies_csv,
    export_relations_csv,
    export_unified_markdown,
    export_unused_candidates_csv,
    export_unused_full_csv,
)
from .servicenow_client import (
    DEFAULT_REDIRECT_URI,
    DEFAULT_TOKEN_CACHE,
    ProgressLogger,
    ServiceNowOAuthClient,
    collect_unified_servicenow_data,
    load_unified_snapshot,
    save_unified_snapshot,
)
from .unused_engine import load_unused_config, parse_snow_datetime, run_unused_audit


VALID_CHECKS = ("relations", "duplicates", "unused")


def _default_base_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def _local_or_example(cfg_dir: Path, stem: str) -> Path:
    """Prefer the local (git-ignored) config file, else the versioned <stem>.example.json."""
    local = cfg_dir / f"{stem}.json"
    example = cfg_dir / f"{stem}.example.json"
    return local if local.exists() or not example.exists() else example


def parse_checks_arg(raw_checks: str) -> set[str]:
    val = (raw_checks or "all").strip().lower()
    if val == "all":
        return set(VALID_CHECKS)
    chosen: set[str] = set()
    for part in val.split(","):
        tok = part.strip()
        if not tok:
            continue
        if tok not in VALID_CHECKS:
            raise ValueError(f"Unknown check '{tok}'. Accepted values: all, {', '.join(VALID_CHECKS)}.")
        chosen.add(tok)
    if not chosen:
        raise ValueError("No valid check specified in --checks.")
    return chosen


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    base_dir = _default_base_dir()
    cfg_dir = base_dir / "config"

    parser = argparse.ArgumentParser(
        prog="cmdb_checker.py",
        description="Unified ServiceNow CMDB auditor: Relations & Lifecycle, Application Duplicates, Unused CIs.",
    )
    parser.add_argument(
        "--checks",
        default="all",
        help="Audits to run: 'all' (default) or comma-separated list from relations,duplicates,unused.",
    )
    parser.add_argument(
        "--source",
        choices=["servicenow", "snapshot", "csv"],
        default="servicenow",
        help="Data source: servicenow (default), snapshot (offline unified JSON), csv (duplicates-only mode).",
    )

    # ServiceNow OAuth2 PKCE Authentication
    parser.add_argument("--snow-fqdn", default=os.environ.get("SNOW_FQDN", ""), help="ServiceNow FQDN (or SNOW_FQDN).")
    parser.add_argument("--snow-client-id", default=os.environ.get("SNOW_CLIENT_ID", ""), help="OAuth2 Client ID (or SNOW_CLIENT_ID).")
    parser.add_argument("--snow-client-secret", default=os.environ.get("SNOW_CLIENT_SECRET", ""), help="Optional OAuth2 Client Secret.")
    parser.add_argument(
        "--snow-redirect-uri",
        default=os.environ.get("SNOW_REDIRECT_URI", DEFAULT_REDIRECT_URI),
        help="OAuth2 redirect URI (default http://localhost:8400/callback).",
    )
    parser.add_argument("--snow-oauth-scope", default=os.environ.get("SNOW_OAUTH_SCOPE", ""), help="Optional OAuth2 scope.")
    parser.add_argument(
        "--token-cache",
        default=str(base_dir / DEFAULT_TOKEN_CACHE),
        help="OAuth2 token cache file.",
    )
    parser.add_argument("--no-token-cache", action="store_true", help="Disable OAuth2 token persistence.")
    parser.add_argument("--ca-bundle", default=os.environ.get("SNOW_CA_BUNDLE", ""), help="Corporate CA certificate bundle (.pem).")

    # Snapshot & CSV
    parser.add_argument("--snapshot", default="", help="Unified JSON snapshot path (default: <out-dir>/cmdb_snapshot.json).")
    parser.add_argument("--no-snapshot", action="store_true", help="Do not save the unified JSON snapshot.")
    parser.add_argument("--input", default="", help="Input CMDB CSV file (required with --source csv).")

    # JSON Configurations
    parser.add_argument("--relations-model", default=str(cfg_dir / "relations_model.json"), help="Path to relations_model.json.")
    parser.add_argument("--kb-file", default=str(_local_or_example(cfg_dir, "synonyms_knowledge_base")), help="Path to synonyms_knowledge_base.json (falls back to the .example.json file).")
    parser.add_argument("--audit-file", default=str(_local_or_example(cfg_dir, "curated_audit_groups")), help="Path to curated_audit_groups.json (falls back to the .example.json file).")
    parser.add_argument("--unused-config", default=str(cfg_dir / "unused_ci_config.json"), help="Path to unused_ci_config.json.")

    # Relations & Lifecycle Options
    parser.add_argument("--rel-fetch-mode", choices=["auto", "full", "chunked"], default="auto", help="cmdb_rel_ci fetch strategy.")
    parser.add_argument("--no-informative-orphans", action="store_true", help="Deprecated no-op: missing-parent checks are now reported as STR-* anomalies.")
    parser.add_argument("--include-retired-relations", action="store_true", help="Also evaluate relationships involving Retired CIs.")
    parser.add_argument("--include-out-of-scope-relations", action="store_true", help="Report out-of-schema relationships (REL-OUT-OF-SCOPE).")

    # Duplicates Options
    parser.add_argument("--dup-mode", choices=["heuristic", "audit", "llm"], default="heuristic", help="Duplicate detection mode.")
    parser.add_argument("--include-retired", action="store_true", help="Include Retired CIs in duplicate detection.")
    parser.add_argument("--check-relations", dest="check_relations", action="store_true", default=True, help="Check CSDM BA<->BS links (default).")
    parser.add_argument("--no-check-relations", dest="check_relations", action="store_false", help="Disable CSDM cmdb_rel_ci check.")
    parser.add_argument("--llm-provider", choices=["openai", "gemini"], default="openai", help="LLM provider for --dup-mode llm.")
    parser.add_argument("--llm-model", default="", help="LLM model name.")
    parser.add_argument("--llm-base-url", default="", help="OpenAI-compatible base URL.")

    # Unused CI Options
    parser.add_argument("--inactive-days", type=int, default=None, help="Ticket inactivity window in days (config default 365).")
    parser.add_argument("--grace-days", type=int, default=None, help="Post-creation grace period in days (config default 90).")
    parser.add_argument("--include-end-user", action="store_true", help="Include End-User hardware classes in unused CI audit.")
    parser.add_argument("--classes", default="", help="Filter unused audit on specific classes (comma-separated names or labels).")
    parser.add_argument("--exclude-classes", default="", help="Additional classes to exclude from unused audit.")
    parser.add_argument("--extra-query", default="", help="Additional ServiceNow encoded query filter.")
    parser.add_argument("--ticket-mode", choices=["auto", "stats", "table"], default="auto", help="Ticket collection strategy.")
    parser.add_argument("--no-historical-stats", action="store_true", help="Disable historical ticket stats check.")
    parser.add_argument("--lookup-last-ticket", action="store_true", help="Look up latest historical ticket number for candidates.")
    parser.add_argument("--lookup-limit", type=int, default=None, help="Candidate cap for --lookup-last-ticket.")

    # Performance & Outputs
    parser.add_argument("--workers", type=int, default=4, help="Parallel HTTP worker threads (default 4).")
    parser.add_argument("--page-size", type=int, default=2000, help="ServiceNow page size (default 2000).")
    parser.add_argument("--out-dir", default="output", help="Output directory for generated reports (default output).")
    parser.add_argument("--quiet", action="store_true", help="Quiet mode (suppress progress logs).")

    # Interactive Local Server
    parser.add_argument("--serve", action="store_true", help="Start the local interactive remediation web server.")
    parser.add_argument("--serve-port", type=int, default=8410, help="Local HTTP server port (default 8410).")
    parser.add_argument("--allow-writes", action="store_true", help="Allow real ServiceNow writes (requires --serve).")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser when using --serve.")

    return parser.parse_args(argv)


def _resolve_snow_client(args: argparse.Namespace, fallback_fqdn: str = "") -> ServiceNowOAuthClient:
    fqdn = (args.snow_fqdn or fallback_fqdn).strip()
    if not fqdn or not (args.snow_client_id or "").strip():
        raise ValueError(
            "--snow-fqdn (or SNOW_FQDN) and --snow-client-id (or SNOW_CLIENT_ID) are required to access ServiceNow."
        )
    return ServiceNowOAuthClient(
        fqdn=fqdn,
        client_id=args.snow_client_id,
        client_secret=args.snow_client_secret or None,
        redirect_uri=args.snow_redirect_uri,
        oauth_scope=args.snow_oauth_scope or None,
        token_cache_path=Path(args.token_cache),
        use_token_cache=not args.no_token_cache,
        ca_bundle=args.ca_bundle or None,
    )


def _run_audit_cycle(
    args: argparse.Namespace,
    enabled_checks: set[str],
    relations_model: dict[str, Any],
    duplicates_kb: dict[str, Any],
    unused_config: dict[str, Any],
    out_dir: Path,
    snow_client: ServiceNowOAuthClient | None,
    reference_now: datetime.datetime | None,
    logger: ProgressLogger,
) -> dict[str, Any]:
    inactive_days = args.inactive_days if args.inactive_days is not None else int(unused_config.get("default_inactive_days", 365))
    grace_days = args.grace_days if args.grace_days is not None else int(unused_config.get("default_grace_days", 90))
    lookup_limit = args.lookup_limit if args.lookup_limit is not None else int(unused_config.get("default_lookup_limit", 500))
    if inactive_days < 0 or grace_days < 0:
        raise ValueError("--inactive-days and --grace-days must be >= 0.")

    explicit_classes = [c.strip() for c in args.classes.split(",") if c.strip()] if args.classes else []
    exclude_classes = [c.strip() for c in args.exclude_classes.split(",") if c.strip()] if args.exclude_classes else []
    workers = max(1, int(args.workers))

    collected: dict[str, Any]
    csv_scoped_rows: list[dict[str, Any]] | None = None
    csv_meta: dict[str, Any] | None = None

    if args.source == "csv":
        if not args.input:
            raise ValueError("--input <path.csv> is required with --source csv.")
        scope_labels = list(duplicates_kb.get("scope_classes") or [])
        csv_scoped_rows, csv_meta = load_cmdb_csv(Path(args.input), scope_labels)
        cis_by_id = {
            (r["sys_id"] or f"csv:{r['csv_line']}"): {
                **r,
                "sys_id": r["sys_id"] or f"csv:{r['csv_line']}",
                "is_retired": (r.get("operational_status") or "").strip().lower() == "retired",
                "operational_status_raw": "6" if (r.get("operational_status") or "").strip().lower() == "retired" else "1",
            }
            for r in csv_scoped_rows
        }
        collected = {
            "source": "csv",
            "fqdn": "",
            "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "enabled_checks": ["duplicates"],
            "class_hierarchy": {},
            "ancestors_map": {},
            "rel_types": {},
            "cis_by_id": cis_by_id,
            "unused_scope_ids": [],
            "relationships": [],
            "ticket_activity": {},
            "ticket_meta": {},
            "historical_stats": {},
            "last_tickets": {},
            "meta": {
                "total_cis": len(cis_by_id),
                "active_cis": sum(1 for c in cis_by_id.values() if not c["is_retired"]),
                "retired_cis": sum(1 for c in cis_by_id.values() if c["is_retired"]),
                "rel_meta": {"kept_relations": 0},
                "warnings": [],
            },
        }
        source_label = f"CSV ({args.input})"
    elif args.source == "snapshot":
        snap_path = Path(args.snapshot) if args.snapshot else (out_dir / "cmdb_snapshot.json")
        logger.log(f"Loading unified snapshot: {snap_path}")
        collected = load_unified_snapshot(snap_path, relations_model=relations_model)
        source_label = f"Snapshot ({snap_path.name})"
    else:
        assert snow_client is not None
        collected = collect_unified_servicenow_data(
            client=snow_client,
            enabled_checks=enabled_checks,
            relations_model=relations_model,
            duplicates_kb=duplicates_kb,
            unused_config=unused_config,
            include_end_user=args.include_end_user,
            explicit_classes=explicit_classes or None,
            exclude_classes=exclude_classes or None,
            extra_query=args.extra_query,
            dup_include_retired=args.include_retired,
            dup_check_relations=args.check_relations,
            rel_fetch_mode=args.rel_fetch_mode,
            inactive_days=inactive_days,
            ticket_mode=args.ticket_mode,
            workers=workers,
            page_size=args.page_size,
            logger=logger,
        )
        source_label = f"ServiceNow ({collected['fqdn']})"

    fqdn = collected.get("fqdn", "") or args.snow_fqdn
    all_cis_by_id = collected["cis_by_id"]
    relationships = collected["relationships"]
    hierarchy = collected["class_hierarchy"]
    ancestors_map = collected["ancestors_map"]

    relations_result: dict[str, Any] | None = None
    if "relations" in enabled_checks:
        logger.log("Running engine [Relations & Lifecycle]...")
        relations_result = run_relations_audit(
            all_cis_by_id=all_cis_by_id,
            relationships=relationships,
            model=relations_model,
            ancestors_map=ancestors_map,
            fqdn=fqdn,
            include_informative_orphans=not args.no_informative_orphans,
            include_retired_relations=args.include_retired_relations,
            include_out_of_scope_relations=args.include_out_of_scope_relations,
        )

    duplicates_result: dict[str, Any] | None = None
    if "duplicates" in enabled_checks:
        logger.log("Running engine [Application Duplicates]...")
        if csv_scoped_rows is not None and csv_meta is not None:
            dup_rows, dup_meta = csv_scoped_rows, csv_meta
            rel_checked = False
        else:
            dup_rows, dup_meta = extract_duplicate_rows_from_unified(
                all_cis_by_id=all_cis_by_id,
                kb=duplicates_kb,
                include_retired=args.include_retired,
                hierarchy=hierarchy,
                fqdn=fqdn,
            )
            rel_checked = bool(args.check_relations and relationships is not None)
        duplicates_result = run_duplicates_audit(
            scoped_rows=dup_rows,
            source_meta=dup_meta,
            kb=duplicates_kb,
            relationships=relationships,
            relations_checked=rel_checked,
            dup_mode=args.dup_mode,
            audit_file=Path(args.audit_file),
            match_by_identity=(args.source != "csv"),
            llm_provider=args.llm_provider,
            llm_model=args.llm_model,
            llm_base_url=args.llm_base_url or None,
        )

    unused_result: dict[str, Any] | None = None
    if "unused" in enabled_checks:
        logger.log("Running engine [Unused CIs]...")
        ref_now = reference_now
        if ref_now is None and args.source == "snapshot":
            snap_ref = ((collected.get("meta") or {}).get("unused_meta") or {}).get("reference_now_utc")
            if snap_ref:
                ref_now = parse_snow_datetime(snap_ref)
        hist_cache = dict(collected.get("last_tickets") or {})
        hist_stats = dict(collected.get("historical_stats") or {})
        merged_hist = {**hist_stats, **hist_cache}
        unused_result = run_unused_audit(
            all_cis_by_id=all_cis_by_id,
            unused_scope_ids=collected.get("unused_scope_ids") or [],
            relationships=relationships,
            tickets_by_ci=collected.get("ticket_activity") or {},
            hierarchy=hierarchy,
            config=unused_config,
            inactive_days=inactive_days,
            grace_days=grace_days,
            reference_now=ref_now,
            has_explicit_class_filter=bool(explicit_classes),
            snow_client=snow_client,
            is_live_servicenow=(args.source == "servicenow"),
            ticket_mode=args.ticket_mode,
            no_historical_stats=args.no_historical_stats,
            lookup_last_ticket=args.lookup_last_ticket,
            lookup_limit=lookup_limit,
            workers=workers,
            historical_last_tickets=merged_hist,
            historical_checked=bool(merged_hist),
            logger=logger,
        )
        if args.source == "servicenow" and unused_result.get("historical_last_tickets"):
            collected["last_tickets"] = unused_result["historical_last_tickets"]

    logger.log("Computing cross-audit correlations & CMDB health score...")
    correlations = compute_cross_audit_correlations(
        all_cis_by_id=all_cis_by_id,
        relations_result=relations_result,
        duplicates_result=duplicates_result,
        unused_result=unused_result,
        enabled_checks=enabled_checks,
    )

    out_dir.mkdir(parents=True, exist_ok=True)

    # Unified snapshot (when source is servicenow)
    if args.source == "servicenow" and not args.no_snapshot:
        snap_out = Path(args.snapshot) if args.snapshot else (out_dir / "cmdb_snapshot.json")
        save_unified_snapshot(collected, snap_out)
        logger.log(f"Unified snapshot saved: {snap_out}")

    # CSV exports
    if relations_result is not None:
        export_lifecycle_csv(relations_result["lifecycle_findings"], out_dir / "lifecycle_anomalies.csv")
        export_relations_csv(relations_result["relation_findings"], out_dir / "relation_anomalies.csv")
    if duplicates_result is not None:
        export_duplicates_csv(duplicates_result["enriched_groups"], out_dir / "duplicate_cis.csv")
    if unused_result is not None:
        export_unused_full_csv(unused_result["rows"], out_dir / "unused_cis.csv")
        export_unused_candidates_csv(unused_result["rows"], out_dir / "retirement_candidates.csv")
    if len(enabled_checks) >= 2:
        export_multi_anomalies_csv(correlations["multi_anomaly_cis"], out_dir / "multi_anomaly_cis.csv")

    # Unified Markdown summary
    export_unified_markdown(
        out_path=out_dir / "cmdb_audit_summary.md",
        fqdn=fqdn,
        source_label=source_label,
        enabled_checks=enabled_checks,
        collected_meta=collected["meta"],
        correlations=correlations,
        relations_result=relations_result,
        duplicates_result=duplicates_result,
        unused_result=unused_result,
    )

    # Static HTML dashboard (100% read-only without CSRF token)
    static_html = build_unified_html_dashboard(
        fqdn=fqdn,
        source_label=source_label,
        enabled_checks=enabled_checks,
        collected_meta=collected["meta"],
        correlations=correlations,
        relations_result=relations_result,
        duplicates_result=duplicates_result,
        unused_result=unused_result,
        live_cfg=None,
    )
    write_unified_html_dashboard(static_html, out_dir / "audit_cmdb.html")
    logger.log(f"Reports generated in {out_dir}")

    return {
        "fqdn": fqdn,
        "source_label": source_label,
        "collected": collected,
        "relations_result": relations_result,
        "duplicates_result": duplicates_result,
        "unused_result": unused_result,
        "correlations": correlations,
    }


def main(
    argv: list[str] | None = None,
    snow_client: ServiceNowOAuthClient | None = None,
    reference_now: datetime.datetime | None = None,
) -> int:
    args = parse_args(argv)
    if args.allow_writes and not args.serve:
        raise ValueError("--allow-writes requires --serve.")

    enabled_checks = parse_checks_arg(args.checks)
    logger = ProgressLogger(quiet=args.quiet)

    if args.source == "csv":
        if enabled_checks != {"duplicates"}:
            logger.log("[INFO] --source csv restricts execution to the 'duplicates' check.")
        enabled_checks = {"duplicates"}
        if args.serve:
            raise ValueError("--serve is incompatible with --source csv (use servicenow or snapshot).")

    relations_model = load_relations_model(Path(args.relations_model))
    duplicates_kb = load_synonyms_kb(Path(args.kb_file))
    unused_config = load_unused_config(Path(args.unused_config))

    out_dir = Path(args.out_dir)

    if args.source == "servicenow" and snow_client is None:
        snow_client = _resolve_snow_client(args)

    state = _run_audit_cycle(
        args=args,
        enabled_checks=enabled_checks,
        relations_model=relations_model,
        duplicates_kb=duplicates_kb,
        unused_config=unused_config,
        out_dir=out_dir,
        snow_client=snow_client,
        reference_now=reference_now,
        logger=logger,
    )

    hs = state["correlations"]["health_score"]
    logger.log(
        f"Global CMDB Health Score: {hs['global_score']}/100 ({hs['grade']}) | "
        f"Multi-anomaly CIs: {len(state['correlations']['multi_anomaly_cis'])}"
    )

    if args.serve:
        if snow_client is None:
            snow_client = _resolve_snow_client(args, fallback_fqdn=state["fqdn"])

        service = UnifiedRemediationService(
            client=snow_client,
            all_cis_by_id=state["collected"]["cis_by_id"],
            relations_model=relations_model,
            relations_result=state["relations_result"],
            duplicates_result=state["duplicates_result"],
            unused_result=state["unused_result"],
            duplicates_kb=duplicates_kb,
            rel_types_map=state["collected"].get("rel_types") or None,
            dry_run=not args.allow_writes,
            audit_log_path=out_dir / "remediation_audit_log.jsonl",
        )

        def _html_builder(live_cfg: dict[str, Any]) -> str:
            return build_unified_html_dashboard(
                fqdn=state["fqdn"],
                source_label=state["source_label"],
                enabled_checks=enabled_checks,
                collected_meta=state["collected"]["meta"],
                correlations=state["correlations"],
                relations_result=state["relations_result"],
                duplicates_result=state["duplicates_result"],
                unused_result=state["unused_result"],
                live_cfg=live_cfg,
            )

        def _refresh_cb() -> dict[str, Any]:
            nonlocal state
            state = _run_audit_cycle(
                args=args,
                enabled_checks=enabled_checks,
                relations_model=relations_model,
                duplicates_kb=duplicates_kb,
                unused_config=unused_config,
                out_dir=out_dir,
                snow_client=snow_client,
                reference_now=reference_now,
                logger=logger,
            )
            service.update_state(
                all_cis_by_id=state["collected"]["cis_by_id"],
                relations_result=state["relations_result"],
                duplicates_result=state["duplicates_result"],
                unused_result=state["unused_result"],
                rel_types_map=state["collected"].get("rel_types") or None,
            )
            return {
                "global_score": state["correlations"]["health_score"]["global_score"],
                "multi_anomalies": len(state["correlations"]["multi_anomaly_cis"]),
            }

        server = LocalUnifiedAuditServer(
            service=service,
            html_builder=_html_builder,
            refresh_callback=_refresh_cb,
            port=args.serve_port,
            progress_logger=logger,
        )
        mode_str = "SIMULATION (dry-run)" if service.dry_run else "LIVE WRITES (--allow-writes)"
        print(f"CMDB Checker local server started: {server.url} [{mode_str}]", flush=True)
        print("Press Ctrl+C to stop.", flush=True)
        if not args.no_browser:
            try:
                webbrowser.open(server.url)
            except Exception:
                pass
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopping local server...", flush=True)
        finally:
            server.shutdown()

    return 0


if __name__ == "__main__":
    sys.exit(main())
