#!/usr/bin/env python3
"""Unit and integration test suite for the unified CMDB Checker."""

from __future__ import annotations

import ast
import collections
import csv
import datetime
import http.server
import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cmdb_checker_pkg.cli import main as cli_main
from cmdb_checker_pkg.correlation_engine import compute_cross_audit_correlations
from cmdb_checker_pkg.dashboard import build_unified_html_dashboard, compress_json_for_html
from cmdb_checker_pkg.duplicates_engine import load_synonyms_kb, run_duplicates_audit
from cmdb_checker_pkg.relations_engine import load_relations_model, run_relations_audit
from cmdb_checker_pkg.remediation_engine import LocalUnifiedAuditServer, UnifiedRemediationService
from cmdb_checker_pkg.servicenow_client import (
    ProgressLogger,
    ServiceNowOAuthClient,
    collect_unified_servicenow_data,
    fetch_assignable_support_groups,
    load_unified_snapshot,
    save_unified_snapshot,
)
from cmdb_checker_pkg.unused_engine import (
    STATUS_ACTIVE,
    STATUS_ISLAND,
    STATUS_ISOLATED_USED,
    STATUS_PROTECTED,
    STATUS_RETIRE,
    analyze_unused_cis,
    load_unused_config,
)


CONFIG_DIR = Path(__file__).resolve().parent / "config"


def _dv_rv(dv: str, rv: str | None = None) -> dict[str, str]:
    return {"display_value": dv, "value": rv if rv is not None else dv}


class MockServiceNowServer:
    """In-memory simulated ServiceNow HTTP server (Table API, Stats API, CRUD & call tracking)."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.calls: list[tuple[str, str, str]] = []
        self.next_id = 100

        self.sys_db_object = [
            {"sys_id": _dv_rv("cls_ci"), "name": _dv_rv("cmdb_ci"), "label": _dv_rv("Configuration Item"), "super_class": _dv_rv("", "")},
            {"sys_id": _dv_rv("cls_ba"), "name": _dv_rv("cmdb_ci_business_app"), "label": _dv_rv("Business Application"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_bs"), "name": _dv_rv("cmdb_ci_service"), "label": _dv_rv("Business Service"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_appl"), "name": _dv_rv("cmdb_ci_appl"), "label": _dv_rv("Application Software"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_comp"), "name": _dv_rv("cmdb_ci_computer"), "label": _dv_rv("Computer"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_pc"), "name": _dv_rv("cmdb_ci_pc_hardware"), "label": _dv_rv("PC Hardware"), "super_class": _dv_rv("Computer", "cls_comp")},
            {"sys_id": _dv_rv("cls_srv"), "name": _dv_rv("cmdb_ci_server"), "label": _dv_rv("Server"), "super_class": _dv_rv("Computer", "cls_comp")},
            {"sys_id": _dv_rv("cls_lin"), "name": _dv_rv("cmdb_ci_linux_server"), "label": _dv_rv("Linux Server"), "super_class": _dv_rv("Server", "cls_srv")},
            {"sys_id": _dv_rv("cls_db"), "name": _dv_rv("cmdb_ci_database"), "label": _dv_rv("Database"), "super_class": _dv_rv("Application Software", "cls_appl")},
            {"sys_id": _dv_rv("cls_cloud"), "name": _dv_rv("cmdb_ci_cmp_resource"), "label": _dv_rv("Cloud Resource"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_net"), "name": _dv_rv("cmdb_ci_netgear"), "label": _dv_rv("Network Device"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_di"), "name": _dv_rv("u_cmdb_ci_data_interface"), "label": _dv_rv("Data Interface"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_lbs"), "name": _dv_rv("cmdb_ci_lb_service"), "label": _dv_rv("Load Balancer Service"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
            {"sys_id": _dv_rv("cls_lbp"), "name": _dv_rv("cmdb_ci_lb_pool"), "label": _dv_rv("Load Balancer Pool"), "super_class": _dv_rv("Configuration Item", "cls_ci")},
        ]

        self.rel_types = [
            {"sys_id": _dv_rv("rt_inst"), "name": _dv_rv("Instantiates::Instance of")},
            {"sys_id": _dv_rv("rt_dep"), "name": _dv_rv("Depends on::Used by")},
            {"sys_id": _dv_rv("rt_host"), "name": _dv_rv("Hosted on::Hosts")},
            {"sys_id": _dv_rv("rt_recv"), "name": _dv_rv("Receives data from::Sends data to")},
            {"sys_id": _dv_rv("rt_mem"), "name": _dv_rv("Members::Member of")},
        ]

        old_date = "2023-01-10 08:00:00"
        recent_create = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
        recent_upd = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S")

        # Realistic CI pool covering all 3 axes + End-User hardware
        self.cis: dict[str, dict[str, Any]] = {
            "ba_erp": self._ci("ba_erp", "ERP Core", "Business Application", "cmdb_ci_business_app", "1", "Operational", "Team ERP", old_date, old_date),
            "bs_erp_prod": self._ci("bs_erp_prod", "ERP Core - Prod", "Business Service", "cmdb_ci_service", "1", "Operational", "Team ERP", old_date, old_date),
            "srv_erp_01": self._ci("srv_erp_01", "srv-erp-01", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            # Active BA with all BS Retired (LC-BA-ALL-BS-RET) + 0 active rel & 0 recent ticket => multi-anomaly!
            "ba_legacy": self._ci("ba_legacy", "Legacy Portal", "Business Application", "cmdb_ci_business_app", "1", "Operational", "Team Web", old_date, old_date),
            "bs_legacy_ret": self._ci("bs_legacy_ret", "Legacy Portal - Prod", "Business Service", "cmdb_ci_service", "6", "Retired", "Team Web", old_date, old_date),
            # Active orphan BS without BA (LC-BS-NO-BA) + Strict Duplicate with App Software below + Unused status 1
            "bs_orphan": self._ci("bs_orphan", "Office365", "Business Service", "cmdb_ci_service", "1", "Operational", "Team Collab", old_date, old_date),
            "appl_o365": self._ci("appl_o365", "Office-M365", "Application Software", "cmdb_ci_appl", "1", "Operational", "Team Collab", old_date, old_date),
            # Orphan DB (STR-DB-NO-HOST)
            "db_orphan": self._ci("db_orphan", "DB_ORPHAN_01", "Database", "cmdb_ci_database", "1", "Operational", "Team DBA", old_date, old_date),
            # Inactive island (ISL-001: 2 interconnected servers without tickets)
            "isl_srv_a": self._ci("isl_srv_a", "srv-island-a", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            "isl_srv_b": self._ci("isl_srv_b", "srv-island-b", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            # Protected recent (<90d)
            "srv_recent": self._ci("srv_recent", "srv-brand-new", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", recent_create, recent_create),
            # End-user laptop (must be excluded by unused while protecting cmdb_ci_server)
            "pc_user_01": self._ci("pc_user_01", "LAPTOP-001", "PC Hardware", "cmdb_ci_pc_hardware", "1", "Operational", "Team Workplace", old_date, old_date),
            # Network & Cloud for relationship tests
            "net_stack": self._ci("net_stack", "SW-STACK-01", "Network Device", "cmdb_ci_netgear", "1", "Operational", "Team Net", old_date, old_date, extra={"device_type": "Load balancer"}),
            "net_stack_2": self._ci("net_stack_2", "SW-STACK-02", "Network Device", "cmdb_ci_netgear", "1", "Operational", "Team Net", old_date, old_date, extra={"device_type": "Reverse proxy"}),
            "lb_ret_net": self._ci("lb_ret_net", "SW-RET-LB", "Network Device", "cmdb_ci_netgear", "6", "Retired", "Team Net", old_date, old_date),
            "cld_01": self._ci("cld_01", "AKS-NODE-01", "Cloud Resource", "cmdb_ci_cmp_resource", "1", "Operational", "Team Cloud", old_date, old_date),
            # Load Balancer Service & Pool model + load_balancer reference-field checks
            "lbs_erp": self._ci("lbs_erp", "LBS-ERP-PROD", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack")),
            "lbp_erp": self._ci("lbp_erp", "LBP-ERP-PROD", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack")),
            "srv_behind_lb": self._ci("srv_behind_lb", "srv-behind-lb-01", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            "lbs_bad_lb": self._ci("lbs_bad_lb", "LBS-RET-REF", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-RET-LB", "lb_ret_net")),
            "lbp_missing_lb": self._ci("lbp_missing_lb", "LBP-NO-LB", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date),
            "lbp_mismatch": self._ci("lbp_mismatch", "LBP-MISMATCH", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-02", "net_stack_2")),
            "lbs_wrong_cls": self._ci("lbs_wrong_cls", "LBS-WRONG-CLS", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("srv-erp-01", "srv_erp_01")),
            "lbp_retired": self._ci("lbp_retired", "LBP-RET-01", "Load Balancer Pool", "cmdb_ci_lb_pool", "6", "Retired", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack")),
            "srv_dead_lb": self._ci("srv_dead_lb", "srv-dead-lb-01", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            # Server only linked as PARENT of a Business Service (reversed link): still has no parent
            "srv_rev_only": self._ci("srv_rev_only", "srv-rev-only-01", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date),
            # LB Pools without any active allowed member: only a non-allowed child / only Retired members
            "lbp_only_invalid": self._ci("lbp_only_invalid", "LBP-ONLY-INVALID", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack")),
            "lbp_all_ret": self._ci("lbp_all_ret", "LBP-ALL-RET", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack")),
            "srv_ret": self._ci("srv_ret", "srv-retired-01", "Linux Server", "cmdb_ci_linux_server", "6", "Retired", "Team Infra", old_date, old_date),
            # Chained LB: LB Pool -> LB Service (Azure Application Gateway) -> LB Pool whose LB is a plain switch (FLD-LB-WRONG-TYPE)
            "cld_agw": self._ci("cld_agw", "AGW-ERP-01", "Cloud Resource", "cmdb_ci_cmp_resource", "1", "Operational", "Team Cloud", old_date, old_date, extra={"u_azure_resource_type": "microsoft.network/applicationgateways"}),
            "net_switch": self._ci("net_switch", "SW-ACCESS-01", "Network Device", "cmdb_ci_netgear", "1", "Operational", "Team Net", old_date, old_date, extra={"device_type": "Switch"}),
            "sw_stack": self._ci("sw_stack", "SW-STK-A", "Network Device", "cmdb_ci_netgear", "1", "Operational", "Team Net", old_date, old_date, extra={"device_type": "Switch"}),
            "sw_member": self._ci("sw_member", "SW-STK-A-M1", "Network Device", "cmdb_ci_netgear", "1", "Operational", "Team Net", old_date, old_date, extra={"device_type": "Switch"}),
            "lbs_chained": self._ci("lbs_chained", "LBS-CHAINED", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("AGW-ERP-01", "cld_agw")),
            "lbp_wrong_type": self._ci("lbp_wrong_type", "LBP-WRONG-TYPE", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-ACCESS-01", "net_switch")),
        }

        # Support groups (FLD-SG-NOT-ASSIGNABLE): DBA inactive, Cloud without type, Web non-itsm, Collab without active member
        self.group_types = [
            {"sys_id": _dv_rv("gt_itsm"), "name": _dv_rv("itsm")},
            {"sys_id": _dv_rv("gt_catalog"), "name": _dv_rv("catalog")},
        ]
        grp_specs = {
            "Team ERP": ("true", "gt_itsm,gt_catalog"),
            "Team Web": ("true", "gt_catalog"),
            "Team Collab": ("true", "gt_itsm"),
            "Team DBA": ("false", "gt_itsm"),
            "Team Infra": ("true", "gt_itsm"),
            "Team Workplace": ("true", "gt_itsm"),
            "Team Net": ("true", "gt_itsm"),
            "Team Cloud": ("true", ""),
        }
        self.groups = []
        self.group_members = []
        for g_name, (g_active, g_types) in grp_specs.items():
            g_id = f"sg_{g_name.lower().replace(' ', '_')}"
            type_dv = ", ".join(t[len("gt_"):] for t in g_types.split(",") if t)
            self.groups.append(
                {"sys_id": _dv_rv(g_id), "name": _dv_rv(g_name), "active": _dv_rv(g_active), "type": _dv_rv(type_dv, g_types)}
            )
            user_active = "false" if g_name == "Team Collab" else "true"
            self.group_members.append(
                {"sys_id": _dv_rv(f"gm_{g_id}"), "group": _dv_rv(g_name, g_id), "user.active": _dv_rv(user_active)}
            )

        # cmdb_rel_ci relationships
        self.rels: dict[str, dict[str, Any]] = {
            # Conformant BA -> BS
            "rel_ok_1": self._rel("rel_ok_1", "ba_erp", "bs_erp_prod", "rt_inst"),
            # Conformant BS -> Server
            "rel_ok_2": self._rel("rel_ok_2", "bs_erp_prod", "srv_erp_01", "rt_dep"),
            # Exact duplicate of rel_ok_2 (REL-DUPLICATE must be detected!)
            "rel_dup_2": self._rel("rel_dup_2", "bs_erp_prod", "srv_erp_01", "rt_dep"),
            # Reversed direction: Cloud -> BS with Depends on (REL-REVERSED-DIR)
            "rel_rev_1": self._rel("rel_rev_1", "cld_01", "bs_erp_prod", "rt_dep"),
            # Wrong type: BS -> Network Device with Hosted on (REL-WRONG-TYPE)
            "rel_wt_1": self._rel("rel_wt_1", "bs_erp_prod", "net_stack", "rt_host"),
            # Forbidden pair: direct BA -> Server (REL-FORBIDDEN-PAIR)
            "rel_forb_1": self._rel("rel_forb_1", "ba_erp", "srv_erp_01", "rt_dep"),
            # Legacy BA -> Retired BS (LC-BA-ALL-BS-RET)
            "rel_leg_ret": self._rel("rel_leg_ret", "ba_legacy", "bs_legacy_ret", "rt_inst"),
            # Inactive island: 2 servers linked together
            "rel_isl_1": self._rel("rel_isl_1", "isl_srv_a", "isl_srv_b", "rt_dep"),
            # Conformant LB chain: BS -> LB Service -> LB Pool -> Server (no direct BS link)
            "rel_bs_lbs": self._rel("rel_bs_lbs", "bs_erp_prod", "lbs_erp", "rt_dep"),
            "rel_lbs_lbp": self._rel("rel_lbs_lbp", "lbs_erp", "lbp_erp", "rt_dep"),
            "rel_lbp_srv": self._rel("rel_lbp_srv", "lbp_erp", "srv_behind_lb", "rt_dep"),
            # Missing LB Pool & Mismatch LB Pool attached to lbs_erp
            "rel_lbs_lbp_miss": self._rel("rel_lbs_lbp_miss", "lbs_erp", "lbp_missing_lb", "rt_dep"),
            "rel_lbp_miss_cld": self._rel("rel_lbp_miss_cld", "lbp_missing_lb", "cld_01", "rt_dep"),
            "rel_lbs_lbp_mm": self._rel("rel_lbs_lbp_mm", "lbs_erp", "lbp_mismatch", "rt_dep"),
            "rel_lbp_mm_srv": self._rel("rel_lbp_mm_srv", "lbp_mismatch", "srv_behind_lb", "rt_dep"),
            # Active server linked only to a Retired LB Pool (LC-INFRA-ALL-LBP-RET)
            "rel_ret_lbp_srv": self._rel("rel_ret_lbp_srv", "lbp_retired", "srv_dead_lb", "rt_dep"),
            # Invalid direct LB Service -> Server relationship (REL-FORBIDDEN-PAIR)
            "rel_lbs_srv_forb": self._rel("rel_lbs_srv_forb", "lbs_erp", "srv_erp_01", "rt_dep"),
            # Conformant chained LB: LB Pool -> LB Service -> LB Pool -> Server
            "rel_lbp_lbs_chain": self._rel("rel_lbp_lbs_chain", "lbp_erp", "lbs_chained", "rt_dep"),
            "rel_lbs_chain_lbp": self._rel("rel_lbs_chain_lbp", "lbs_chained", "lbp_wrong_type", "rt_dep"),
            "rel_lbp_wt_srv": self._rel("rel_lbp_wt_srv", "lbp_wrong_type", "srv_behind_lb", "rt_dep"),
            # Non-allowed parent: Business App -> LB Service (STR-INVALID-PARENT on lbs_chained)
            "rel_ba_lbs_forb": self._rel("rel_ba_lbs_forb", "ba_erp", "lbs_chained", "rt_dep"),
            # Reversed Server -> BS link (wrong type too): must not count as a parent
            "rel_srv_bs_rev": self._rel("rel_srv_bs_rev", "srv_rev_only", "bs_erp_prod", "rt_host"),
            "rel_lbp_inv_net": self._rel("rel_lbp_inv_net", "lbp_only_invalid", "lb_ret_net", "rt_dep"),
            "rel_lbp_ret_srv": self._rel("rel_lbp_ret_srv", "lbp_all_ret", "srv_ret", "rt_dep"),
            # Switch stack membership: SW-STK-A (parent stack) -> SW-STK-A-M1 (member)
            "rel_bs_stack": self._rel("rel_bs_stack", "bs_erp_prod", "sw_stack", "rt_dep"),
            "rel_stack_member": self._rel("rel_stack_member", "sw_stack", "sw_member", "rt_mem"),
        }

        # Recent/open + historical tickets
        self.tasks: list[dict[str, Any]] = [
            {
                "sys_id": _dv_rv("t_erp_1"),
                "number": _dv_rv("INC0001001"),
                "sys_class_name": _dv_rv("Incident", "incident"),
                "active": _dv_rv("true", "true"),
                "sys_updated_on": _dv_rv(recent_upd, recent_upd),
                "sys_created_on": _dv_rv(recent_upd, recent_upd),
                "cmdb_ci": _dv_rv("srv-erp-01", "srv_erp_01"),
                "business_service": _dv_rv("", ""),
                "service_offering": _dv_rv("", ""),
            },
            {
                "sys_id": _dv_rv("t_o365_1"),
                "number": _dv_rv("INC0001002"),
                "sys_class_name": _dv_rv("Incident", "incident"),
                "active": _dv_rv("false", "false"),
                "sys_updated_on": _dv_rv(recent_upd, recent_upd),
                "sys_created_on": _dv_rv(recent_upd, recent_upd),
                "cmdb_ci": _dv_rv("Office-M365", "appl_o365"),
                "business_service": _dv_rv("", ""),
                "service_offering": _dv_rv("", ""),
            },
            # Historical ticket (> 2 years) on ba_legacy to test historical lookup
            {
                "sys_id": _dv_rv("t_hist_1"),
                "number": _dv_rv("INC0000100"),
                "sys_class_name": _dv_rv("Incident", "incident"),
                "active": _dv_rv("false", "false"),
                "sys_updated_on": _dv_rv("2022-05-01 10:00:00", "2022-05-01 10:00:00"),
                "sys_created_on": _dv_rv("2022-05-01 10:00:00", "2022-05-01 10:00:00"),
                "cmdb_ci": _dv_rv("Legacy Portal", "ba_legacy"),
                "business_service": _dv_rv("", ""),
                "service_offering": _dv_rv("", ""),
            },
        ]

        self._httpd = self._start_server()
        self.port = self._httpd.server_address[1]
        self.thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self.thread.start()

    @staticmethod
    def _ci(
        sys_id: str,
        name: str,
        cls_label: str,
        raw_cls: str,
        op_val: str,
        op_lbl: str,
        sg: str,
        created_on: str,
        updated_on: str,
        load_balancer: tuple[str, str] | None = None,
        extra: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        rec = {
            "sys_id": _dv_rv(sys_id),
            "name": _dv_rv(name),
            "sys_class_name": _dv_rv(cls_label, raw_cls),
            "category": _dv_rv(""),
            "manufacturer": _dv_rv("Microsoft" if "Office" in name else "Dell"),
            "location": _dv_rv("Paris"),
            "operational_status": _dv_rv(op_lbl, op_val),
            "install_status": _dv_rv("Installed", "1"),
            "short_description": _dv_rv(f"Description {name}"),
            "support_group": _dv_rv(sg, f"sg_{sg.lower().replace(' ', '_')}"),
            "owned_by": _dv_rv("Alice" if "ERP" in name else ""),
            "managed_by_group": _dv_rv(sg, f"sg_{sg.lower().replace(' ', '_')}"),
            "assigned_to": _dv_rv(""),
            "sys_updated_by": _dv_rv("admin"),
            "sys_updated_on": _dv_rv(updated_on, updated_on),
            "sys_created_by": _dv_rv("admin"),
            "sys_created_on": _dv_rv(created_on, created_on),
            "u_bastion_status": _dv_rv(""),
        }
        if load_balancer is not None:
            lb_name, lb_id = load_balancer
            rec["load_balancer"] = _dv_rv(lb_name, lb_id)
        for fld, val in (extra or {}).items():
            rec[fld] = _dv_rv(val, val)
        return rec

    def _rel(self, sys_id: str, parent_id: str, child_id: str, type_id: str) -> dict[str, Any]:
        t_name = next((r["name"]["display_value"] for r in self.rel_types if r["sys_id"]["value"] == type_id), type_id)
        return {
            "sys_id": _dv_rv(sys_id),
            "parent": _dv_rv(parent_id, parent_id),
            "child": _dv_rv(child_id, child_id),
            "type": _dv_rv(t_name, type_id),
        }

    def _expand_rel(self, rel: dict[str, Any]) -> dict[str, Any]:
        out = dict(rel)
        pid = rel["parent"]["value"]
        cid = rel["child"]["value"]
        p_ci = self.cis.get(pid)
        c_ci = self.cis.get(cid)
        if p_ci:
            out["parent"] = _dv_rv(p_ci["name"]["display_value"], pid)
            out["parent.name"] = p_ci["name"]
            out["parent.sys_class_name"] = p_ci["sys_class_name"]
            out["parent.operational_status"] = p_ci["operational_status"]
        if c_ci:
            out["child"] = _dv_rv(c_ci["name"]["display_value"], cid)
            out["child.name"] = c_ci["name"]
            out["child.sys_class_name"] = c_ci["sys_class_name"]
            out["child.operational_status"] = c_ci["operational_status"]
        return out

    def _filter_records(self, records: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
        q = query or ""
        parts = [p for p in q.split("^") if p and not p.startswith("ORDERBY")]
        res = []
        for r in records:
            ok = True
            for clause in parts:
                if clause.startswith("sys_id>"):
                    sid = clause[len("sys_id>"):]
                    if r["sys_id"]["value"] <= sid:
                        ok = False
                        break
                elif clause.startswith("operational_status!="):
                    val = clause.split("!=", 1)[1]
                    if r["operational_status"]["value"] == val:
                        ok = False
                        break
                elif clause.startswith("operational_status="):
                    val = clause.split("=", 1)[1]
                    if r["operational_status"]["value"] != val:
                        ok = False
                        break
                elif clause.startswith("sys_class_nameNOT IN"):
                    ex = {x.strip() for x in clause[len("sys_class_nameNOT IN"):].split(",")}
                    if r["sys_class_name"]["value"] in ex:
                        ok = False
                        break
                elif clause.startswith("sys_class_nameIN"):
                    inc = {x.strip() for x in clause[len("sys_class_nameIN"):].split(",")}
                    if r["sys_class_name"]["value"] not in inc:
                        ok = False
                        break
                elif clause.startswith("sys_class_name="):
                    val = clause.split("=", 1)[1]
                    if r["sys_class_name"]["value"] != val:
                        ok = False
                        break
                elif clause.startswith("parent="):
                    val = clause.split("=", 1)[1]
                    if r.get("parent", {}).get("value") != val:
                        ok = False
                        break
                elif clause.startswith("child="):
                    val = clause.split("=", 1)[1]
                    if r.get("child", {}).get("value") != val:
                        ok = False
                        break
                elif clause.startswith("type="):
                    val = clause.split("=", 1)[1]
                    if r.get("type", {}).get("value") != val:
                        ok = False
                        break
                elif clause.startswith("active="):
                    val = clause.split("=", 1)[1]
                    if r.get("active", {}).get("value") != val:
                        ok = False
                        break
                elif "=" in clause and "." in clause.split("=", 1)[0]:
                    fld, val = clause.split("=", 1)
                    if r.get(fld, {}).get("value") != val:
                        ok = False
                        break
                elif clause.endswith("ISNOTEMPTY"):
                    fld = clause[:-len("ISNOTEMPTY")]
                    if not (r.get(fld, {}).get("value") or ""):
                        ok = False
                        break
                elif clause.startswith("sys_updated_on>="):
                    cutoff = clause[len("sys_updated_on>="):]
                    if (r.get("sys_updated_on", {}).get("value") or "") < cutoff:
                        ok = False
                        break
                elif "IN" in clause and not clause.startswith("OR"):
                    fld, vals = clause.split("IN", 1)
                    vset = {x.strip() for x in vals.split(",")}
                    if (r.get(fld, {}).get("value") or "") not in vset:
                        ok = False
                        break
            if ok:
                res.append(r)

        if "ORDERBYDESCsys_updated_on" in q:
            res.sort(key=lambda x: x.get("sys_updated_on", {}).get("value", ""), reverse=True)
        else:
            res.sort(key=lambda x: x.get("sys_id", {}).get("value", ""))
        return res

    def _start_server(self) -> http.server.ThreadingHTTPServer:
        mock = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, obj: Any, total: int | None = None) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                if total is not None:
                    self.send_header("X-Total-Count", str(total))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8") if length else ""
                if parsed.path == "/oauth_token.do":
                    self._send_json(200, {"access_token": "tok_mock", "refresh_token": "ref_mock", "expires_in": 3600})
                    return
                with mock.lock:
                    mock.calls.append(("POST", parsed.path, ""))
                    body = json.loads(raw or "{}")
                    m = re.match(r"^/api/now/table/([^/]+)$", parsed.path)
                    if not m:
                        self._send_json(404, {"error": "not found"})
                        return
                    table = m.group(1)
                    mock.next_id += 1
                    new_id = f"new_{table}_{mock.next_id}"
                    if table == "cmdb_rel_ci":
                        rec = mock._rel(new_id, body["parent"], body["child"], body["type"])
                        mock.rels[new_id] = rec
                        self._send_json(201, {"result": rec})
                        return
                    rec = mock._ci(
                        new_id,
                        body.get("name", new_id),
                        "Business Application" if table == "cmdb_ci_business_app" else table,
                        table,
                        body.get("operational_status", "1"),
                        "Operational" if body.get("operational_status", "1") == "1" else "Retired",
                        body.get("support_group", ""),
                        "2026-01-01 00:00:00",
                        "2026-01-01 00:00:00",
                    )
                    mock.cis[new_id] = rec
                    self._send_json(201, {"result": rec})

            def do_PATCH(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8") if length else "{}")
                with mock.lock:
                    mock.calls.append(("PATCH", parsed.path, ""))
                    m = re.match(r"^/api/now/table/([^/]+)/([^/]+)$", parsed.path)
                    if not m:
                        self._send_json(404, {"error": "not found"})
                        return
                    table, sid = m.group(1), m.group(2)
                    if table == "cmdb_rel_ci":
                        rec = mock.rels.get(sid)
                        if not rec:
                            self._send_json(404, {"error": "not found"})
                            return
                        for k in ("parent", "child", "type"):
                            if k in body:
                                rec[k] = _dv_rv(body[k], body[k])
                        self._send_json(200, {"result": rec})
                        return
                    rec = mock.cis.get(sid)
                    if not rec:
                        self._send_json(404, {"error": "not found"})
                        return
                    if "operational_status" in body:
                        val = str(body["operational_status"])
                        rec["operational_status"] = _dv_rv("Retired" if val == "6" else "Operational", val)
                    if "name" in body:
                        rec["name"] = _dv_rv(str(body["name"]))
                    if "support_group" in body:
                        sg_val = str(body["support_group"])
                        sg_rec = next((g for g in mock.groups if g["sys_id"]["value"] == sg_val), None)
                        rec["support_group"] = _dv_rv(sg_rec["name"]["value"] if sg_rec else sg_val, sg_val)
                    if "sys_class_name" in body:
                        rec["sys_class_name"] = _dv_rv(str(body["sys_class_name"]), str(body["sys_class_name"]))
                    if "load_balancer" in body:
                        lb_val = str(body["load_balancer"])
                        lb_ci = mock.cis.get(lb_val)
                        lb_name = lb_ci["name"]["display_value"] if lb_ci else lb_val
                        rec["load_balancer"] = _dv_rv(lb_name, lb_val)
                    self._send_json(200, {"result": rec})

            def do_DELETE(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                with mock.lock:
                    mock.calls.append(("DELETE", parsed.path, ""))
                    m = re.match(r"^/api/now/table/([^/]+)/([^/]+)$", parsed.path)
                    if not m:
                        self._send_json(404, {"error": "not found"})
                        return
                    table, sid = m.group(1), m.group(2)
                    if table == "cmdb_rel_ci":
                        mock.rels.pop(sid, None)
                    else:
                        mock.cis.pop(sid, None)
                    self._send_json(200, {})

            def do_GET(self) -> None:  # noqa: N802
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                query = qs.get("sysparm_query", [""])[0]
                limit = int(qs.get("sysparm_limit", ["1000"])[0])
                offset = int(qs.get("sysparm_offset", ["0"])[0])

                with mock.lock:
                    mock.calls.append(("GET", parsed.path, query))

                    if parsed.path.startswith("/api/now/stats/"):
                        tbl = parsed.path[len("/api/now/stats/"):]
                        gb = qs.get("sysparm_group_by", [""])[0]
                        if tbl == "cmdb_ci":
                            rows = mock._filter_records(list(mock.cis.values()), query)
                        elif tbl == "task":
                            rows = mock._filter_records(mock.tasks, query)
                        elif tbl == "sys_user_grmember":
                            rows = mock._filter_records(mock.group_members, query)
                        else:
                            rows = []
                        counts = collections.Counter()
                        max_upd: dict[str, str] = {}
                        for r in rows:
                            val = (r.get(gb, {}).get("value") or "").strip()
                            if val:
                                counts[val] += 1
                                u = r.get("sys_updated_on", {}).get("value", "")
                                if u > max_upd.get(val, ""):
                                    max_upd[val] = u
                        res = [
                            {
                                "groupby_fields": [{"field": gb, "value": k}],
                                "stats": {"count": str(cnt), "max": {"sys_updated_on": max_upd.get(k, "")}},
                            }
                            for k, cnt in counts.items()
                        ]
                        self._send_json(200, {"result": res})
                        return

                    m_one = re.match(r"^/api/now/table/([^/]+)/([^/]+)$", parsed.path)
                    if m_one:
                        tbl, sid = m_one.group(1), m_one.group(2)
                        rec = mock.rels.get(sid) if tbl == "cmdb_rel_ci" else mock.cis.get(sid)
                        if not rec:
                            self._send_json(404, {"error": "not found"})
                            return
                        self._send_json(200, {"result": mock._expand_rel(rec) if tbl == "cmdb_rel_ci" else rec})
                        return

                    m_tbl = re.match(r"^/api/now/table/([^/]+)$", parsed.path)
                    if not m_tbl:
                        self._send_json(404, {"error": "not found"})
                        return
                    tbl = m_tbl.group(1)

                    if tbl == "sys_db_object":
                        rows = mock.sys_db_object
                    elif tbl == "cmdb_rel_type":
                        rows = mock.rel_types
                    elif tbl == "sys_user_group":
                        rows = mock._filter_records(mock.groups, query)
                    elif tbl == "sys_user_group_type":
                        rows = mock._filter_records(mock.group_types, query)
                    elif tbl == "sys_user_grmember":
                        rows = mock._filter_records(mock.group_members, query)
                    elif tbl == "cmdb_rel_ci":
                        if "parent=" in query and "^ORchild=" in query:
                            sid = query.split("parent=", 1)[1].split("^", 1)[0]
                            rows = [mock._expand_rel(r) for r in mock.rels.values() if r["parent"]["value"] == sid or r["child"]["value"] == sid]
                        else:
                            rows = mock._filter_records([mock._expand_rel(r) for r in mock.rels.values()], query)
                    elif tbl == "task":
                        if "^OR" in query:
                            m_ci = re.search(r"cmdb_ci=([^ ^]+)", query)
                            sid = m_ci.group(1) if m_ci else ""
                            rows = [t for t in mock.tasks if t["cmdb_ci"]["value"] == sid or t["business_service"]["value"] == sid]
                            if "active=true" in query:
                                rows = [t for t in rows if t["active"]["value"] == "true"]
                            rows.sort(key=lambda x: x["sys_updated_on"]["value"], reverse=True)
                        else:
                            rows = mock._filter_records(mock.tasks, query)
                    elif tbl in ("task_ci", "task_cmdb_ci_service"):
                        rows = []
                    elif tbl == "cmdb_ci":
                        req_fields = {x.strip() for x in qs.get("sysparm_fields", [""])[0].split(",") if x.strip()}
                        rows = mock._filter_records(list(mock.cis.values()), query)
                        if req_fields and "load_balancer" not in req_fields:
                            rows = [{k: v for k, v in r.items() if k != "load_balancer"} for r in rows]
                    else:
                        # Specific CMDB table (e.g. cmdb_ci_service, cmdb_ci_business_app, cmdb_ci_server...)
                        sub_map = {
                            "cmdb_ci_server": {"cmdb_ci_server", "cmdb_ci_linux_server"},
                            "cmdb_ci_business_app": {"cmdb_ci_business_app"},
                            "cmdb_ci_service": {"cmdb_ci_service"},
                            "cmdb_ci_database": {"cmdb_ci_database"},
                            "cmdb_ci_cmp_resource": {"cmdb_ci_cmp_resource"},
                            "cmdb_ci_netgear": {"cmdb_ci_netgear"},
                            "u_cmdb_ci_data_interface": {"u_cmdb_ci_data_interface"},
                            "cmdb_ci_lb_service": {"cmdb_ci_lb_service"},
                            "cmdb_ci_lb_pool": {"cmdb_ci_lb_pool"},
                        }
                        allowed_sub = sub_map.get(tbl, {tbl})
                        base_rows = [c for c in mock.cis.values() if c["sys_class_name"]["value"] in allowed_sub]
                        rows = mock._filter_records(base_rows, query)

                    sliced = rows[offset : offset + limit]
                    self._send_json(200, {"result": sliced}, total=len(rows))

        class Reusable(http.server.ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        return Reusable(("127.0.0.1", 0), Handler)

    def make_client(self, tmp_dir: Path) -> ServiceNowOAuthClient:
        tok_file = tmp_dir / "tok.json"
        tok_file.write_text(
            json.dumps(
                {
                    "mock.service-now.com|cid": {
                        "access_token": "tok_mock",
                        "refresh_token": "ref_mock",
                        "expires_at": time.time() + 3600,
                    }
                }
            ),
            encoding="utf-8",
        )
        return ServiceNowOAuthClient(
            fqdn="mock.service-now.com",
            client_id="cid",
            token_cache_path=tok_file,
            base_url_override=f"http://127.0.0.1:{self.port}",
        )

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


class TestUnifiedCmdbChecker(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="cmdb_checker_test_"))
        self.mock = MockServiceNowServer()
        self.client = self.mock.make_client(self.tmp_dir)
        self.rel_model = load_relations_model(CONFIG_DIR / "relations_model.json")
        self.dup_kb = load_synonyms_kb(CONFIG_DIR / "synonyms_knowledge_base.example.json")
        self.unused_cfg = load_unused_config(CONFIG_DIR / "unused_ci_config.json")

    def tearDown(self) -> None:
        self.mock.close()

    def test_1_mutualized_collection_and_single_fetch(self) -> None:
        collected = collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"relations", "duplicates", "unused"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
        )
        paths = [p for m, p, _ in self.mock.calls if m == "GET"]
        # Verify cmdb_rel_ci is fetched only once (probe + 1 pass)
        self.assertLessEqual(sum(1 for p in paths if p == "/api/now/table/cmdb_rel_ci"), 2)
        # End-user laptop excluded from unused_scope_ids while Server is preserved
        self.assertNotIn("pc_user_01", collected["unused_scope_ids"])
        self.assertIn("srv_erp_01", collected["unused_scope_ids"])
        # Retired BS present in cis_by_id (for relations) but NOT in unused_scope_ids
        self.assertIn("bs_legacy_ret", collected["cis_by_id"])
        self.assertNotIn("bs_legacy_ret", collected["unused_scope_ids"])
        # Both exact-duplicate relationships (rel_ok_2 and rel_dup_2) must be preserved
        rel_ids = {r["sys_id"] for r in collected["relationships"]}
        self.assertIn("rel_ok_2", rel_ids)
        self.assertIn("rel_dup_2", rel_ids)
        # Table-specific extra field load_balancer must be enriched from cmdb_ci_lb_service / cmdb_ci_lb_pool
        self.assertEqual(collected["cis_by_id"]["lbs_erp"]["load_balancer_sys_id"], "net_stack")
        self.assertEqual(collected["cis_by_id"]["lbp_mismatch"]["load_balancer_sys_id"], "net_stack_2")
        self.assertEqual(collected["cis_by_id"]["lbp_missing_lb"]["load_balancer_sys_id"], "")
        # Retired referenced Load Balancer CI must be loaded in cis_by_id
        self.assertIn("lb_ret_net", collected["cis_by_id"])
        # Type attributes of load_balancer targets must be enriched for FLD-LB-WRONG-TYPE
        self.assertEqual(collected["cis_by_id"]["net_switch"]["device_type"], "Switch")
        self.assertEqual(
            collected["cis_by_id"]["cld_agw"]["u_azure_resource_type"], "microsoft.network/applicationgateways"
        )

        # Verify that --checks duplicates skips task ticket collection
        self.mock.calls.clear()
        collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"duplicates"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
            dup_check_relations=False,
        )
        dup_paths = [p for _, p, _ in self.mock.calls]
        self.assertFalse(any("task" in p for p in dup_paths))
        self.assertFalse(any("cmdb_rel_ci" in p for p in dup_paths))

    def test_2_relations_and_duplicates_and_unused_parity(self) -> None:
        collected = collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"relations", "duplicates", "unused"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
        )
        rel_res = run_relations_audit(
            collected["cis_by_id"],
            collected["relationships"],
            self.rel_model,
            ancestors_map=collected["ancestors_map"],
            fqdn="mock.service-now.com",
        )
        lc_rules = {f["rule_id"] for f in rel_res["lifecycle_findings"]}
        rl_rules = {f["rule_id"] for f in rel_res["relation_findings"]}
        self.assertIn("LC-BA-ALL-BS-RET", lc_rules)
        self.assertIn("LC-BS-NO-BA", lc_rules)
        self.assertIn("STR-DB-NO-HOST", lc_rules)
        self.assertIn("LC-LB-REF-RET", lc_rules)
        self.assertIn("FLD-LB-MISSING", lc_rules)
        self.assertIn("FLD-LB-MISMATCH", lc_rules)
        self.assertIn("FLD-LB-WRONG-CLASS", lc_rules)
        self.assertIn("LC-INFRA-ALL-LBP-RET", lc_rules)
        self.assertIn("STR-LBS-NO-PARENT", lc_rules)
        # Missing-parent checks are now anomalies: no informative orphan remains
        self.assertFalse(any(r.startswith("INF-") for r in lc_rules))
        self.assertEqual(rel_res["lifecycle_stats"]["informative_orphans_findings"], 0)

        def _has(rule_id: str, ci_id: str) -> bool:
            return any(
                f["ci_sys_id"] == ci_id and f["rule_id"] == rule_id for f in rel_res["lifecycle_findings"]
            )

        # Structure checks: LB Service without any child -> STR-NO-CHILD; LB Service with a Server child -> STR-INVALID-CHILD
        self.assertTrue(_has("STR-NO-CHILD", "lbs_bad_lb"))
        self.assertTrue(_has("STR-INVALID-CHILD", "lbs_erp"))
        str_inv = next(
            f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "STR-INVALID-CHILD" and f["ci_sys_id"] == "lbs_erp"
        )
        self.assertEqual([r["rel_sys_id"] for r in str_inv["invalid_rel_ids"]], ["rel_lbs_srv_forb"])
        self.assertEqual(str_inv["category"], "Structure Check")
        # LB Pool with an LB Service child is valid; chained LB Service with a parent pool is neither orphan nor childless
        self.assertFalse(_has("STR-INVALID-CHILD", "lbp_erp"))
        # LB Pool must have at least one active allowed member
        self.assertTrue(_has("STR-NO-CHILD", "lbp_only_invalid"))
        self.assertTrue(_has("STR-INVALID-CHILD", "lbp_only_invalid"))
        self.assertTrue(_has("LC-LBP-ALL-INFRA-RET", "lbp_all_ret"))
        self.assertFalse(_has("STR-NO-CHILD", "lbp_all_ret"))
        self.assertFalse(_has("STR-NO-CHILD", "lbp_erp"))
        self.assertFalse(_has("STR-NO-CHILD", "lbs_chained"))
        # Parent whitelist: BS / LB Pool parents are allowed, a Business App parent is not
        self.assertFalse(_has("STR-INVALID-PARENT", "lbs_erp"))
        self.assertFalse(_has("STR-INVALID-PARENT", "lbp_erp"))
        str_par = next(
            f
            for f in rel_res["lifecycle_findings"]
            if f["rule_id"] == "STR-INVALID-PARENT" and f["ci_sys_id"] == "lbs_chained"
        )
        self.assertEqual([r["rel_sys_id"] for r in str_par["invalid_rel_ids"]], ["rel_ba_lbs_forb"])
        self.assertFalse(_has("STR-LBS-NO-PARENT", "lbs_chained"))
        self.assertFalse(_has("STR-LBP-NO-PARENT", "lbp_wrong_type"))
        # Switch member of a stack is attached through its parent stack; an isolated switch is not
        self.assertFalse(_has("STR-INFRA-NO-PARENT", "sw_member"))
        self.assertFalse(_has("STR-INFRA-NO-PARENT", "sw_stack"))
        self.assertTrue(_has("STR-INFRA-NO-PARENT", "net_switch"))
        # A reversed Server -> Business Service link does not count as a parent
        self.assertTrue(_has("STR-INFRA-NO-PARENT", "srv_rev_only"))
        orphan_f = next(
            f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "STR-INFRA-NO-PARENT" and f["ci_sys_id"] == "net_switch"
        )
        self.assertEqual(orphan_f["category"], "Structure Check")
        # load_balancer target type: Azure Application Gateway & Reverse proxy are valid, a plain Switch is not
        self.assertTrue(_has("FLD-LB-WRONG-TYPE", "lbp_wrong_type"))
        self.assertFalse(_has("FLD-LB-WRONG-TYPE", "lbs_chained"))
        self.assertFalse(_has("FLD-LB-WRONG-TYPE", "lbp_mismatch"))
        self.assertFalse(_has("FLD-LB-WRONG-CLASS", "lbs_chained"))
        # LB Pool -> LB Service is conformant in the relations audit
        self.assertFalse(
            any(f["rel_sys_id"] == "rel_lbp_lbs_chain" for f in rel_res["relation_findings"])
        )
        # Server behind an active LB Pool must NOT be flagged as STR-INFRA-NO-PARENT
        self.assertFalse(
            any(
                f["ci_sys_id"] == "srv_behind_lb" and f["rule_id"] == "STR-INFRA-NO-PARENT"
                for f in rel_res["lifecycle_findings"]
            )
        )
        # Field Check findings must count as actionable (lifecycle_core_findings)
        self.assertGreaterEqual(rel_res["lifecycle_stats"]["field_check_findings"], 4)
        # Support group assignability: active + itsm type + at least one active member
        self.assertTrue(_has("FLD-SG-NOT-ASSIGNABLE", "db_orphan"))  # inactive group
        self.assertTrue(_has("FLD-SG-NOT-ASSIGNABLE", "cld_01"))  # group without type
        self.assertTrue(_has("FLD-SG-NOT-ASSIGNABLE", "ba_legacy"))  # catalog-only type
        self.assertTrue(_has("FLD-SG-NOT-ASSIGNABLE", "bs_orphan"))  # no active member
        self.assertFalse(_has("FLD-SG-NOT-ASSIGNABLE", "ba_erp"))  # itsm among several types
        self.assertFalse(_has("FLD-SG-NOT-ASSIGNABLE", "srv_erp_01"))
        self.assertFalse(_has("FLD-SG-NOT-ASSIGNABLE", "bs_legacy_ret"))  # Retired CI ignored
        sg_f = next(
            f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "FLD-SG-NOT-ASSIGNABLE" and f["ci_sys_id"] == "bs_orphan"
        )
        self.assertEqual(sg_f["severity"], "Medium")
        self.assertEqual(sg_f["support_group_issues"], ["no active member"])
        cld_f = next(
            f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "FLD-SG-NOT-ASSIGNABLE" and f["ci_sys_id"] == "cld_01"
        )
        self.assertEqual(cld_f["support_group_issues"], ["type empty does not include itsm"])
        self.assertIn("REL-DUPLICATE", rl_rules)
        self.assertIn("REL-REVERSED-DIR", rl_rules)
        self.assertIn("REL-WRONG-TYPE", rl_rules)
        self.assertIn("REL-FORBIDDEN-PAIR", rl_rules)
        self.assertTrue(
            any(
                f["rule_id"] == "REL-FORBIDDEN-PAIR"
                and f["parent_sys_id"] == "lbs_erp"
                and f["child_sys_id"] == "srv_erp_01"
                for f in rel_res["relation_findings"]
            )
        )

        # Unused: verify all verdicts (1, 2, 3, 4, 5)
        unused_rows, islands, u_stats = analyze_unused_cis(
            cis=[collected["cis_by_id"][sid] for sid in collected["unused_scope_ids"]],
            relationships=[
                {
                    "parent_sys_id": r["parent_id"],
                    "child_sys_id": r["child_id"],
                    "parent_op_status": r["parent_op_label"],
                    "parent_op_status_value": r["parent_op_raw"],
                    "child_op_status": r["child_op_label"],
                    "child_op_status_value": r["child_op_raw"],
                    "type": r["type"],
                }
                for r in collected["relationships"]
            ],
            tickets_by_ci=collected["ticket_activity"],
            hierarchy=collected["class_hierarchy"],
            config=self.unused_cfg,
            inactive_days=365,
            grace_days=90,
        )
        by_id = {r["sys_id"]: r for r in unused_rows}
        self.assertEqual(by_id["db_orphan"]["verdict"], STATUS_RETIRE)
        self.assertEqual(by_id["isl_srv_a"]["verdict"], STATUS_ISLAND)
        self.assertEqual(by_id["appl_o365"]["verdict"], STATUS_ISOLATED_USED)
        self.assertEqual(by_id["srv_recent"]["verdict"], STATUS_PROTECTED)
        self.assertEqual(by_id["srv_erp_01"]["verdict"], STATUS_ACTIVE)
        self.assertEqual(len(islands), 1)
        self.assertEqual(islands[0]["cluster_id"], "ISL-001")
        self.assertGreaterEqual(u_stats["candidates_count"], 3)

    def test_3_end_to_end_cli_correlations_snapshot_and_outputs(self) -> None:
        out_dir = self.tmp_dir / "out"
        snap_path = out_dir / "cmdb_snapshot.json"

        rc = cli_main(
            [
                "--source", "servicenow",
                "--snow-fqdn", "mock.service-now.com",
                "--snow-client-id", "cid",
                "--lookup-last-ticket",
                "--out-dir", str(out_dir),
                "--quiet",
            ],
            snow_client=self.client,
        )
        self.assertEqual(rc, 0)

        expected_files = [
            "audit_cmdb.html",
            "cmdb_audit_summary.md",
            "cmdb_snapshot.json",
            "lifecycle_anomalies.csv",
            "relation_anomalies.csv",
            "duplicate_cis.csv",
            "unused_cis.csv",
            "retirement_candidates.csv",
            "multi_anomaly_cis.csv",
        ]
        for fname in expected_files:
            self.assertTrue((out_dir / fname).exists(), f"Missing file: {fname}")

        # Verify UTF-8 BOM + ';' delimiter on CSVs and presence of multi-anomaly CIs
        with (out_dir / "multi_anomaly_cis.csv").open("r", encoding="utf-8-sig") as f:
            multi_rows = list(csv.DictReader(f, delimiter=";"))
        multi_ids = {r["ci_sys_id"] for r in multi_rows}
        # ba_legacy has LC-BA-ALL-BS-RET + Unused status 1 -> must appear in multi_anomalies!
        self.assertIn("ba_legacy", multi_ids)
        # bs_orphan has LC-BS-NO-BA + Duplicate Office365 + Unused status 1 -> 3 axes!
        self.assertIn("bs_orphan", multi_ids)
        bs_row = next(r for r in multi_rows if r["ci_sys_id"] == "bs_orphan")
        self.assertEqual(bs_row["axes_count"], "3")

        # Verify historical ticket retrieved via --lookup-last-ticket on ba_legacy
        with (out_dir / "unused_cis.csv").open("r", encoding="utf-8-sig") as f:
            un_rows = {r["sys_id"]: r for r in csv.DictReader(f, delimiter=";")}
        self.assertEqual(un_rows["ba_legacy"]["last_ticket_number"], "INC0000100")

        # Verify static HTML exposes no CSRF token, is lang="en", and embeds valid JSON/English UI
        html_text = (out_dir / "audit_cmdb.html").read_text(encoding="utf-8")
        self.assertIn('<html lang="en">', html_text)
        self.assertIn("Expand All", html_text)
        self.assertIn("Collapse All", html_text)
        self.assertIn("const LIVE = {\"enabled\": false", html_text)
        self.assertNotIn("</script><script>", html_text)
        for ms_id in (
            "ms-ov-sg", "ms-ov-cls", "ms-ov-axes",
            "ms-lc-sev", "ms-lc-rule", "ms-lc-cls", "ms-lc-sg",
            "ms-rl-sev", "ms-rl-rule", "ms-rl-sg",
            "ms-dup-cat", "ms-dup-scope", "ms-dup-cls", "ms-dup-sg",
            "ms-un-verdict", "ms-un-fam", "ms-un-cls", "ms-un-sg", "ms-un-prio",
        ):
            self.assertIn(f'id="{ms_id}"', html_text, f"Missing multi-select filter: {ms_id}")
        self.assertIn("function initMultiSelect(", html_text)
        self.assertIn("function getMultiSelectValues(", html_text)
        self.assertIn("function updateMultiSelectCounts(", html_text)
        self.assertIn("function filterWithFacets(", html_text)
        self.assertIn("function bulkSuggestedCandidates(", html_text)
        self.assertIn("function sortRows(", html_text)
        for sort_attr in ("ov:score", "sg:total", "lc:sev", "rl:sev", "un:verdict"):
            self.assertIn(f'data-sort="{sort_attr}"', html_text, f"Missing sortable header: {sort_attr}")
        self.assertIn("ms-opt-cnt", html_text)
        self.assertIn("function resetFilters(", html_text)
        for fn_name in (
            "toggleDupGroup", "expandAllDupGroups", "collapseAllDupGroups",
            "toggleIslandGroup", "expandAllIslands", "collapseAllIslands",
        ):
            self.assertIn(f"function {fn_name}(", html_text)

        # Offline replay from unified snapshot
        out_snap = self.tmp_dir / "out_snap"
        rc2 = cli_main(
            [
                "--source", "snapshot",
                "--snapshot", str(snap_path),
                "--out-dir", str(out_snap),
                "--quiet",
            ]
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(
            (out_dir / "multi_anomaly_cis.csv").read_text(encoding="utf-8-sig"),
            (out_snap / "multi_anomaly_cis.csv").read_text(encoding="utf-8-sig"),
        )

    def test_4_unified_remediation_server_and_global_rollback(self) -> None:
        collected = collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"relations", "duplicates", "unused"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
        )
        rel_res = run_relations_audit(
            collected["cis_by_id"], collected["relationships"], self.rel_model, ancestors_map=collected["ancestors_map"]
        )
        from cmdb_checker_pkg.duplicates_engine import extract_duplicate_rows_from_unified

        dup_rows, dup_meta = extract_duplicate_rows_from_unified(collected["cis_by_id"], self.dup_kb)
        dup_res = run_duplicates_audit(dup_rows, dup_meta, self.dup_kb, relationships=collected["relationships"], relations_checked=True)
        from cmdb_checker_pkg.unused_engine import run_unused_audit

        unused_res = run_unused_audit(
            collected["cis_by_id"],
            collected["unused_scope_ids"],
            collected["relationships"],
            collected["ticket_activity"],
            collected["class_hierarchy"],
            self.unused_cfg,
        )
        corr = compute_cross_audit_correlations(
            collected["cis_by_id"], rel_res, dup_res, unused_res, {"relations", "duplicates", "unused"}
        )

        # Live write server with refresh callback
        refreshed_flag: dict[str, Any] = {"count": 0, "fail": False}
        progress_logger = ProgressLogger(quiet=True)

        def _fake_refresh() -> dict[str, Any]:
            if refreshed_flag["fail"]:
                raise RuntimeError("boom")
            refreshed_flag["count"] += 1
            progress_logger.log("Running engine [Unused CIs]...")
            progress_logger.log("[2/3] tables")
            return {"global_score": 77}

        service = UnifiedRemediationService(
            client=self.client,
            all_cis_by_id=collected["cis_by_id"],
            relations_model=self.rel_model,
            relations_result=rel_res,
            duplicates_result=dup_res,
            unused_result=unused_res,
            duplicates_kb=self.dup_kb,
            rel_types_map=collected["rel_types"],
            dry_run=False,
            audit_log_path=self.tmp_dir / "remediation_audit_log.jsonl",
        )
        server = LocalUnifiedAuditServer(
            service=service,
            html_builder=lambda live: build_unified_html_dashboard(
                fqdn="mock.service-now.com",
                source_label="ServiceNow",
                enabled_checks={"relations", "duplicates", "unused"},
                collected_meta=collected["meta"],
                correlations=corr,
                relations_result=rel_res,
                duplicates_result=dup_res,
                unused_result=unused_res,
                live_cfg=live,
            ),
            refresh_callback=_fake_refresh,
            port=0,
            progress_logger=progress_logger,
        )
        server.start_in_background()
        try:
            base = server.url.rstrip("/")

            # 1. Reject CSRF when token is missing
            req_bad = urllib.request.Request(
                f"{base}/api/preview",
                data=b'{"module":"unused","ci_sys_id":"db_orphan"}',
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req_bad, timeout=10)
            self.assertEqual(ctx.exception.code, 403)
            ctx.exception.close()

            def _post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
                r = urllib.request.Request(
                    f"{base}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "X-CSRF-Token": server.csrf_token},
                )
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            # 2. Relations: fix reversed direction REL-REVERSED-DIR then roll back
            rev_f = next(f for f in rel_res["relation_findings"] if f["rule_id"] == "REL-REVERSED-DIR")
            res_rel = _post("/api/remediate", {"module": "relations", "finding_id": rev_f["finding_id"]})
            self.assertTrue(res_rel["ok"])
            self.assertEqual(res_rel["module"], "relations")
            self.assertIn(rev_f["rel_sys_id"], res_rel["affected_rel_ids"])
            self.assertEqual(self.mock.rels[rev_f["rel_sys_id"]]["parent"]["value"], "bs_erp_prod")

            rb_rel = _post("/api/rollback", {"remediation_id": res_rel["remediation_id"]})
            self.assertTrue(rb_rel["ok"])
            self.assertEqual(self.mock.rels[rev_f["rel_sys_id"]]["parent"]["value"], "cld_01")

            # 2b. Field Check remediation: PATCH load_balancer on FLD-LB-MISSING then roll back to empty
            miss_f = next(f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "FLD-LB-MISSING")
            res_lb_miss = _post(
                "/api/remediate",
                {
                    "module": "relations",
                    "finding_id": miss_f["finding_id"],
                    "action_choice": "set_load_balancer",
                    "target_ci_sys_id": "net_stack",
                },
            )
            self.assertTrue(res_lb_miss["ok"])
            self.assertEqual(res_lb_miss["effect_summary"], "lb_updated")
            self.assertEqual(self.mock.cis["lbp_missing_lb"]["load_balancer"]["value"], "net_stack")
            rb_lb_miss = _post("/api/rollback", {"remediation_id": res_lb_miss["remediation_id"]})
            self.assertTrue(rb_lb_miss["ok"])
            self.assertEqual(self.mock.cis["lbp_missing_lb"]["load_balancer"]["value"], "")

            # 2c. Field Check remediation: FLD-LB-MISMATCH auto-suggests parent LB Service's load_balancer
            mm_f = next(
                f for f in rel_res["lifecycle_findings"]
                if f["rule_id"] == "FLD-LB-MISMATCH" and f["ci_sys_id"] == "lbp_mismatch"
            )
            res_lb_mm = _post(
                "/api/remediate",
                {
                    "module": "relations",
                    "finding_id": mm_f["finding_id"],
                    "action_choice": "set_load_balancer",
                },
            )
            self.assertTrue(res_lb_mm["ok"])
            self.assertEqual(self.mock.cis["lbp_mismatch"]["load_balancer"]["value"], "net_stack")
            rb_lb_mm = _post("/api/rollback", {"remediation_id": res_lb_mm["remediation_id"]})
            self.assertTrue(rb_lb_mm["ok"])
            self.assertEqual(self.mock.cis["lbp_mismatch"]["load_balancer"]["value"], "net_stack_2")

            # 2d. load_balancer target of a non load-balancer type (Switch) is refused live
            wt_f = next(f for f in rel_res["lifecycle_findings"] if f["rule_id"] == "FLD-LB-WRONG-TYPE")
            plan_wt = _post(
                "/api/preview",
                {
                    "module": "relations",
                    "finding_id": wt_f["finding_id"],
                    "action_choice": "set_load_balancer",
                    "target_ci_sys_id": "net_switch",
                },
            )
            self.assertTrue(plan_wt["blocked"])
            self.assertFalse(plan_wt["operations"])

            # 2d-bis. FLD-SG-NOT-ASSIGNABLE: pick an assignable group, PATCH support_group, then roll back
            sg_groups = _post("/api/support-groups", {})
            sg_names = {g["name"] for g in sg_groups["groups"]}
            # Only active itsm groups with an active member are offered
            self.assertEqual(sg_names, {"Team ERP", "Team Infra", "Team Workplace", "Team Net"})
            # Member count: Aggregate API failure falls back to sys_user_grmember; total failure fails closed
            orig_req = self.client.request_json
            failing = {"table": False}

            def _flaky_request(method, path, *a, **kw):
                if path == "/api/now/stats/sys_user_grmember" or (
                    failing["table"] and path == "/api/now/table/sys_user_grmember"
                ):
                    raise RuntimeError("member read denied")
                return orig_req(method, path, *a, **kw)

            self.client.request_json = _flaky_request
            try:
                fb_groups, _ = fetch_assignable_support_groups(self.client)
                self.assertEqual({g["name"] for g in fb_groups}, sg_names)
                self.assertTrue(all(g["active_members"] > 0 for g in fb_groups))
                failing["table"] = True
                with self.assertRaises(RuntimeError):
                    fetch_assignable_support_groups(self.client)
            finally:
                self.client.request_json = orig_req
            sg_f = next(
                f for f in rel_res["lifecycle_findings"]
                if f["rule_id"] == "FLD-SG-NOT-ASSIGNABLE" and f["ci_sys_id"] == "ba_legacy"
            )
            plan_sg = _post("/api/preview", {"module": "relations", "finding_id": sg_f["finding_id"]})
            self.assertEqual(plan_sg["action_choice"], "set_support_group")
            self.assertTrue(plan_sg["needs_input"])
            self.assertFalse(plan_sg["blocked"])
            plan_sg_bad = _post(
                "/api/preview",
                {"module": "relations", "finding_id": sg_f["finding_id"], "support_group_sys_id": "sg_team_web"},
            )
            self.assertTrue(plan_sg_bad["blocked"])
            res_sg = _post(
                "/api/remediate",
                {"module": "relations", "finding_id": sg_f["finding_id"], "support_group_sys_id": "sg_team_infra"},
            )
            self.assertTrue(res_sg["ok"])
            self.assertEqual(res_sg["effect_summary"], "sg_updated")
            self.assertEqual(self.mock.cis["ba_legacy"]["support_group"]["value"], "sg_team_infra")
            rb_sg = _post("/api/rollback", {"remediation_id": res_sg["remediation_id"]})
            self.assertTrue(rb_sg["ok"])
            self.assertEqual(self.mock.cis["ba_legacy"]["support_group"]["value"], "sg_team_web")

            # 2e. Structure Check: delete the non-allowed LB Service -> Server child link, then roll back
            inv_f = next(
                f
                for f in rel_res["lifecycle_findings"]
                if f["rule_id"] == "STR-INVALID-CHILD" and f["ci_sys_id"] == "lbs_erp"
            )
            res_inv = _post("/api/remediate", {"module": "relations", "finding_id": inv_f["finding_id"]})
            self.assertTrue(res_inv["ok"])
            self.assertEqual(res_inv["affected_rel_ids"], ["rel_lbs_srv_forb"])
            self.assertNotIn("rel_lbs_srv_forb", self.mock.rels)
            rb_inv = _post("/api/rollback", {"remediation_id": res_inv["remediation_id"]})
            self.assertTrue(rb_inv["ok"])
            self.assertTrue(
                any(
                    r["parent"]["value"] == "lbs_erp" and r["child"]["value"] == "srv_erp_01"
                    for r in self.mock.rels.values()
                )
            )

            # 3. Duplicates: promote appl_o365 to new BA + roll back
            o365_grp = next(g for g in dup_res["enriched_groups"] if any(m["sys_id"] == "appl_o365" for m in g["members"]))
            res_dup = _post(
                "/api/remediate",
                {
                    "module": "duplicates",
                    "target_kind": "member",
                    "group_id": o365_grp["group_id"],
                    "sys_id": "appl_o365",
                    "action_choice": "promote_create_ba",
                },
            )
            self.assertTrue(res_dup["ok"])
            self.assertTrue(res_dup["created_ba_sys_id"])
            self.assertEqual(self.mock.cis["appl_o365"]["operational_status"]["value"], "6")

            rb_dup = _post("/api/rollback", {"remediation_id": res_dup["remediation_id"]})
            self.assertTrue(rb_dup["ok"])
            self.assertEqual(self.mock.cis["appl_o365"]["operational_status"]["value"], "1")

            # 4. Unused: retire entire island ISL-001 then roll back
            res_isl = _post(
                "/api/remediate",
                {"module": "unused", "cluster_id": "ISL-001", "action_choice": "retire_island"},
            )
            self.assertTrue(res_isl["ok"])
            self.assertEqual(set(res_isl["affected_ci_ids"]), {"isl_srv_a", "isl_srv_b"})
            self.assertEqual(self.mock.cis["isl_srv_a"]["operational_status"]["value"], "6")
            self.assertEqual(self.mock.cis["isl_srv_b"]["operational_status"]["value"], "6")

            rb_isl = _post("/api/rollback", {"remediation_id": res_isl["remediation_id"]})
            self.assertTrue(rb_isl["ok"])
            self.assertEqual(self.mock.cis["isl_srv_a"]["operational_status"]["value"], "1")
            self.assertEqual(self.mock.cis["isl_srv_b"]["operational_status"]["value"], "1")

            # 5. Refresh endpoint: background job with live progress lines
            ref_res = _post("/api/refresh", {})
            self.assertTrue(ref_res["ok"])
            self.assertTrue(ref_res["started"])
            status: dict[str, Any] = {}
            lines: list[dict[str, Any]] = []
            since = 0
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                status = _post("/api/refresh/status", {"since": since})
                lines.extend(status["lines"])
                since = status["next_since"]
                if status["status"] != "running":
                    break
                time.sleep(0.05)
            self.assertEqual(status["status"], "done")
            self.assertEqual(status["result"], {"global_score": 77})
            self.assertEqual(refreshed_flag["count"], 1)
            self.assertEqual([ln["msg"] for ln in lines], ["Running engine [Unused CIs]...", "[2/3] tables"])
            # Incremental polling only returns new lines
            self.assertEqual(_post("/api/refresh/status", {"since": since})["lines"], [])

            # 6. Failing re-audit is reported through the status endpoint
            refreshed_flag["fail"] = True
            _post("/api/refresh", {})
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                status = _post("/api/refresh/status", {"since": 0})
                if status["status"] != "running":
                    break
                time.sleep(0.05)
            self.assertEqual(status["status"], "error")
            self.assertIn("boom", status["error"])
        finally:
            server.shutdown()

    def test_5_health_score_subset_and_csv_mode(self) -> None:
        # Verify --checks unused alone (score reweighted on unused only)
        out_u = self.tmp_dir / "out_unused_only"
        rc = cli_main(
            [
                "--checks", "unused",
                "--source", "servicenow",
                "--snow-fqdn", "mock.service-now.com",
                "--snow-client-id", "cid",
                "--out-dir", str(out_u),
                "--quiet",
            ],
            snow_client=self.client,
        )
        self.assertEqual(rc, 0)
        self.assertTrue((out_u / "unused_cis.csv").exists())
        self.assertFalse((out_u / "relation_anomalies.csv").exists())
        self.assertFalse((out_u / "duplicate_cis.csv").exists())

        # Verify --source csv with a self-contained synthetic CSV file
        sample_csv = self.tmp_dir / "sample_cmdb_ci.csv"
        sample_csv.write_text(
            "name,sys_class_name,operational_status,support_group\n"
            "Office365,Business Service,Operational,Team Collab\n"
            "Office-M365,Application Software,Operational,Team Collab\n",
            encoding="utf-8",
        )
        out_csv = self.tmp_dir / "out_csv"
        rc_csv = cli_main(
            ["--source", "csv", "--input", str(sample_csv), "--out-dir", str(out_csv), "--quiet"]
        )
        self.assertEqual(rc_csv, 0)
        self.assertTrue((out_csv / "duplicate_cis.csv").exists())
        self.assertTrue((out_csv / "audit_cmdb.html").exists())

    def test_6_lbs_parent_bs_inference_and_remediation(self) -> None:
        old_date = "2023-01-10 08:00:00"
        m = self.mock
        # Business services
        m.cis["bs_inf_a"] = m._ci("bs_inf_a", "ERP Alpha - Prod", "Business Service", "cmdb_ci_service", "1", "Operational", "Team ERP", old_date, old_date)
        m.cis["bs_inf_b"] = m._ci("bs_inf_b", "ERP Beta - Prod", "Business Service", "cmdb_ci_service", "1", "Operational", "Team ERP", old_date, old_date)
        m.cis["bs_billing"] = m._ci("bs_billing", "Billing - Prod", "Business Service", "cmdb_ci_service", "1", "Operational", "Team ERP", old_date, old_date)
        m.cis["bs_hr"] = m._ci("bs_hr", "HR - Prod", "Business Service", "cmdb_ci_service", "1", "Operational", "Team ERP", old_date, old_date)

        # Case 1: Chained LB (lbs_chain_top -> lbp_top -> lbs_chain_mid -> lbp_mid -> cld_chain -> bs_inf_a)
        m.cis["lbs_chain_top"] = m._ci("lbs_chain_top", "LBS-CHAIN-TOP", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["lbp_top"] = m._ci("lbp_top", "LBP-TOP", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["lbs_chain_mid"] = m._ci("lbs_chain_mid", "LBS-CHAIN-MID", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["lbp_mid"] = m._ci("lbp_mid", "LBP-MID", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["cld_chain"] = m._ci("cld_chain", "CLD-CHAIN-01", "Cloud Resource", "cmdb_ci_cmp_resource", "1", "Operational", "Team Cloud", old_date, old_date)
        m.rels["r_ch_1"] = m._rel("r_ch_1", "lbs_chain_top", "lbp_top", "rt_dep")
        m.rels["r_ch_2"] = m._rel("r_ch_2", "lbp_top", "lbs_chain_mid", "rt_dep")
        m.rels["r_ch_3"] = m._rel("r_ch_3", "lbs_chain_mid", "lbp_mid", "rt_dep")
        m.rels["r_ch_4"] = m._rel("r_ch_4", "lbp_mid", "cld_chain", "rt_dep")
        m.rels["r_ch_5"] = m._rel("r_ch_5", "bs_inf_a", "cld_chain", "rt_dep")

        # Case 2: Strict majority (2/3 bs_inf_a vs 1/3 bs_inf_b) + reversed link + retired server ignored
        m.cis["lbs_maj"] = m._ci("lbs_maj", "LBS-MAJ-01", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["lbp_maj"] = m._ci("lbp_maj", "LBP-MAJ-01", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["s_maj_1"] = m._ci("s_maj_1", "srv-maj-1", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date)
        m.cis["s_maj_2"] = m._ci("s_maj_2", "srv-maj-2", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date)
        m.cis["s_maj_3"] = m._ci("s_maj_3", "srv-maj-3", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date)
        m.cis["s_maj_ret"] = m._ci("s_maj_ret", "srv-maj-ret", "Linux Server", "cmdb_ci_linux_server", "6", "Retired", "Team Infra", old_date, old_date)
        m.rels["r_mj_1"] = m._rel("r_mj_1", "lbs_maj", "lbp_maj", "rt_dep")
        m.rels["r_mj_2"] = m._rel("r_mj_2", "lbp_maj", "s_maj_1", "rt_dep")
        m.rels["r_mj_3"] = m._rel("r_mj_3", "lbp_maj", "s_maj_2", "rt_dep")
        m.rels["r_mj_4"] = m._rel("r_mj_4", "lbp_maj", "s_maj_3", "rt_dep")
        m.rels["r_mj_5"] = m._rel("r_mj_5", "lbp_maj", "s_maj_ret", "rt_dep")
        m.rels["r_mj_6"] = m._rel("r_mj_6", "bs_inf_a", "s_maj_1", "rt_dep")
        # Reversed direction Server -> BS must still be tolerated without double counting
        m.rels["r_mj_7"] = m._rel("r_mj_7", "s_maj_2", "bs_inf_a", "rt_dep")
        m.rels["r_mj_8"] = m._rel("r_mj_8", "bs_inf_b", "s_maj_3", "rt_dep")
        m.rels["r_mj_9"] = m._rel("r_mj_9", "bs_inf_b", "s_maj_ret", "rt_dep")

        # Case 3: Exact tie (1/2 bs_billing vs 1/2 bs_hr), name similarity ranks bs_billing first but no auto-select
        m.cis["lbs_tie"] = m._ci("lbs_tie", "LBS-Billing-Prod", "Load Balancer Service", "cmdb_ci_lb_service", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["lbp_tie"] = m._ci("lbp_tie", "LBP-TIE-01", "Load Balancer Pool", "cmdb_ci_lb_pool", "1", "Operational", "Team Net", old_date, old_date, load_balancer=("SW-STACK-01", "net_stack"))
        m.cis["s_tie_1"] = m._ci("s_tie_1", "srv-tie-1", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date)
        m.cis["s_tie_2"] = m._ci("s_tie_2", "srv-tie-2", "Linux Server", "cmdb_ci_linux_server", "1", "Operational", "Team Infra", old_date, old_date)
        m.rels["r_ti_1"] = m._rel("r_ti_1", "lbs_tie", "lbp_tie", "rt_dep")
        m.rels["r_ti_2"] = m._rel("r_ti_2", "lbp_tie", "s_tie_1", "rt_dep")
        m.rels["r_ti_3"] = m._rel("r_ti_3", "lbp_tie", "s_tie_2", "rt_dep")
        m.rels["r_ti_4"] = m._rel("r_ti_4", "bs_billing", "s_tie_1", "rt_dep")
        m.rels["r_ti_5"] = m._rel("r_ti_5", "bs_hr", "s_tie_2", "rt_dep")

        collected = collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"relations"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
            logger=ProgressLogger(quiet=True),
        )
        rel_res = run_relations_audit(
            collected["cis_by_id"], collected["relationships"], self.rel_model, ancestors_map=collected["ancestors_map"]
        )
        by_ci_rule = {(f["ci_sys_id"], f["rule_id"]): f for f in rel_res["lifecycle_findings"]}

        # Verify chained LB inference
        f_chain = by_ci_rule[("lbs_chain_top", "STR-LBS-NO-PARENT")]
        self.assertEqual(f_chain["suggested_target_sys_id"], "bs_inf_a")
        self.assertEqual(len(f_chain["suggested_parent_candidates"]), 1)
        self.assertTrue(f_chain["suggested_parent_candidates"][0]["is_clear_winner"])
        self.assertEqual(f_chain["suggested_parent_candidates"][0]["resource_count"], 1)
        self.assertEqual(f_chain["suggested_parent_candidates"][0]["total_resources"], 1)

        # Verify strict majority + retired ignored + reversed BS link
        f_maj = by_ci_rule[("lbs_maj", "STR-LBS-NO-PARENT")]
        self.assertEqual(f_maj["suggested_target_sys_id"], "bs_inf_a")
        self.assertEqual(
            [(c["sys_id"], c["resource_count"], c["total_resources"]) for c in f_maj["suggested_parent_candidates"]],
            [("bs_inf_a", 2, 3), ("bs_inf_b", 1, 3)],
        )
        self.assertTrue(f_maj["suggested_parent_candidates"][0]["is_clear_winner"])

        # Verify exact tie ranks bs_billing first by name similarity without auto-selecting
        f_tie = by_ci_rule[("lbs_tie", "STR-LBS-NO-PARENT")]
        self.assertEqual(f_tie["suggested_target_sys_id"], "")
        self.assertEqual([c["sys_id"] for c in f_tie["suggested_parent_candidates"]], ["bs_billing", "bs_hr"])
        self.assertFalse(f_tie["suggested_parent_candidates"][0]["is_clear_winner"])

        # Verify remediation preview, 1-click auto-apply, rollback, override, and tie manual prompt
        service = UnifiedRemediationService(
            client=self.client,
            all_cis_by_id=collected["cis_by_id"],
            relations_model=self.rel_model,
            relations_result=rel_res,
            duplicates_kb=self.dup_kb,
            rel_types_map=collected["rel_types"],
            dry_run=False,
            audit_log_path=self.tmp_dir / "lbs_rem_log.jsonl",
        )
        server = LocalUnifiedAuditServer(
            service=service,
            html_builder=lambda live: "<html></html>",
            port=0,
        )
        server.start_in_background()
        try:
            base = server.url.rstrip("/")

            def _post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
                r = urllib.request.Request(
                    f"{base}{path}",
                    data=json.dumps(payload).encode("utf-8"),
                    method="POST",
                    headers={"Content-Type": "application/json", "X-CSRF-Token": server.csrf_token},
                )
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            # Preview majority winner: ready without target_ci_sys_id + runner-up warning
            prev_maj = _post("/api/preview", {"module": "relations", "finding_id": f_maj["finding_id"]})
            self.assertFalse(prev_maj["blocked"])
            self.assertFalse(prev_maj["needs_input"])
            self.assertEqual(prev_maj["operations"][0]["payload"]["parent"], "bs_inf_a")
            self.assertEqual(prev_maj["operations"][0]["payload"]["child"], "lbs_maj")
            self.assertTrue(any("ERP Beta - Prod" in w for w in prev_maj["warnings"]))

            # Two STR-LBS-NO-PARENT findings sharing the exact same inferred BS match bulk common-suggestion criteria
            prev_chain = _post("/api/preview", {"module": "relations", "finding_id": f_chain["finding_id"]})
            self.assertFalse(prev_chain["blocked"])
            self.assertFalse(prev_chain["needs_input"])
            self.assertEqual(prev_chain["suggested_target_id"], "bs_inf_a")
            self.assertEqual(prev_maj["suggested_target_id"], "bs_inf_a")

            # Execute 1-click remediation (no target_ci_sys_id) then roll back
            rem_maj = _post("/api/remediate", {"module": "relations", "finding_id": f_maj["finding_id"]})
            self.assertTrue(rem_maj["ok"])
            created_rel_id = rem_maj["operations"][0]["created_sys_id"]
            self.assertIn(created_rel_id, m.rels)
            self.assertEqual(m.rels[created_rel_id]["parent"]["value"], "bs_inf_a")
            self.assertEqual(m.rels[created_rel_id]["child"]["value"], "lbs_maj")
            rb_maj = _post("/api/rollback", {"remediation_id": rem_maj["remediation_id"]})
            self.assertTrue(rb_maj["ok"])
            self.assertNotIn(created_rel_id, m.rels)

            # Explicit override works
            prev_ovr = _post(
                "/api/preview",
                {"module": "relations", "finding_id": f_maj["finding_id"], "target_ci_sys_id": "bs_inf_b"},
            )
            self.assertFalse(prev_ovr["blocked"])
            self.assertEqual(prev_ovr["operations"][0]["payload"]["parent"], "bs_inf_b")

            # Exact tie stays needs_input with both candidates and a tie warning
            prev_tie = _post("/api/preview", {"module": "relations", "finding_id": f_tie["finding_id"]})
            self.assertTrue(prev_tie["needs_input"])
            self.assertEqual(prev_tie["operations"], [])
            self.assertEqual([c["sys_id"] for c in prev_tie["suggested_candidates"]], ["bs_billing", "bs_hr"])
            self.assertTrue(any("Tie between 2 Business Services" in w for w in prev_tie["warnings"]))
        finally:
            server.shutdown()

    def test_7_all_relations_lifecycle_rules_coverage(self) -> None:
        """Verify every single rule ID in RULE_DESCRIPTIONS can be triggered accurately."""
        from cmdb_checker_pkg.relations_engine import RULE_DESCRIPTIONS

        def _ci(sid: str, name: str, raw_cls: str, cls_lbl: str, lcls: str, retired: bool = False, lb_id: str = "", sg: str = "Team OK") -> dict[str, Any]:
            return {
                "sys_id": sid,
                "name": name,
                "raw_class_name": raw_cls,
                "sys_class_name": cls_lbl,
                "logical_class": lcls,
                "logical_label": cls_lbl,
                "operational_status": "Retired" if retired else "Operational",
                "operational_status_raw": "6" if retired else "1",
                "is_retired": retired,
                "support_group": sg,
                "load_balancer_sys_id": lb_id,
                "load_balancer_name": lb_id,
                "snow_url": "",
            }

        def _rel(rid: str, pid: str, cid: str, rtype: str) -> dict[str, Any]:
            return {"sys_id": rid, "parent_id": pid, "child_id": cid, "type": rtype, "rel_snow_url": ""}

        cis: dict[str, dict[str, Any]] = {
            # Business Applications & Services
            "ba_act": _ci("ba_act", "BA-ACT", "cmdb_ci_business_app", "Business Application", "business_app"),
            "ba_ret": _ci("ba_ret", "BA-RET", "cmdb_ci_business_app", "Business Application", "business_app", retired=True),
            "bs_all_ba_ret": _ci("bs_all_ba_ret", "BS-ALL-BA-RET", "cmdb_ci_service", "Business Service", "business_service"),
            "bs_mix_ba_ret": _ci("bs_mix_ba_ret", "BS-MIX-BA-RET", "cmdb_ci_service", "Business Service", "business_service"),
            "bs_all_srv_ret": _ci("bs_all_srv_ret", "BS-ALL-SRV-RET", "cmdb_ci_service", "Business Service", "business_service"),
            "bs_all_srv_ret_lb": _ci("bs_all_srv_ret_lb", "BS-ALL-SRV-RET-LB", "cmdb_ci_service", "Business Service", "business_service"),
            "bs_act": _ci("bs_act", "BS-ACT", "cmdb_ci_service", "Business Service", "business_service"),
            "bs_ret": _ci("bs_ret", "BS-RET", "cmdb_ci_service", "Business Service", "business_service", retired=True),
            # Servers & Cloud
            "srv_ret": _ci("srv_ret", "SRV-RET", "cmdb_ci_server", "Server", "server", retired=True),
            "srv_act": _ci("srv_act", "SRV-ACT", "cmdb_ci_server", "Server", "server"),
            "srv_all_bs_ret": _ci("srv_all_bs_ret", "SRV-ALL-BS-RET", "cmdb_ci_server", "Server", "server"),
            "srv_mix_bs_ret": _ci("srv_mix_bs_ret", "SRV-MIX-BS-RET", "cmdb_ci_server", "Server", "server"),
            "srv_mix_lbp_ret": _ci("srv_mix_lbp_ret", "SRV-MIX-LBP-RET", "cmdb_ci_server", "Server", "server"),
            # Databases
            "db_all_ret": _ci("db_all_ret", "DB-ALL-RET", "cmdb_ci_database", "Database", "database"),
            "db_mix_ret": _ci("db_mix_ret", "DB-MIX-RET", "cmdb_ci_database", "Database", "database"),
            # Data Interfaces
            "di_no_ba": _ci("di_no_ba", "DI-NO-BA", "u_cmdb_ci_data_interface", "Data Interface", "data_interface"),
            "di_all_ret": _ci("di_all_ret", "DI-ALL-RET", "u_cmdb_ci_data_interface", "Data Interface", "data_interface"),
            "di_mix_ret": _ci("di_mix_ret", "DI-MIX-RET", "u_cmdb_ci_data_interface", "Data Interface", "data_interface"),
            # Load Balancers
            "lb_net": _ci("lb_net", "LB-NET", "cmdb_ci_netgear", "Network Device", "network_device"),
            "lbs_all_bs_ret": _ci("lbs_all_bs_ret", "LBS-ALL-BS-RET", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", lb_id="lb_net"),
            "lbs_mix_bs_ret": _ci("lbs_mix_bs_ret", "LBS-MIX-BS-RET", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", lb_id="lb_net"),
            "lbs_all_pool_ret": _ci("lbs_all_pool_ret", "LBS-ALL-POOL-RET", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", lb_id="lb_net"),
            "lbs_mix_pool_ret": _ci("lbs_mix_pool_ret", "LBS-MIX-POOL-RET", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", lb_id="lb_net"),
            "lbs_ret": _ci("lbs_ret", "LBS-RET", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", retired=True, lb_id="lb_net"),
            "lbs_act": _ci("lbs_act", "LBS-ACT", "cmdb_ci_lb_service", "Load Balancer Service", "lb_service", lb_id="lb_net"),
            "lbp_act": _ci("lbp_act", "LBP-ACT", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", lb_id="lb_net"),
            "lbp_ret": _ci("lbp_ret", "LBP-RET", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", retired=True, lb_id="lb_net"),
            "lbp_all_lbs_ret": _ci("lbp_all_lbs_ret", "LBP-ALL-LBS-RET", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", lb_id="lb_net"),
            "lbp_mix_lbs_ret": _ci("lbp_mix_lbs_ret", "LBP-MIX-LBS-RET", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", lb_id="lb_net"),
            "lbp_all_inf_ret": _ci("lbp_all_inf_ret", "LBP-ALL-INF-RET", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", lb_id="lb_net"),
            "lbp_mix_inf_ret": _ci("lbp_mix_inf_ret", "LBP-MIX-INF-RET", "cmdb_ci_lb_pool", "Load Balancer Pool", "lb_pool", lb_id="lb_net"),
            # Out-of-scope CI
            "oos_ci": _ci("oos_ci", "OOS-1", "u_custom_other", "Other", ""),
        }
        cis["lb_net"]["device_type"] = "Load balancer"
        cis["lb_net"]["device_type_value"] = "Load balancer"

        rels = [
            _rel("r1", "ba_ret", "bs_all_ba_ret", "Instantiates::Instance of"),
            _rel("r2", "ba_ret", "bs_mix_ba_ret", "Instantiates::Instance of"),
            _rel("r3", "ba_act", "bs_mix_ba_ret", "Instantiates::Instance of"),
            _rel("r4", "bs_all_srv_ret", "srv_ret", "Depends on::Used by"),
            _rel("r5", "bs_all_srv_ret_lb", "srv_ret", "Depends on::Used by"),
            _rel("r6", "bs_all_srv_ret_lb", "lbs_all_pool_ret", "Depends on::Used by"),
            _rel("r7", "bs_ret", "srv_all_bs_ret", "Depends on::Used by"),
            _rel("r8", "bs_ret", "srv_mix_bs_ret", "Depends on::Used by"),
            _rel("r9", "bs_act", "srv_mix_bs_ret", "Depends on::Used by"),
            _rel("r10", "lbp_ret", "srv_mix_lbp_ret", "Depends on::Used by"),
            _rel("r11", "lbp_act", "srv_mix_lbp_ret", "Depends on::Used by"),
            _rel("r12", "db_all_ret", "srv_ret", "Hosted on::Hosts"),
            _rel("r13", "db_mix_ret", "srv_ret", "Hosted on::Hosts"),
            _rel("r14", "db_mix_ret", "srv_act", "Hosted on::Hosts"),
            _rel("r15", "ba_ret", "di_all_ret", "Receives data from::Sends data to"),
            _rel("r16", "ba_ret", "di_mix_ret", "Receives data from::Sends data to"),
            _rel("r17", "ba_act", "di_mix_ret", "Receives data from::Sends data to"),
            _rel("r18", "bs_ret", "lbs_all_bs_ret", "Depends on::Used by"),
            _rel("r19", "bs_ret", "lbs_mix_bs_ret", "Depends on::Used by"),
            _rel("r20", "bs_act", "lbs_mix_bs_ret", "Depends on::Used by"),
            _rel("r21", "lbs_all_pool_ret", "lbp_ret", "Depends on::Used by"),
            _rel("r22", "lbs_mix_pool_ret", "lbp_ret", "Depends on::Used by"),
            _rel("r23", "lbs_mix_pool_ret", "lbp_act", "Depends on::Used by"),
            _rel("r24", "lbs_ret", "lbp_all_lbs_ret", "Depends on::Used by"),
            _rel("r25", "lbs_ret", "lbp_mix_lbs_ret", "Depends on::Used by"),
            _rel("r26", "lbs_act", "lbp_mix_lbs_ret", "Depends on::Used by"),
            _rel("r27", "lbp_all_inf_ret", "srv_ret", "Depends on::Used by"),
            _rel("r28", "lbp_mix_inf_ret", "srv_ret", "Depends on::Used by"),
            _rel("r29", "lbp_mix_inf_ret", "srv_act", "Depends on::Used by"),
            # REL-WRONG-TYPE-AND-DIR: Server -> BS with Hosted on::Hosts (reversed dir + wrong type)
            _rel("r30", "srv_act", "bs_act", "Hosted on::Hosts"),
            # REL-OUT-OF-SCOPE
            _rel("r31", "bs_act", "oos_ci", "Depends on::Used by"),
        ]

        res = run_relations_audit(
            cis,
            rels,
            self.rel_model,
            include_out_of_scope_relations=True,
        )
        lc_rules = {f["rule_id"] for f in res["lifecycle_findings"]}
        rl_rules = {f["rule_id"] for f in res["relation_findings"]}
        expected_lc = {
            "LC-BS-ALL-BA-RET", "LC-BS-MIXED-BA-RET", "LC-BS-ALL-SRV-RET",
            "LC-INFRA-ALL-BS-RET", "LC-INFRA-MIXED-BS-RET", "LC-INFRA-MIXED-LBP-RET",
            "LC-DB-ALL-SRV-RET", "LC-DB-MIXED-SRV-RET",
            "LC-DI-ALL-BA-RET", "LC-DI-MIXED-BA-RET", "STR-DI-NO-BA",
            "LC-LBS-ALL-BS-RET", "LC-LBS-MIXED-BS-RET", "LC-LBS-ALL-POOL-RET", "LC-LBS-MIXED-POOL-RET",
            "LC-LBP-ALL-LBS-RET", "LC-LBP-MIXED-LBS-RET", "LC-LBP-ALL-INFRA-RET", "LC-LBP-MIXED-INFRA-RET",
        }
        expected_rl = {"REL-WRONG-TYPE-AND-DIR", "REL-OUT-OF-SCOPE"}
        self.assertTrue(expected_lc.issubset(lc_rules), f"Missing LC rules: {expected_lc - lc_rules}")
        self.assertTrue(expected_rl.issubset(rl_rules), f"Missing RL rules: {expected_rl - rl_rules}")

        # Verify LC-BS-ALL-SRV-RET is Critical without active LB/Cloud and High with active LB Service
        bs_srv_findings = {f["ci_sys_id"]: f["severity"] for f in res["lifecycle_findings"] if f["rule_id"] == "LC-BS-ALL-SRV-RET"}
        self.assertEqual(bs_srv_findings["bs_all_srv_ret"], "Critical")
        self.assertEqual(bs_srv_findings["bs_all_srv_ret_lb"], "High")

        # Verify every rule ID declared in RULE_DESCRIPTIONS is covered by the test suite
        covered_in_file = set(re.findall(r'"((?:LC|REL|FLD|STR)-[A-Z0-9-]+)"', Path(__file__).read_text(encoding="utf-8")))
        missing_global = set(RULE_DESCRIPTIONS.keys()) - covered_in_file
        self.assertEqual(missing_global, set(), f"Rules missing from test_cmdb_checker.py: {sorted(missing_global)}")

    def test_8_dashboard_assets_and_js_functional(self) -> None:
        """Verify split dashboard assets, modern <dialog>/a11y/perf hooks, and Node VM JS behavior."""
        import shutil
        import subprocess

        pkg_dir = Path(__file__).resolve().parent / "cmdb_checker_pkg" / "assets"
        for name in ("dashboard.html", "dashboard.css", "dashboard.js"):
            self.assertTrue((pkg_dir / name).exists(), f"Missing asset: {name}")

        html_out = build_unified_html_dashboard(
            fqdn="mock.service-now.com",
            source_label="Test",
            enabled_checks={"relations"},
            collected_meta={"total_cis": 0, "active_cis": 0, "retired_cis": 0, "rel_meta": {"kept_relations": 0}},
            correlations={"health_score": {"global_score": 100, "grade": "A", "axes": {}}, "badges_by_ci": {}, "multi_anomaly_cis": [], "support_group_rollup": []},
            relations_result={"model_meta": {}, "lifecycle_stats": {}, "rel_stats": {}, "lifecycle_findings": [], "relation_findings": []},
            live_cfg=None,
        )
        for token in (
            '<meta name="color-scheme" content="light dark">',
            '<dialog class="modal-dialog" id="rem-modal" closedby="any"',
            'id="reaudit-modal" closedby="none"',
            'id="journal-modal" closedby="any"',
            "overscroll-behavior: contain;",
            ":focus-visible",
            "prefers-reduced-motion",
            "light-dark(",
            'role="tablist"',
            "const DATA_GZ_B64 =",
            "async function decodeGzipBase64Json(",
            "function serializeFilterStateToHash(",
            "function toggleColorScheme(",
            "function setupEventDelegation(",
            'data-action="toggle-theme"',
            "function debounce(",
            "function buildSearchIndexes(",
            "dirtyTabs",
        ):
            self.assertIn(token, html_out, f"Missing modern UI/perf token: {token}")
        self.assertNotIn("modal-backdrop", html_out)
        self.assertNotIn("__STYLE_CSS__", html_out)
        self.assertNotIn("__APP_JS__", html_out)
        self.assertNotIn("__DATA_GZ_B64__", html_out)

        # Zero inline event handler attributes (CSP-ready event delegation)
        inline_pat = re.compile(r'\bon(?:click|change|input|keydown|keyup|submit|mouseover|mouseout)\s*=\s*"')
        for asset_name in ("dashboard.html", "dashboard.js"):
            asset_txt = (pkg_dir / asset_name).read_text(encoding="utf-8")
            self.assertEqual(inline_pat.findall(asset_txt), [], f"Inline event handler found in {asset_name}")
        self.assertIsNone(re.search(r"\.onclick\s*=", (pkg_dir / "dashboard.js").read_text(encoding="utf-8")))

        # Zero Python functions >= 300 lines across cmdb_checker_pkg/
        for py_file in sorted((Path(__file__).resolve().parent / "cmdb_checker_pkg").glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    span = node.end_lineno - node.lineno + 1
                    self.assertLess(span, 300, f"{py_file.name}:{node.name} is {span} lines (>= 300)")

        sample_obj = {"meta": {"source_label": "Réseau & Ops", "total_cis": 42}, "items": [1, 2, 3]}
        sample_gz_b64 = compress_json_for_html(sample_obj)

        node_bin = shutil.which("node")
        if not node_bin:
            return

        js_path = pkg_dir / "dashboard.js"
        chk = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True, check=False)
        self.assertEqual(chk.returncode, 0, f"node --check failed: {chk.stderr}")

        vm_script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const src = fs.readFileSync(process.argv[1], 'utf8');
const sampleGzB64 = process.argv[2];
const expectedSample = JSON.parse(process.argv[3]);

function slice(startMarker, endMarker) {
  const s = src.indexOf(startMarker);
  const e = src.indexOf(endMarker, s);
  assert(s !== -1 && e !== -1 && e > s, `Markers not found: ${startMarker} -> ${endMarker}`);
  return src.slice(s, e);
}

// 1. debounce coalesces rapid calls and supports cancel()
{
  let timers = new Map();
  let seq = 0;
  let calls = [];
  const ctx = {
    setTimeout: (fn) => { const id = ++seq; timers.set(id, () => { timers.delete(id); fn(); }); return id; },
    clearTimeout: (id) => { timers.delete(id); },
  };
  vm.runInNewContext(slice('function debounce(', 'const debouncedSearch ='), ctx);
  const d = ctx.debounce((v) => calls.push(v), 150);
  d('a'); d('ab'); d('abc');
  assert.strictEqual(timers.size, 1);
  [...timers.values()][0]();
  assert.deepStrictEqual(calls, ['abc']);
  d('cancelled');
  d.cancel();
  assert.strictEqual(timers.size, 0);
}

// 2. buildSearchIndexes populates _hay
{
  const DATA = {
    multi_anomalies: [{ ci_name: 'ERP-01', ci_sys_id: 'id1', support_group: 'TeamA', combined_recommendation: 'Fix', axes_impacted: 'Rel' }],
    relations: {
      lifecycle_findings: [{ finding_id: 'LC-1', rule_id: 'STR-1', ci_name: 'Srv1', support_group: 'TeamB', detail: 'Det', related_retired_names: '' }],
      relation_findings: [{ finding_id: 'REL-1', rule_id: 'REL-DUP', parent_name: 'P', child_name: 'C', actual_type: 'Dep', detail: 'D' }],
    },
    duplicates: { enriched_groups: [{ group_id: 'G1', canonical_app: 'App', rationale: 'R', members: [{ name: 'M1', support_group: 'SG' }] }] },
    unused: { rows: [{ name: 'U1', sys_id: 'u1', sys_class_name: 'Server', support_group: 'SG', cluster_id: 'ISL-1', rationale: 'Old' }] },
  };
  const ctx = { DATA };
  vm.runInNewContext(slice('function buildSearchIndexes(', 'function openDialog('), ctx);
  ctx.buildSearchIndexes();
  assert(DATA.multi_anomalies[0]._hay.includes('erp-01'));
  assert(DATA.relations.lifecycle_findings[0]._hay.includes('lc-1'));
  assert(DATA.relations.relation_findings[0]._hay.includes('rel-dup'));
  assert(DATA.duplicates.enriched_groups[0]._hay.includes('m1'));
  assert(DATA.unused.rows[0]._hay.includes('isl-1'));
}

// 3. sortRows sorts numerically and pushes empties to the bottom regardless of direction
{
  const ctx = {
    state: { sort: { ov: { key: 'score', dir: 'desc' } } },
    SORT_ACCESSORS: { ov: { score: (r) => r.s } },
  };
  vm.runInNewContext(slice('function _isEmptySortVal(', 'function sortThAttrs('), ctx);
  const out = ctx.sortRows('ov', [{ id: 'empty', s: null }, { id: 'low', s: 10 }, { id: 'high', s: 90 }]);
  assert.deepStrictEqual(out.map((x) => x.id), ['high', 'low', 'empty']);
  ctx.state.sort.ov.dir = 'asc';
  const outAsc = ctx.sortRows('ov', [{ id: 'empty', s: '' }, { id: 'high', s: 90 }, { id: 'low', s: 10 }]);
  assert.deepStrictEqual(outAsc.map((x) => x.id), ['low', 'high', 'empty']);
}

// 4. ciPickerMatches supports accent-insensitive multi-token search
{
  const ctx = { state: { ciPickers: { p1: { query: 'reseau lyon', items: [{ name: 'Réseau DC Lyon' }, { name: 'Serveur Paris' }] } } } };
  vm.runInNewContext(slice('function normSearch(', 'function ciPickerOptions('), ctx);
  assert.deepStrictEqual(ctx.ciPickerMatches('p1').map((x) => x.name), ['Réseau DC Lyon']);
}

// 5. filterWithFacets counts disjunctively and deduplicates multi-value arrays
{
  const mkRef = () => ({ rowEl: { classList: { toggle() {} } }, countEl: { textContent: '' } });
  const ctx = {
    msRegistry: {
      cat: { countRefs: new Map([['A', mkRef()], ['B', mkRef()]]) },
      sg: { countRefs: new Map([['T1', mkRef()], ['T2', mkRef()]]) },
    },
  };
  vm.runInNewContext(slice('function updateMultiSelectCounts(', 'function _syncMultiSelectCheckboxes('), ctx);
  const items = [{ cat: 'A', sgs: ['T1', 'T1'] }, { cat: 'B', sgs: ['T1', 'T2'] }, { cat: 'A', sgs: ['T2'] }];
  const res = ctx.filterWithFacets(
    items,
    null,
    [
      { id: 'cat', getValues: (x) => x.cat, selected: new Set(['A']) },
      { id: 'sg', getValues: (x) => x.sgs, selected: new Set() },
    ],
    true
  );
  assert.strictEqual(res.length, 2);
  assert.strictEqual(ctx.msRegistry.cat.countRefs.get('A').countEl.textContent, '2');
  assert.strictEqual(ctx.msRegistry.cat.countRefs.get('B').countEl.textContent, '1');
  assert.strictEqual(ctx.msRegistry.sg.countRefs.get('T1').countEl.textContent, '1');
  assert.strictEqual(ctx.msRegistry.sg.countRefs.get('T2').countEl.textContent, '1');
}

// 6. bulkSuggestedCandidates detects unanimous common winner vs mixed vs tie
{
  const ctx = {
    LIVE: { candidates: { relations: { business_service: [{ sys_id: 'bs1', name: 'BS 1', label: 'BS' }, { sys_id: 'bs2', name: 'BS 2', label: 'BS' }] } } },
  };
  vm.runInNewContext(slice('function bulkSuggestedCandidates(', 'function bulkSharedControlsHtml('), ctx);
  const same = ctx.bulkSuggestedCandidates([
    { suggested_target_id: 'bs1', suggested_candidates: [{ sys_id: 'bs1', name: 'BS 1', label: 'BS' }] },
    { suggested_target_id: 'bs1', suggested_candidates: [{ sys_id: 'bs1', name: 'BS 1', label: 'BS' }, { sys_id: 'bs2', name: 'BS 2', label: 'BS' }] },
  ]);
  assert.strictEqual(same.commonWinnerId, 'bs1');
  assert.strictEqual(same.ranked[0].winnerRows, 2);
  const mixed = ctx.bulkSuggestedCandidates([
    { suggested_target_id: 'bs1', suggested_candidates: [{ sys_id: 'bs1', name: 'BS 1', label: 'BS' }] },
    { suggested_target_id: 'bs2', suggested_candidates: [{ sys_id: 'bs2', name: 'BS 2', label: 'BS' }] },
  ]);
  assert.strictEqual(mixed.commonWinnerId, '');
}

// 7. Lazy tab rendering via dirtyTabs / switchTab
{
  const rendered = [];
  const tabs = [{ dataset: { tab: 'overview' }, classList: { toggle() {} }, setAttribute() {} }, { dataset: { tab: 'relations' }, classList: { toggle() {} }, setAttribute() {} }];
  const panels = [{ id: 'tab-overview', classList: { toggle() {} } }, { id: 'tab-relations', classList: { toggle() {} } }];
  const ctx = {
    state: { activeTab: 'overview', dirtyTabs: new Set(['overview', 'relations']) },
    document: { querySelectorAll: (sel) => (sel === '.nav-tab' ? tabs : panels) },
    renderOverview: () => rendered.push('overview'),
    renderRelationsTab: () => rendered.push('relations'),
    renderDuplicatesTab: () => rendered.push('duplicates'),
    renderUnusedTab: () => rendered.push('unused'),
    updateSortHeaders: () => {},
  };
  vm.runInNewContext(slice('function switchTab(', 'function switchRelSubtab('), ctx);
  ctx.renderTab('overview');
  assert.deepStrictEqual(rendered, ['overview']);
  assert.strictEqual(ctx.state.dirtyTabs.has('relations'), true);
  ctx.switchTab('relations');
  assert.deepStrictEqual(rendered, ['overview', 'relations']);
  assert.strictEqual(ctx.state.dirtyTabs.has('relations'), false);
  ctx.switchTab('relations');
  assert.deepStrictEqual(rendered, ['overview', 'relations']);
}

// 8. URL hash filter state round-trip preserves commas and accents
{
  const ctx = { URLSearchParams };
  vm.runInNewContext(slice('const HASH_SEARCH_IDS =', 'function syncUrlHash('), ctx);
  const hash = ctx.serializeFilterStateToHash(
    { activeTab: 'relations', relSubtab: 'rel', unusedSubtab: 'all' },
    { lc: 'erp réseau' },
    { lc_multi: true, un_caution: false },
    { 'lc-sg': { selected: new Set(['Team A, Ops — Réseau', 'DB']) } }
  );
  const parsed = ctx.parseFilterStateFromHash('#' + hash);
  assert.strictEqual(parsed.tab, 'relations');
  assert.strictEqual(parsed.relSub, 'rel');
  assert.strictEqual(parsed.unSub, 'all');
  assert.strictEqual(parsed.searches.lc, 'erp réseau');
  assert.strictEqual(parsed.checks.lc_multi, true);
  assert.strictEqual(parsed.checks.un_caution, false);
  assert.deepStrictEqual(parsed.multi['lc-sg'], ['DB', 'Team A, Ops — Réseau']);
}

// 9. decodeGzipBase64Json decompresses real Python gzip+base64 payload
(async () => {
  const ctx = { atob, Uint8Array, Blob, DecompressionStream, Response, JSON };
  vm.runInNewContext(slice('async function decodeGzipBase64Json(', 'async function bootstrapDashboard('), ctx);
  const decoded = await ctx.decodeGzipBase64Json(sampleGzB64);
  assert.deepStrictEqual(decoded, expectedSample);
  console.log('DASHBOARD_VM_SUITE_OK');
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        run_vm = subprocess.run(
            [node_bin, "-e", vm_script, str(js_path), sample_gz_b64, json.dumps(sample_obj, ensure_ascii=False)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run_vm.returncode, 0, f"Node VM tests failed:\n{run_vm.stdout}\n{run_vm.stderr}")
        self.assertIn("DASHBOARD_VM_SUITE_OK", run_vm.stdout)

    def test_9_browser_e2e_dashboard(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node binary not available")

        chrome_candidates = [
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        ]
        browser_bin = next((str(p) for p in chrome_candidates if p.exists()), None)
        if not browser_bin:
            for name in ("google-chrome", "chromium", "chromium-browser", "msedge"):
                found = shutil.which(name)
                if found:
                    browser_bin = found
                    break
        if not browser_bin:
            self.skipTest("Chrome/Edge binary not available")

        collected = collect_unified_servicenow_data(
            client=self.client,
            enabled_checks={"relations", "duplicates", "unused"},
            relations_model=self.rel_model,
            duplicates_kb=self.dup_kb,
            unused_config=self.unused_cfg,
        )
        rel_res = run_relations_audit(
            collected["cis_by_id"],
            collected["relationships"],
            self.rel_model,
            ancestors_map=collected["ancestors_map"],
            fqdn="mock.service-now.com",
        )
        from cmdb_checker_pkg.duplicates_engine import extract_duplicate_rows_from_unified
        from cmdb_checker_pkg.unused_engine import run_unused_audit

        dup_rows, dup_meta = extract_duplicate_rows_from_unified(collected["cis_by_id"], self.dup_kb)
        dup_res = run_duplicates_audit(
            dup_rows, dup_meta, self.dup_kb, relationships=collected["relationships"], relations_checked=True
        )
        un_res = run_unused_audit(
            collected["cis_by_id"],
            collected["unused_scope_ids"],
            collected["relationships"],
            collected["ticket_activity"],
            collected["class_hierarchy"],
            self.unused_cfg,
        )
        correlations = compute_cross_audit_correlations(
            collected["cis_by_id"], rel_res, dup_res, un_res, {"relations", "duplicates", "unused"}
        )
        out_dir = self.tmp_dir / "e2e_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        svc = UnifiedRemediationService(
            client=self.client,
            all_cis_by_id=collected["cis_by_id"],
            relations_model=self.rel_model,
            relations_result=rel_res,
            duplicates_result=dup_res,
            unused_result=un_res,
            duplicates_kb=self.dup_kb,
            rel_types_map=collected["rel_types"],
            dry_run=True,
            audit_log_path=out_dir / "remediation_audit_log.jsonl",
        )

        def _html_builder(live_cfg: dict[str, Any]) -> str:
            return build_unified_html_dashboard(
                fqdn="mock.service-now.com",
                source_label="E2E Test",
                enabled_checks={"relations", "duplicates", "unused"},
                collected_meta={
                    "total_cis": len(collected["cis_by_id"]),
                    "active_cis": len(collected["cis_by_id"]),
                    "retired_cis": 0,
                    "rel_meta": {"kept_relations": len(collected["relationships"])},
                },
                correlations=correlations,
                relations_result=rel_res,
                duplicates_result=dup_res,
                unused_result=un_res,
                live_cfg=live_cfg,
            )

        server = LocalUnifiedAuditServer(
            service=svc,
            html_builder=_html_builder,
            refresh_callback=lambda: {"status": "ok"},
            host="127.0.0.1",
            port=0,
        )
        server.start_in_background()
        app_url = server.url

        profile_dir = self.tmp_dir / "chrome_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        proc = subprocess.Popen(
            [
                browser_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--remote-debugging-port=0",
                f"--user-data-dir={profile_dir}",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = profile_dir / "DevToolsActivePort"
            cdp_port = None
            deadline = time.time() + 15.0
            while time.time() < deadline:
                if port_file.exists():
                    lines = port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if lines and lines[0].strip().isdigit():
                        cdp_port = int(lines[0].strip())
                        break
                if proc.poll() is not None:
                    self.fail(f"Headless browser exited early with code {proc.returncode}")
                time.sleep(0.1)
            self.assertIsNotNone(cdp_port, "Timed out waiting for Chrome DevToolsActivePort")

            ws_url = None
            deadline = time.time() + 10.0
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=2) as resp:
                        targets = json.loads(resp.read().decode("utf-8"))
                    page = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
                    if page:
                        ws_url = page["webSocketDebuggerUrl"]
                        break
                except Exception:
                    pass
                time.sleep(0.1)
            self.assertIsNotNone(ws_url, "Timed out waiting for Chrome page CDP target")

            e2e_script = r"""
const assert = require('assert');
const wsUrl = process.argv[1];
const appUrl = process.argv[2];

async function run() {
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener('open', resolve, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  const exceptions = [];
  const consoleErrors = [];

  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolve(msg.result);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      exceptions.push(msg.params.exceptionDetails?.text || JSON.stringify(msg.params));
    } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
      consoleErrors.push(msg.params.args.map((a) => a.value ?? a.description).join(' '));
    }
  });

  function send(method, params = {}) {
    const id = nextId++;
    ws.send(JSON.stringify({ id, method, params }));
    return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
  }

  async function evalJs(expression) {
    const res = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (res.exceptionDetails) {
      throw new Error(`Eval exception: ${res.exceptionDetails.text} (${res.exceptionDetails.exception?.description || ''})`);
    }
    return res.result ? res.result.value : undefined;
  }

  async function waitFor(expr, timeoutMs = 8000) {
    const end = Date.now() + timeoutMs;
    while (Date.now() < end) {
      if (await evalJs(expr)) return;
      await new Promise((r) => setTimeout(r, 80));
    }
    throw new Error(`Timed out waiting for: ${expr}`);
  }

  await send('Page.enable');
  await send('Runtime.enable');
  await send('Page.navigate', { url: appUrl });

  // 1. Wait for async DecompressionStream bootstrap & overview render
  await waitFor("Boolean(DATA) && document.querySelectorAll('#ov-multi-body tr').length > 0");

  // 2. Switch to Relations tab (lazy dirtyTabs render) & verify URL hash update
  await evalJs("document.getElementById('nav-relations').click()");
  await waitFor("document.querySelectorAll('#lc-body tr').length > 0");
  const hashAfterTab = await evalJs("window.location.hash");
  assert(hashAfterTab.includes('tab=relations'), `Expected tab=relations in hash, got: ${hashAfterTab}`);
  const initialLcRows = await evalJs("document.querySelectorAll('#lc-body tr').length");
  assert(initialLcRows > 0, 'Expected lifecycle rows');

  // 3. Open multi-select popover, toggle first severity checkbox, verify hash persistence
  await evalJs("document.getElementById('lc-sev-btn').click()");
  const pickedSev = await evalJs(`(() => {
    const cb = document.querySelector('#lc-sev-list input[type="checkbox"]');
    if (!cb) return null;
    cb.click();
    return cb.value;
  })()`);
  assert(pickedSev, 'Expected a severity option in lc-sev');
  const hashAfterFilter = await evalJs("window.location.hash");
  assert(hashAfterFilter.includes('lc-sev='), `Expected lc-sev= in hash, got: ${hashAfterFilter}`);

  // 4. Reload and assert tab + multi-select filter restored from URL hash
  await send('Page.reload', { ignoreCache: true });
  await waitFor("Boolean(DATA) && state.activeTab === 'relations'");
  const restoredSev = await evalJs("Array.from(getMultiSelectValues('lc-sev'))");
  assert.deepStrictEqual(restoredSev, [pickedSev], `Expected restored severity ${pickedSev}, got ${restoredSev}`);

  // 5. Column sorting toggle on lc:sev
  await evalJs("document.querySelector('th[data-sort=\"lc:sev\"]').click()");
  const sortCls1 = await evalJs("document.querySelector('th[data-sort=\"lc:sev\"]').className");
  assert(sortCls1.includes('sort-desc'), `Expected sort-desc first, got: ${sortCls1}`);
  await evalJs("document.querySelector('th[data-sort=\"lc:sev\"]').click()");
  const sortCls2 = await evalJs("document.querySelector('th[data-sort=\"lc:sev\"]').className");
  assert(sortCls2.includes('sort-asc'), `Expected sort-asc second, got: ${sortCls2}`);

  // 6. Dark mode toggle (2-state comfort override)
  const meta0 = await evalJs("document.querySelector('meta[name=\"color-scheme\"]').content");
  assert.strictEqual(meta0, 'light dark');
  await evalJs("document.getElementById('btn-theme-toggle').click()");
  const meta1 = await evalJs("document.querySelector('meta[name=\"color-scheme\"]').content");
  assert(meta1 === 'dark' || meta1 === 'light', `Expected explicit scheme after toggle, got: ${meta1}`);
  await evalJs("document.getElementById('btn-theme-toggle').click()");
  const meta2 = await evalJs("document.querySelector('meta[name=\"color-scheme\"]').content");
  assert.strictEqual(meta2, 'light dark');

  // 7. Native <dialog> remediation modal open, dry-run preview load, and close
  await evalJs("document.querySelector('#lc-body button[data-action=\"open-rel-modal\"]').click()");
  await waitFor("document.getElementById('rem-modal').open === true");
  await waitFor("document.getElementById('rem-modal-body').textContent.includes('SIMULATION') || document.getElementById('rem-modal-body').textContent.includes('Error')");
  const modalBodyTxt = await evalJs("document.getElementById('rem-modal-body').textContent");
  assert(!modalBodyTxt.includes('Error:'), `Unexpected remediation preview error: ${modalBodyTxt}`);
  await evalJs("document.querySelector('#rem-modal button[data-action=\"close-rem-modal\"]').click()");
  await waitFor("document.getElementById('rem-modal').open === false");

  assert.deepStrictEqual(exceptions, [], `Runtime exceptions: ${exceptions.join(' | ')}`);
  assert.deepStrictEqual(consoleErrors, [], `Console errors: ${consoleErrors.join(' | ')}`);
  ws.close();
  console.log('BROWSER_E2E_OK');
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
            res = subprocess.run(
                [node_bin, "-e", e2e_script, ws_url, app_url],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"Browser E2E failed:\n{res.stdout}\n{res.stderr}")
            self.assertIn("BROWSER_E2E_OK", res.stdout)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            server.shutdown()
            shutil.rmtree(profile_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
