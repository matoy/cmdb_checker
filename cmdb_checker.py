#!/usr/bin/env python3
"""Unified CLI entry point for CMDB Checker."""

from __future__ import annotations

import sys

from cmdb_checker_pkg.cli import main


if __name__ == "__main__":
    sys.exit(main())
