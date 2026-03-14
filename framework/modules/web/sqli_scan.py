"""
RedTeam Framework - Module: web/sqli_scan
SQL Injection scanning using sqlmap.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


class SQLiScanModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "sqli_scan",
            "description": (
                "Automated SQL injection detection and exploitation using sqlmap. "
                "Supports GET/POST, cookies, custom headers, and multiple DBMSes."
            ),
            "author": "RTF Core Team",
            "category": "web",
            "version": "1.0",
            "references": ["https://github.com/sqlmapproject/sqlmap"],
        }

    def _declare_options(self) -> None:
        self._register_option("url", "Target URL", required=True)
        self._register_option("data", "POST data string", required=False, default="")
        self._register_option("cookies", "Cookie string", required=False, default="")
        self._register_option("level", "Sqlmap test level (1-5)", required=False, default=2, type=int)
        self._register_option("risk", "Sqlmap risk level (1-3)", required=False, default=1, type=int)
        self._register_option("dbms", "Force DBMS (mysql, mssql, oracle, postgresql, etc.)", required=False, default="")
        self._register_option("dbs", "Enumerate databases", required=False, default=False, type=bool)
        self._register_option("tables", "Enumerate tables (requires --dbs)", required=False, default=False, type=bool)
        self._register_option("batch", "Non-interactive mode (auto-answer prompts)", required=False, default=True, type=bool)
        self._register_option("threads", "Number of threads", required=False, default=5, type=int)
        self._register_option("output_dir", "Directory for sqlmap output", required=False, default="/tmp/sqlmap_output")
        self._register_option("timeout", "Timeout in seconds", required=False, default=600, type=int)
        self._register_option("extra_args", "Additional sqlmap arguments", required=False, default="")

    async def run(self) -> ModuleResult:
        url: str = self.get("url")
        data: str = self.get("data")
        cookies: str = self.get("cookies")
        level: int = self.get("level")
        risk: int = self.get("risk")
        dbms: str = self.get("dbms")
        enum_dbs: bool = self.get("dbs")
        enum_tables: bool = self.get("tables")
        batch: bool = self.get("batch")
        threads: int = self.get("threads")
        output_dir: str = self.get("output_dir")
        timeout: int = self.get("timeout")
        extra_args: str = self.get("extra_args")

        self.require_tool("sqlmap")
        os.makedirs(output_dir, exist_ok=True)

        cmd = [
            "sqlmap",
            "-u", url,
            f"--level={level}",
            f"--risk={risk}",
            f"--threads={threads}",
            f"--output-dir={output_dir}",
        ]

        if batch:
            cmd.append("--batch")
        if data:
            cmd += ["--data", data]
        if cookies:
            cmd += ["--cookie", cookies]
        if dbms:
            cmd += ["--dbms", dbms]
        if enum_dbs:
            cmd.append("--dbs")
        if enum_tables:
            cmd.append("--tables")
        if extra_args:
            cmd += extra_args.split()

        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        # Parse output
        vulnerable = False
        injections: List[Dict] = []
        databases: List[str] = []

        for line in stdout.splitlines():
            line_s = line.strip()
            if "is vulnerable" in line_s or "appears to be injectable" in line_s:
                vulnerable = True
            if line_s.startswith("[*]") and "injectable" in line_s:
                injections.append({"detail": line_s})
            if line_s.startswith("[*]") and "available databases" not in line_s:
                if "---" not in line_s and len(line_s) > 5:
                    databases.append(line_s.lstrip("[*]").strip())

        findings: List[Finding] = []
        if vulnerable or injections:
            findings.append(
                self.make_finding(
                    title=f"SQL Injection confirmed: {url}",
                    target=url,
                    severity=Severity.CRITICAL,
                    description=(
                        "SQL injection vulnerability detected. "
                        "The application may be vulnerable to data extraction, "
                        "authentication bypass, or remote code execution."
                    ),
                    evidence={
                        "url": url,
                        "injections": injections[:5],
                        "databases": databases,
                        "output_dir": output_dir,
                    },
                    tags=["sqli", "injection", "web", "critical"],
                )
            )

        return ModuleResult(
            success=True,
            output={
                "vulnerable": vulnerable,
                "url": url,
                "injections": injections,
                "databases": databases,
                "output_dir": output_dir,
            },
            findings=findings,
            raw_output=stdout,
        )
