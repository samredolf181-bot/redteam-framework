"""
RedTeam Framework - Module: web/xss_scan
Cross-Site Scripting scanning via dalfox (primary) with XSStrike fallback.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


class XSSScanModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "xss_scan",
            "description": (
                "Automated XSS discovery using dalfox (primary) or XSStrike (fallback). "
                "Supports parameter-based and URL-reflected XSS."
            ),
            "author": "RTF Core Team",
            "category": "web",
            "version": "1.0",
            "references": [
                "https://github.com/hahwul/dalfox",
                "https://github.com/s0md3v/XSStrike",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("url", "Target URL (with or without parameters)", required=True)
        self._register_option("params", "Specific parameters to test (comma-separated)", required=False, default="")
        self._register_option("cookies", "Cookies string for authenticated scanning", required=False, default="")
        self._register_option("headers", "Additional headers (name:value, semicolon-separated)", required=False, default="")
        self._register_option("blind_xss_url", "Blind XSS callback URL", required=False, default="")
        self._register_option("timeout", "Timeout in seconds", required=False, default=300, type=int)
        self._register_option("output_file", "Save results to file", required=False, default="")
        self._register_option("skip_discovery", "Skip parameter discovery, test only provided params", required=False, default=False, type=bool)

    async def run(self) -> ModuleResult:
        url: str = self.get("url")
        cookies: str = self.get("cookies")
        headers: str = self.get("headers")
        blind_xss: str = self.get("blind_xss_url")
        timeout: int = self.get("timeout")
        output_file: str = self.get("output_file")

        # Prefer dalfox
        try:
            self.require_tool("dalfox")
            return await self._run_dalfox(url, cookies, headers, blind_xss, timeout, output_file)
        except Exception:
            self.log.warning("dalfox not found, trying xsstrike")

        try:
            self.require_tool("xsstrike")
            return await self._run_xsstrike(url, cookies, timeout)
        except Exception:
            pass

        return ModuleResult(
            success=False,
            error="No XSS scanning tool available. Install dalfox: go install github.com/hahwul/dalfox/v2@latest"
        )

    async def _run_dalfox(
        self,
        url: str,
        cookies: str,
        headers: str,
        blind_xss: str,
        timeout: int,
        output_file: str,
    ) -> ModuleResult:
        cmd = ["dalfox", "url", url, "--silence", "--format", "json"]

        if cookies:
            cmd += ["--cookie", cookies]

        for h in headers.split(";"):
            h = h.strip()
            if h:
                cmd += ["--header", h]

        if blind_xss:
            cmd += ["--blind", blind_xss]

        json_out = output_file or f"/tmp/dalfox_{abs(hash(url))}.json"
        cmd += ["--output", json_out]

        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        findings: List[Finding] = []
        results: List[Dict] = []

        # Parse JSON output
        import os
        if os.path.exists(json_out):
            try:
                with open(json_out) as fh:
                    for line in fh:
                        line = line.strip()
                        if line:
                            try:
                                entry = json.loads(line)
                                results.append(entry)
                            except json.JSONDecodeError:
                                pass
            except FileNotFoundError:
                pass

        if not results:
            # Fallback: parse stdout
            for line in stdout.splitlines():
                if "[V]" in line or "[POC]" in line:
                    results.append({"type": "xss", "evidence": line})

        for r in results:
            poc = r.get("poc", r.get("evidence", ""))
            findings.append(
                self.make_finding(
                    title=f"XSS vulnerability: {r.get('type', 'Reflected')} @ {url}",
                    target=url,
                    severity=Severity.HIGH,
                    description=f"Cross-Site Scripting (XSS) confirmed. PoC: {poc[:200]}",
                    evidence=r,
                    tags=["xss", "web", "injection"],
                )
            )

        return ModuleResult(
            success=True,
            output={"url": url, "xss_found": len(findings), "results": results},
            findings=findings,
            raw_output=stdout,
        )

    async def _run_xsstrike(self, url: str, cookies: str, timeout: int) -> ModuleResult:
        cmd = ["python3", "xsstrike.py", "-u", url, "--skip-dom"]
        if cookies:
            cmd += ["--cookie", cookies]

        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        findings = []
        for line in stdout.splitlines():
            if "payload" in line.lower() and (">" in line or "<" in line):
                findings.append(
                    self.make_finding(
                        title=f"Potential XSS payload at {url}",
                        target=url,
                        severity=Severity.HIGH,
                        description=line.strip(),
                        evidence={"line": line},
                        tags=["xss", "web"],
                    )
                )

        return ModuleResult(
            success=True,
            output={"url": url, "xss_found": len(findings)},
            findings=findings,
            raw_output=stdout,
        )
