"""
RedTeam Framework - Module: web/dir_fuzz
Directory and file fuzzing using ffuf.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity

_STATUS_SEVERITY = {
    200: Severity.INFO,
    201: Severity.INFO,
    204: Severity.INFO,
    301: Severity.INFO,
    302: Severity.INFO,
    401: Severity.LOW,
    403: Severity.LOW,
    500: Severity.MEDIUM,
}


class DirFuzzModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "dir_fuzz",
            "description": (
                "High-speed directory and file fuzzing using ffuf. "
                "Supports recursive fuzzing, custom extensions, and filter tuning."
            ),
            "author": "RTF Core Team",
            "category": "web",
            "version": "1.0",
            "references": ["https://github.com/ffuf/ffuf"],
        }

    def _declare_options(self) -> None:
        self._register_option(
            "url",
            "Target URL with FUZZ keyword (e.g. https://example.com/FUZZ)",
            required=True,
        )
        self._register_option(
            "wordlist",
            "Path to wordlist file",
            required=False,
            default="/usr/share/seclists/Discovery/Web-Content/common.txt",
        )
        self._register_option(
            "extensions",
            "Comma-separated extensions to append (e.g. php,html,txt)",
            required=False,
            default="",
        )
        self._register_option(
            "threads",
            "Number of concurrent threads",
            required=False,
            default=40,
            type=int,
        )
        self._register_option(
            "rate",
            "Max requests per second (0 = unlimited)",
            required=False,
            default=0,
            type=int,
        )
        self._register_option(
            "filter_status",
            "Comma-separated HTTP status codes to filter OUT",
            required=False,
            default="404,400",
        )
        self._register_option(
            "match_status",
            "Comma-separated HTTP status codes to match (overrides filter)",
            required=False,
            default="",
        )
        self._register_option(
            "filter_size",
            "Filter responses by size (bytes)",
            required=False,
            default="",
        )
        self._register_option(
            "recursive",
            "Enable recursive fuzzing",
            required=False,
            default=False,
            type=bool,
        )
        self._register_option(
            "headers",
            "Additional headers (Header: Value, semicolon-separated)",
            required=False,
            default="",
        )
        self._register_option(
            "output_file",
            "Save JSON output to file",
            required=False,
            default="",
        )
        self._register_option(
            "timeout",
            "Scan timeout in seconds",
            required=False,
            default=600,
            type=int,
        )

    async def run(self) -> ModuleResult:
        url: str = self.get("url")
        wordlist: str = self.get("wordlist")
        extensions: str = self.get("extensions")
        threads: int = self.get("threads")
        rate: int = self.get("rate")
        filter_status: str = self.get("filter_status")
        match_status: str = self.get("match_status")
        filter_size: str = self.get("filter_size")
        recursive: bool = self.get("recursive")
        headers: str = self.get("headers")
        output_file: str = self.get("output_file")
        timeout: int = self.get("timeout")

        self.require_tool("ffuf")

        if not os.path.exists(wordlist):
            # Try common alternative locations
            alt_paths = [
                "/usr/share/wordlists/dirb/common.txt",
                "/usr/share/dirbuster/wordlists/directory-list-2.3-small.txt",
                os.path.expanduser("~/redteam-lab/wordlists/SecLists/Discovery/Web-Content/common.txt"),
            ]
            for alt in alt_paths:
                if os.path.exists(alt):
                    wordlist = alt
                    break
            else:
                return ModuleResult(
                    success=False,
                    error=f"Wordlist not found: {wordlist}"
                )

        json_out = output_file or f"/tmp/ffuf_{abs(hash(url))}.json"

        cmd = [
            "ffuf",
            "-u", url,
            "-w", wordlist,
            "-t", str(threads),
            "-o", json_out,
            "-of", "json",
            "-noninteractive",
        ]

        if extensions:
            cmd += ["-e", extensions]
        if rate > 0:
            cmd += ["-rate", str(rate)]
        if recursive:
            cmd += ["-recursion"]
        if match_status:
            cmd += ["-mc", match_status]
        elif filter_status:
            cmd += ["-fc", filter_status]
        if filter_size:
            cmd += ["-fs", filter_size]

        for header_str in headers.split(";"):
            h = header_str.strip()
            if h:
                cmd += ["-H", h]

        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        # Parse results
        results: List[Dict] = []
        if os.path.exists(json_out):
            try:
                with open(json_out) as fh:
                    data = json.load(fh)
                results = data.get("results", [])
            except (json.JSONDecodeError, FileNotFoundError):
                pass

        findings: List[Finding] = []
        for r in results:
            status = r.get("status", 0)
            result_url = r.get("url", "")
            severity = _STATUS_SEVERITY.get(status, Severity.INFO)

            findings.append(
                self.make_finding(
                    title=f"[{status}] {result_url}",
                    target=url,
                    severity=severity,
                    description=f"HTTP {status} | Words: {r.get('words',0)} | Lines: {r.get('lines',0)} | Size: {r.get('length',0)}",
                    evidence={
                        "url": result_url,
                        "status": status,
                        "size": r.get("length"),
                        "words": r.get("words"),
                        "lines": r.get("lines"),
                    },
                    tags=["web", "fuzzing", "directory"],
                )
            )

        self.log.info(f"ffuf found {len(results)} paths on {url}")

        return ModuleResult(
            success=True,
            output={
                "url": url,
                "results": results,
                "total": len(results),
                "output_file": json_out if os.path.exists(json_out) else None,
            },
            findings=findings,
            raw_output=stdout,
        )
