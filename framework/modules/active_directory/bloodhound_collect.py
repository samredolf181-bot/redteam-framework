"""
RedTeam Framework - Module: active_directory/bloodhound_collect
BloodHound data collection via SharpHound or bloodhound-python.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


class BloodHoundCollectModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "bloodhound_collect",
            "description": (
                "Collect Active Directory data for BloodHound analysis using "
                "bloodhound-python (Linux) or SharpHound (Windows). "
                "Enumerates users, groups, GPOs, ACLs, and trust relationships."
            ),
            "author": "RTF Core Team",
            "category": "active_directory",
            "version": "1.0",
            "references": [
                "https://github.com/SpecterOps/BloodHound",
                "https://github.com/dirkjanm/BloodHound.py",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("domain", "Target Active Directory domain (FQDN)", required=True)
        self._register_option("dc_ip", "Domain Controller IP address", required=True)
        self._register_option("username", "Domain username", required=True)
        self._register_option("password", "Domain password", required=True)
        self._register_option(
            "collection_method",
            "Collection methods: All, DCOnly, Session, LoggedOn, etc.",
            required=False,
            default="All",
            choices=["All", "DCOnly", "Session", "LoggedOn", "Trusts", "Default"],
        )
        self._register_option(
            "output_dir",
            "Directory to save BloodHound JSON zip",
            required=False,
            default="/tmp/bloodhound_output",
        )
        self._register_option(
            "timeout",
            "Collection timeout in seconds",
            required=False,
            default=3600,
            type=int,
        )
        self._register_option(
            "use_ldaps",
            "Use LDAPS instead of LDAP",
            required=False,
            default=False,
            type=bool,
        )

    async def run(self) -> ModuleResult:
        domain: str = self.get("domain")
        dc_ip: str = self.get("dc_ip")
        username: str = self.get("username")
        password: str = self.get("password")
        collection: str = self.get("collection_method")
        output_dir: str = self.get("output_dir")
        timeout: int = self.get("timeout")
        use_ldaps: bool = self.get("use_ldaps")

        os.makedirs(output_dir, exist_ok=True)

        # Try bloodhound-python first (cross-platform)
        try:
            self.require_tool("bloodhound-python")
            return await self._run_bloodhound_python(
                domain, dc_ip, username, password, collection,
                output_dir, timeout, use_ldaps
            )
        except Exception:
            self.log.warning("bloodhound-python not found")

        return ModuleResult(
            success=False,
            error=(
                "No BloodHound collection tool found. "
                "Install bloodhound-python: pip install bloodhound"
            ),
        )

    async def _run_bloodhound_python(
        self,
        domain: str,
        dc_ip: str,
        username: str,
        password: str,
        collection: str,
        output_dir: str,
        timeout: int,
        use_ldaps: bool,
    ) -> ModuleResult:
        cmd = [
            "bloodhound-python",
            "-d", domain,
            "-u", username,
            "-p", password,
            "-dc", dc_ip,
            "-c", collection,
            "--zip",
            "-o", output_dir,
        ]
        if use_ldaps:
            cmd.append("--use-ldaps")

        self.log.info(f"Starting BloodHound collection against {domain} ({dc_ip})")
        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        if rc != 0:
            return ModuleResult(
                success=False,
                error=f"bloodhound-python failed (rc={rc}): {stderr[:500]}",
                raw_output=stderr,
            )

        # Find the output zip
        zip_files = [
            os.path.join(output_dir, f)
            for f in os.listdir(output_dir)
            if f.endswith(".zip")
        ]

        findings: List[Finding] = []
        findings.append(
            self.make_finding(
                title=f"BloodHound data collected from {domain}",
                target=domain,
                severity=Severity.HIGH,
                description=(
                    f"BloodHound AD enumeration completed. "
                    f"Collection method: {collection}. "
                    f"Output: {output_dir}"
                ),
                evidence={
                    "domain": domain,
                    "dc_ip": dc_ip,
                    "collection_method": collection,
                    "output_files": zip_files,
                },
                tags=["active_directory", "bloodhound", "ad-enum"],
            )
        )

        return ModuleResult(
            success=True,
            output={
                "domain": domain,
                "output_dir": output_dir,
                "zip_files": zip_files,
                "collection_method": collection,
            },
            findings=findings,
            raw_output=stdout,
        )
