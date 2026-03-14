"""
RedTeam Framework - Module: crypto/hash_crack
Offline hash cracking using hashcat with configurable attack modes.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity

# Common hash modes
_HASH_MODES = {
    "md5": "0",
    "sha1": "100",
    "sha256": "1400",
    "sha512": "1700",
    "ntlm": "1000",
    "netntlmv1": "5500",
    "netntlmv2": "5600",
    "bcrypt": "3200",
    "md5crypt": "500",
    "sha512crypt": "1800",
    "kerberoast": "13100",
    "asreproast": "18200",
    "dpapi": "15900",
    "mscachev2": "2100",
    "wpa2": "22000",
    "descrypt": "1500",
}

_ATTACK_MODES = {
    "dictionary": "0",
    "combinator": "1",
    "bruteforce": "3",
    "hybrid_wordlist_mask": "6",
    "hybrid_mask_wordlist": "7",
}


class HashCrackModule(BaseModule):

    def info(self) -> Dict[str, Any]:
        return {
            "name": "hash_crack",
            "description": (
                "GPU/CPU accelerated offline password cracking using hashcat. "
                "Supports dictionary, rule-based, brute-force, and hybrid attacks."
            ),
            "author": "RTF Core Team",
            "category": "crypto",
            "version": "1.1",
            "references": [
                "https://hashcat.net/hashcat/",
                "https://github.com/hashcat/hashcat",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("hash_file", "Path to file containing hashes (one per line)", required=True)
        self._register_option(
            "hash_type",
            f"Hash type. Shortcuts: {', '.join(_HASH_MODES.keys())} — or hashcat mode number.",
            required=True,
        )
        self._register_option(
            "wordlist",
            "Path to wordlist file",
            required=False,
            default="/usr/share/wordlists/rockyou.txt",
        )
        self._register_option(
            "rules",
            "Path to hashcat rules file (optional)",
            required=False,
            default="",
        )
        self._register_option(
            "attack_mode",
            "Attack mode",
            required=False,
            default="dictionary",
            choices=list(_ATTACK_MODES.keys()),
        )
        self._register_option(
            "mask",
            "Mask for brute-force/hybrid (e.g. ?a?a?a?a?a?a)",
            required=False,
            default="",
        )
        self._register_option(
            "workload",
            "Workload profile (1=low, 2=default, 3=high, 4=nightmare)",
            required=False,
            default=2,
            type=int,
        )
        self._register_option(
            "devices",
            "Comma-separated OpenCL device IDs (1=GPU#1)",
            required=False,
            default="",
        )
        self._register_option(
            "output_file",
            "Save cracked hashes:plaintext to file",
            required=False,
            default="",
        )
        self._register_option(
            "timeout",
            "Cracking timeout in seconds",
            required=False,
            default=3600,
            type=int,
        )
        self._register_option(
            "extra_args",
            "Additional hashcat arguments",
            required=False,
            default="",
        )

    async def run(self) -> ModuleResult:
        hash_file: str = self.get("hash_file")
        hash_type_raw: str = self.get("hash_type")
        wordlist: str = self.get("wordlist")
        rules: str = self.get("rules")
        attack_mode: str = self.get("attack_mode")
        mask: str = self.get("mask")
        workload: int = self.get("workload")
        devices: str = self.get("devices")
        output_file: str = self.get("output_file")
        timeout: int = self.get("timeout")
        extra_args: str = self.get("extra_args")

        self.require_tool("hashcat")

        import os
        if not os.path.exists(hash_file):
            return ModuleResult(success=False, error=f"Hash file not found: {hash_file}")

        # Resolve hash mode
        mode = _HASH_MODES.get(hash_type_raw.lower(), hash_type_raw)

        # Resolve attack mode
        attack_mode_num = _ATTACK_MODES.get(attack_mode, "0")

        pot_file = output_file or f"/tmp/hashcat_{abs(hash(hash_file))}.pot"

        cmd = [
            "hashcat",
            f"--hash-type={mode}",
            f"--attack-mode={attack_mode_num}",
            f"--workload-profile={workload}",
            f"--potfile-path={pot_file}",
            "--status",
            "--status-timer=30",
            hash_file,
        ]

        if attack_mode in ("dictionary", "hybrid_wordlist_mask", "combinator"):
            cmd.append(wordlist)
        if mask or attack_mode == "bruteforce":
            cmd.append(mask or "?a?a?a?a?a?a?a?a")
        if rules and os.path.exists(rules):
            cmd += ["-r", rules]
        if devices:
            cmd += ["-d", devices]
        if extra_args:
            cmd += extra_args.split()

        # Don't re-run if already cracked (hashcat --show)
        show_stdout, _, _ = await self.run_command_async(
            ["hashcat", f"--hash-type={mode}", "--show",
             f"--potfile-path={pot_file}", hash_file],
            timeout=30,
        )

        stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)

        # rc 0 = cracked, rc 1 = exhausted, rc 255 = no cracked
        cracked: List[Dict[str, str]] = self._parse_potfile(pot_file)

        findings: List[Finding] = []
        if cracked:
            findings.append(
                self.make_finding(
                    title=f"Passwords cracked: {len(cracked)} hashes",
                    target=hash_file,
                    severity=Severity.CRITICAL,
                    description=(
                        f"{len(cracked)} hash(es) cracked from {hash_file} "
                        f"using {hash_type_raw} mode."
                    ),
                    evidence={
                        "cracked_count": len(cracked),
                        "sample": cracked[:3],
                        "potfile": pot_file,
                    },
                    tags=["crypto", "password-cracking", "hash"],
                )
            )

        return ModuleResult(
            success=True,
            output={
                "cracked": len(cracked),
                "potfile": pot_file,
                "results": cracked,
            },
            findings=findings,
            raw_output=stdout,
        )

    @staticmethod
    def _parse_potfile(path: str) -> List[Dict[str, str]]:
        """Parse hashcat potfile: hash:plain or $type$hash:plain."""
        cracked = []
        try:
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if ":" in line:
                        parts = line.rsplit(":", 1)
                        if len(parts) == 2:
                            cracked.append({"hash": parts[0], "plaintext": parts[1]})
        except FileNotFoundError:
            pass
        return cracked
