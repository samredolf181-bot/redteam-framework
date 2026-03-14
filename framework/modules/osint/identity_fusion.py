"""
RedTeam Framework - Module: osint/identity_fusion
Multi-stage identity investigation pipeline chaining username/email/name pivots
across a broad SOCMINT/OSINT toolset.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


@dataclass
class ToolSpec:
    name: str
    stage: str
    binary: str
    command: List[str]
    parser: str
    optional: bool = True


# Tools already in framework + additional SOCMINT/person investigation tools.
COMBINED_TOOL_UNIVERSE: List[str] = [
    # Existing registry-aligned tools
    "sherlock", "maigret", "holehe", "theHarvester", "PhoneInfoga", "spiderfoot", "gitleaks", "trufflehog",
    # Additional high-value SOCMINT / person-investigation tools
    "socialscan", "ghunt", "ignorant", "twint", "instaloader", "toutatis", "toutatis-cli", "sn0int",
    "osrframework", "h8mail", "dehashed", "breachdirectory", "haveibeenpwned-cli", "whatsmyname",
    "blackbird", "nexfil", "social-analyzer", "seekr", "namechk", "checkusernames", "snoop",
    "username-anarchy", "profil3r", "dnstwist", "gitfive", "creepy", "metagoofil", "recon-ng",
    "spiderfoot-cli", "googlesearch-cli", "intelx-cli", "maltego", "octosuite", "socid-extractor",
    "waybackpack", "search-that-hash", "emailrep", "hunterio-cli", "fullcontact-cli", "clearbit-cli",
    "pipl-cli", "skymem", "emailfinder", "linkedin2username", "enum4linux-ng", "msolve",
]


EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
USERNAME_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{3,32}\b")
URL_REGEX = re.compile(r"https?://[^\s\]\)>'\"]+")


class IdentityFusionModule(BaseModule):
    """Chained SOCMINT identity investigation with pivot enrichment."""

    def info(self) -> Dict[str, Any]:
        return {
            "name": "identity_fusion",
            "description": (
                "Multi-stage SOCMINT investigation across username/email/name pivots. "
                "Correlates accounts, emails, mentions, and public footprints with "
                "deduplicated consolidated output."
            ),
            "author": "RTF Core Team",
            "category": "osint",
            "version": "2.0",
            "references": [
                "https://github.com/sherlock-project/sherlock",
                "https://github.com/soxoj/maigret",
                "https://github.com/megadose/holehe",
                "https://github.com/laramies/theHarvester",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("username", "Seed username", required=False, default="")
        self._register_option("email", "Seed email address", required=False, default="")
        self._register_option("full_name", "Seed full name", required=False, default="")
        self._register_option("domain", "Optional pivot domain", required=False, default="")
        self._register_option("max_pivots", "Max discovered pivots per type", required=False, default=150, type=int)
        self._register_option("timeout", "Timeout in seconds for each tool", required=False, default=180, type=int)
        self._register_option(
            "output_format",
            "Output format: json,csv,xlsx,pdf",
            required=False,
            default="json",
            choices=["json", "csv", "xlsx", "pdf"],
        )
        self._register_option("output_file", "Explicit output path", required=False, default="")
        self._register_option(
            "tool_profile",
            "Tool set profile: core | aggressive",
            required=False,
            default="core",
            choices=["core", "aggressive"],
        )

    def validate(self) -> None:
        super().validate()
        if not (self.get("username") or self.get("email") or self.get("full_name")):
            raise ValueError("At least one seed is required: username, email, or full_name")

    async def run(self) -> ModuleResult:
        seed_username = self.get("username")
        seed_email = self.get("email")
        seed_name = self.get("full_name")
        seed_domain = self.get("domain")
        timeout = self.get("timeout")
        max_pivots = self.get("max_pivots")
        profile = self.get("tool_profile")

        stage_tools = self._build_stage_plan(
            username=seed_username,
            email=seed_email,
            full_name=seed_name,
            domain=seed_domain,
            profile=profile,
        )

        discovered_usernames: Set[str] = set([seed_username] if seed_username else [])
        discovered_emails: Set[str] = set([seed_email] if seed_email else [])
        discovered_names: Set[str] = set([seed_name] if seed_name else [])
        discovered_urls: Set[str] = set()

        executed_tools: List[Dict[str, Any]] = []
        raw_events: List[Dict[str, Any]] = []

        for spec in stage_tools:
            if not shutil_which(spec.binary):
                executed_tools.append({"tool": spec.name, "stage": spec.stage, "status": "missing"})
                continue

            cmd = [self._render_token(part, discovered_usernames, discovered_emails, discovered_names, seed_domain) for part in spec.command]
            cmd = [part for part in cmd if part]
            if not cmd:
                continue

            stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)
            executed_tools.append(
                {
                    "tool": spec.name,
                    "stage": spec.stage,
                    "status": "ok" if rc == 0 else "error",
                    "return_code": rc,
                    "stderr": stderr[:500],
                    "command": " ".join(cmd),
                }
            )

            batch = self._parse_output(stdout)
            discovered_usernames.update(self._bounded(batch["usernames"], max_pivots))
            discovered_emails.update(self._bounded(batch["emails"], max_pivots))
            discovered_names.update(self._bounded(batch["names"], max_pivots))
            discovered_urls.update(self._bounded(batch["urls"], max_pivots * 4))

            raw_events.append(
                {
                    "tool": spec.name,
                    "stage": spec.stage,
                    "stdout_preview": stdout[:2000],
                    "stderr_preview": stderr[:500],
                    "parsed": batch,
                }
            )

        consolidated = {
            "seed": {
                "username": seed_username,
                "email": seed_email,
                "full_name": seed_name,
                "domain": seed_domain,
            },
            "summary": {
                "total_tools_planned": len(stage_tools),
                "total_tools_executed": len([t for t in executed_tools if t["status"] != "missing"]),
                "total_usernames": len(discovered_usernames),
                "total_emails": len(discovered_emails),
                "total_names": len(discovered_names),
                "total_urls": len(discovered_urls),
            },
            "entities": {
                "usernames": sorted(discovered_usernames),
                "emails": sorted(discovered_emails),
                "names": sorted(discovered_names),
                "urls": sorted(discovered_urls),
            },
            "tools": executed_tools,
            "events": raw_events,
            "tool_universe": COMBINED_TOOL_UNIVERSE,
            "generated_at": datetime.utcnow().isoformat(),
        }

        output_file = self._export(consolidated)

        findings: List[Finding] = []
        for u in sorted(discovered_urls):
            findings.append(
                self.make_finding(
                    title="Public profile/mention discovered",
                    target=u,
                    severity=Severity.INFO,
                    description="Resolved online footprint evidence from pivoted identity investigation",
                    evidence={"url": u},
                    tags=["osint", "socmint", "identity", "mention"],
                )
            )

        return ModuleResult(
            success=True,
            output={
                "output_file": output_file,
                "summary": consolidated["summary"],
                "entities": consolidated["entities"],
                "tools": executed_tools,
            },
            findings=findings,
            raw_output=json.dumps(consolidated)[:4000],
        )

    def _build_stage_plan(
        self,
        username: str,
        email: str,
        full_name: str,
        domain: str,
        profile: str,
    ) -> List[ToolSpec]:
        specs: List[ToolSpec] = []

        if username:
            specs.extend(
                [
                    ToolSpec("sherlock", "username_seed", "sherlock", ["sherlock", "{username}", "--print-found"], "generic"),
                    ToolSpec("maigret", "username_seed", "maigret", ["maigret", "{username}", "--no-color"], "generic"),
                ]
            )

        if email:
            specs.extend(
                [
                    ToolSpec("holehe", "email_pivot", "holehe", ["holehe", "{email}"], "generic"),
                ]
            )

        if domain:
            specs.append(
                ToolSpec("theHarvester", "domain_pivot", "theHarvester", ["theHarvester", "-d", "{domain}", "-b", "all", "-l", "200"], "generic")
            )

        if profile == "aggressive":
            if username:
                specs.extend(
                    [
                        ToolSpec("socialscan", "username_expansion", "socialscan", ["socialscan", "{username}"], "generic"),
                        ToolSpec("blackbird", "username_expansion", "blackbird", ["blackbird", "-u", "{username}"], "generic"),
                    ]
                )
            if email:
                specs.extend(
                    [
                        ToolSpec("h8mail", "breach_enrichment", "h8mail", ["h8mail", "-t", "{email}", "-q"], "generic"),
                        ToolSpec("emailrep", "breach_enrichment", "emailrep", ["emailrep", "{email}"], "generic"),
                    ]
                )
            if full_name:
                specs.append(
                    ToolSpec("spiderfoot", "name_mentions", "spiderfoot", ["spiderfoot", "-s", "{full_name}"], "generic")
                )

        return specs

    def _render_token(
        self,
        token: str,
        usernames: Set[str],
        emails: Set[str],
        names: Set[str],
        domain: str,
    ) -> str:
        if token == "{username}":
            return sorted(usernames)[0] if usernames else ""
        if token == "{email}":
            return sorted(emails)[0] if emails else ""
        if token == "{full_name}":
            return sorted(names)[0] if names else ""
        if token == "{domain}":
            return domain or ""
        return token

    def _parse_output(self, text: str) -> Dict[str, List[str]]:
        emails = sorted(set(EMAIL_REGEX.findall(text)))
        urls = sorted(set(URL_REGEX.findall(text)))

        usernames: Set[str] = set()
        names: Set[str] = set()

        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue

            if "username" in line.lower():
                usernames.update(self._extract_tokens(line))

            if "name" in line.lower():
                tokens = [t for t in self._extract_tokens(line) if any(c.isalpha() for c in t)]
                names.update(tokens)

            if any(prefix in line for prefix in ["[+]", "FOUND", "exists", "valid"]):
                usernames.update(self._extract_tokens(line))

        usernames = {u for u in usernames if self._is_username_like(u)}
        names = {n.replace("_", " ").replace("-", " ") for n in names if len(n) > 3}

        return {
            "usernames": sorted(usernames),
            "emails": emails,
            "names": sorted(names),
            "urls": urls,
        }

    def _extract_tokens(self, line: str) -> List[str]:
        return [token for token in USERNAME_REGEX.findall(line) if token.lower() not in {"http", "https", "www", "found", "true", "false"}]

    def _is_username_like(self, token: str) -> bool:
        if token.startswith("http"):
            return False
        if "@" in token:
            return False
        if token.isdigit():
            return False
        return 3 <= len(token) <= 32

    def _bounded(self, values: List[str], max_items: int) -> List[str]:
        return list(dict.fromkeys(values))[:max_items]

    def _export(self, payload: Dict[str, Any]) -> str:
        fmt = self.get("output_format")
        explicit = self.get("output_file")
        target = Path(explicit) if explicit else Path("data") / f"identity_fusion_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        target.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "json":
            target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return str(target)

        rows = self._rows_from_payload(payload)

        if fmt == "csv":
            with target.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=["type", "value"])
                writer.writeheader()
                writer.writerows(rows)
            return str(target)

        if fmt == "xlsx":
            try:
                from openpyxl import Workbook  # type: ignore
            except ImportError:
                fallback = target.with_suffix(".json")
                fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return str(fallback)

            wb = Workbook()
            ws = wb.active
            ws.title = "identity_fusion"
            ws.append(["type", "value"])
            for row in rows:
                ws.append([row["type"], row["value"]])
            wb.save(str(target))
            return str(target)

        if fmt == "pdf":
            try:
                from reportlab.lib.pagesizes import letter  # type: ignore
                from reportlab.pdfgen import canvas  # type: ignore
            except ImportError:
                fallback = target.with_suffix(".json")
                fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return str(fallback)

            c = canvas.Canvas(str(target), pagesize=letter)
            y = 760
            c.drawString(40, y, "Identity Fusion Investigation Report")
            y -= 20
            for row in rows[:250]:
                c.drawString(40, y, f"{row['type']}: {row['value'][:100]}")
                y -= 14
                if y < 50:
                    c.showPage()
                    y = 760
            c.save()
            return str(target)

        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return str(target)

    def _rows_from_payload(self, payload: Dict[str, Any]) -> List[Dict[str, str]]:
        rows: List[Dict[str, str]] = []
        entities = payload.get("entities", {})
        for key in ("usernames", "emails", "names", "urls"):
            for value in entities.get(key, []):
                rows.append({"type": key, "value": str(value)})
        return rows


def shutil_which(binary: str) -> bool:
    try:
        from shutil import which

        return which(binary) is not None
    except Exception:
        return False
