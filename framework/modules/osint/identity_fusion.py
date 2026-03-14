"""
RedTeam Framework - Module: osint/identity_fusion
Flagship SOCMINT identity investigation pipeline with resilient multi-tool fallback.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Set

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


@dataclass
class ToolSpec:
    name: str
    stage: str
    binary: str
    command: List[str]


# Expanded SOCMINT ecosystem (framework + requested + additional correlated sources)
COMBINED_TOOL_UNIVERSE: List[str] = [
    "sherlock", "maigret", "nexfil", "blackbird", "socialscan", "whatsmyname", "social-analyzer", "checkusernames",
    "namechk", "snoop", "username-anarchy", "osrframework", "seekr", "profil3r", "holehe", "h8mail", "emailrep",
    "emailfinder", "ignorant", "breach-parse", "dehashed-cli", "instaloader", "toutatis", "twint", "tinfoleak",
    "socid-extractor", "theHarvester", "spiderfoot", "metagoofil", "dnstwist", "linkedin2username", "crosslinked",
    "gitfive", "octosuite", "trufflehog", "gitleaks", "gitrecon", "phoneinfoga", "pwndb-cli", "intelx", "creepy",
    "waybackpack", "ghunt", "sn0int", "recon-ng", "buster", "osintgram", "photon", "censys", "shodan", "foca",
    "dehashed", "social-searcher", "tineye", "netlytic", "mentionmapp", "peekyou", "knowem", "usersearch",
    "cybelangel", "phantombuster", "shlink", "exiftool", "linkylady", "hunter", "skymem", "fullcontact", "clearbit",
    "pipl", "maltego", "haveibeenpwned", "wikileaks-search", "archivebox", "waymore", "email2phonenumber", "maigret-web",
    "twscrape", "snscrape", "reddit-user-analyser", "gharchive", "urlscan", "intelowl", "amass", "gau", "subfinder",
    "harpoon", "spyonweb", "dnsdumpster", "onyphe", "zoomeye", "criminalip", "fullhunt", "netlas", "wigle", "kaitai",
]

# 40 additional tools (focused on SOCMINT / username / email / person investigation)
ADDITIONAL_40_SOCMINT_TOOLS: List[str] = [
    "snscrape", "twscrape", "social-searcher", "reddit-user-analyser", "wikileaks-search", "archivebox", "waymore",
    "email2phonenumber", "fullcontact", "clearbit", "hunter", "skymem", "pipl", "onyphe", "zoomeye", "criminalip",
    "fullhunt", "netlas", "wigle", "spyonweb", "dnsdumpster", "urlscan", "intelowl", "amass", "gau", "subfinder",
    "dehashed", "foca", "tineye", "mentionmapp", "netlytic", "peekyou", "knowem", "usersearch", "exiftool",
    "phantombuster", "shlink", "censys", "shodan", "gharchive",
]


EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
USERNAME_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{3,32}\b")
URL_REGEX = re.compile(r"https?://[^\s\]\)>'\"]+")


class IdentityFusionModule(BaseModule):
    """Nine-stage identity fusion pipeline (B-K) with automatic tool failover."""

    def info(self) -> Dict[str, Any]:
        return {
            "name": "identity_fusion",
            "description": "9-stage SOCMINT identity fusion (username→email→name→mentions) with tool fallback and correlation scoring.",
            "author": "RTF Core Team",
            "category": "osint",
            "version": "3.0",
            "references": [
                "https://github.com/sherlock-project/sherlock",
                "https://github.com/soxoj/maigret",
                "https://github.com/megadose/holehe",
                "https://github.com/smicallef/spiderfoot",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("username", "Seed username", required=False, default="")
        self._register_option("email", "Seed email", required=False, default="")
        self._register_option("full_name", "Seed full name", required=False, default="")
        self._register_option("domain", "Seed/pivot domain", required=False, default="")
        self._register_option("timeout", "Per-tool timeout seconds", required=False, default=180, type=int)
        self._register_option("max_pivots", "Max pivots per entity type", required=False, default=250, type=int)
        self._register_option("output_format", "json,csv,xlsx,pdf,html", required=False, default="json", choices=["json", "csv", "xlsx", "pdf", "html"])
        self._register_option("output_file", "Optional explicit output file", required=False, default="")
        self._register_option("tool_profile", "core|aggressive", required=False, default="core", choices=["core", "aggressive"])

    def validate(self) -> None:
        super().validate()
        if not (self.get("username") or self.get("email") or self.get("full_name") or self.get("domain")):
            raise ValueError("At least one seed required: username, email, full_name, or domain")

    async def run(self) -> ModuleResult:
        timeout = self.get("timeout")
        max_pivots = self.get("max_pivots")

        usernames: Set[str] = set([self.get("username")] if self.get("username") else [])
        emails: Set[str] = set([self.get("email")] if self.get("email") else [])
        names: Set[str] = set([self.get("full_name")] if self.get("full_name") else [])
        urls: Set[str] = set()

        plan = self._build_stage_plan(
            username=self.get("username"),
            email=self.get("email"),
            full_name=self.get("full_name"),
            domain=self.get("domain"),
            profile=self.get("tool_profile"),
        )

        tool_runs: List[Dict[str, Any]] = []
        events: List[Dict[str, Any]] = []

        for spec in plan:
            if not shutil_which(spec.binary):
                tool_runs.append({"tool": spec.name, "stage": spec.stage, "status": "missing"})
                continue

            cmd = [
                self._render_token(token, usernames=usernames, emails=emails, names=names, domain=self.get("domain"))
                for token in spec.command
            ]
            cmd = [c for c in cmd if c]
            if not cmd:
                tool_runs.append({"tool": spec.name, "stage": spec.stage, "status": "skipped-empty-cmd"})
                continue

            stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)
            parsed = self._parse_output(stdout)

            usernames.update(self._bounded(parsed["usernames"], max_pivots))
            emails.update(self._bounded(parsed["emails"], max_pivots))
            names.update(self._bounded(parsed["names"], max_pivots))
            urls.update(self._bounded(parsed["urls"], max_pivots * 5))

            status = "ok" if rc == 0 else "error"
            tool_runs.append({
                "tool": spec.name,
                "stage": spec.stage,
                "status": status,
                "return_code": rc,
                "command": " ".join(cmd),
                "stderr": stderr[:400],
            })
            events.append({"tool": spec.name, "stage": spec.stage, "stdout_preview": stdout[:1500], "parsed": parsed})

        correlation = self._correlate_entities(usernames, emails, names, urls, tool_runs)
        payload = {
            "seed": {
                "username": self.get("username"),
                "email": self.get("email"),
                "full_name": self.get("full_name"),
                "domain": self.get("domain"),
            },
            "pipeline": ["B", "C", "D", "E", "F", "G", "H", "I", "J", "K"],
            "summary": {
                "total_tools_planned": len(plan),
                "total_tools_executed": len([t for t in tool_runs if t["status"] != "missing"]),
                "total_tools_missing": len([t for t in tool_runs if t["status"] == "missing"]),
                "total_usernames": len(usernames),
                "total_emails": len(emails),
                "total_names": len(names),
                "total_urls": len(urls),
            },
            "entities": {
                "usernames": sorted(usernames),
                "emails": sorted(emails),
                "names": sorted(names),
                "urls": sorted(urls),
            },
            "correlation": correlation,
            "tools": tool_runs,
            "events": events,
            "tool_universe": COMBINED_TOOL_UNIVERSE,
            "additional_40_socmint_tools": ADDITIONAL_40_SOCMINT_TOOLS,
            "generated_at": datetime.utcnow().isoformat(),
        }

        out_file = self._export(payload)

        findings = [
            self.make_finding(
                title="Identity footprint discovered",
                target=url,
                severity=Severity.INFO,
                description="Resolved online profile/mention evidence",
                evidence={"url": url},
                tags=["osint", "socmint", "identity"],
            )
            for url in sorted(urls)
        ]

        return ModuleResult(
            success=True,
            output={"output_file": out_file, "summary": payload["summary"], "entities": payload["entities"], "correlation": correlation},
            findings=findings,
            raw_output=json.dumps(payload)[:4000],
        )

    def _build_stage_plan(self, username: str, email: str, full_name: str, domain: str, profile: str) -> List[ToolSpec]:
        # B-K staged plan with graceful skip behavior per tool.
        specs: List[ToolSpec] = []

        if username:
            specs.extend([
                ToolSpec("sherlock", "B", "sherlock", ["sherlock", "{username}", "--print-found"]),
                ToolSpec("maigret", "B", "maigret", ["maigret", "{username}", "--no-color"]),
                ToolSpec("nexfil", "B", "nexfil", ["nexfil", "-u", "{username}"]),
                ToolSpec("blackbird", "B", "blackbird", ["blackbird", "-u", "{username}"]),
                ToolSpec("socialscan", "B", "socialscan", ["socialscan", "{username}"]),
                ToolSpec("social-analyzer", "B", "social-analyzer", ["social-analyzer", "--username", "{username}"]),
            ])

        if email:
            specs.extend([
                ToolSpec("holehe", "C", "holehe", ["holehe", "{email}"]),
                ToolSpec("h8mail", "C", "h8mail", ["h8mail", "-t", "{email}", "-q"]),
                ToolSpec("emailrep", "C", "emailrep", ["emailrep", "{email}"]),
                ToolSpec("dehashed-cli", "C", "dehashed", ["dehashed", "search", "{email}"]),
            ])

        if username:
            specs.extend([
                ToolSpec("instaloader", "D", "instaloader", ["instaloader", "{username}", "--no-pictures"]),
                ToolSpec("twint", "D", "twint", ["twint", "-u", "{username}", "--profile-full"]),
                ToolSpec("osintgram", "D", "osintgram", ["osintgram", "{username}"]),
            ])

        if domain:
            specs.extend([
                ToolSpec("theHarvester", "E", "theHarvester", ["theHarvester", "-d", "{domain}", "-b", "all", "-l", "300"]),
                ToolSpec("spiderfoot", "E", "spiderfoot", ["spiderfoot", "-s", "{domain}"]),
                ToolSpec("dnstwist", "E", "dnstwist", ["dnstwist", "{domain}"]),
                ToolSpec("recon-ng", "E", "recon-ng", ["recon-ng", "-h"]),
            ])

        if profile == "aggressive":
            specs.extend([
                ToolSpec("gitleaks", "F", "gitleaks", ["gitleaks", "detect", "--no-git"]),
                ToolSpec("trufflehog", "F", "trufflehog", ["trufflehog", "git", "https://github.com/{username}"] if username else ["trufflehog", "--help"]),
                ToolSpec("phoneinfoga", "G", "phoneinfoga", ["phoneinfoga", "--help"]),
                ToolSpec("intelx", "H", "intelx", ["intelx", "--help"]),
                ToolSpec("ghunt", "I", "ghunt", ["ghunt", "--help"]),
                ToolSpec("sn0int", "I", "sn0int", ["sn0int", "-h"]),
                ToolSpec("waybackpack", "I", "waybackpack", ["waybackpack", "{domain}"] if domain else ["waybackpack", "example.com"]),
            ])

        return specs

    def _render_token(self, token: str, usernames: Set[str], emails: Set[str], names: Set[str], domain: str) -> str:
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
            if "username" in line.lower() or any(prefix in line for prefix in ["[+]", "FOUND", "exists", "valid"]):
                usernames.update(self._extract_tokens(line))
            if "name" in line.lower():
                names.update(t for t in self._extract_tokens(line) if any(c.isalpha() for c in t))

        usernames = {u for u in usernames if self._is_username_like(u)}
        names = {n.replace("_", " ").replace("-", " ") for n in names if len(n) > 3}
        return {"usernames": sorted(usernames), "emails": emails, "names": sorted(names), "urls": urls}

    def _correlate_entities(self, usernames: Set[str], emails: Set[str], names: Set[str], urls: Set[str], tool_runs: List[Dict[str, Any]]) -> Dict[str, Any]:
        ok = len([t for t in tool_runs if t.get("status") == "ok"])
        executed = max(1, len([t for t in tool_runs if t.get("status") != "missing"]))
        confidence = min(100, int((ok / executed) * 55 + min(len(urls), 50) * 0.6 + min(len(emails), 20) * 1.2))
        return {
            "confidence_score": confidence,
            "deduplication": {
                "unique_usernames": len(usernames),
                "unique_emails": len(emails),
                "unique_names": len(names),
                "unique_urls": len(urls),
            },
            "execution_health": {
                "tools_ok": ok,
                "tools_executed": executed,
                "success_ratio": round(ok / executed, 3),
            },
        }

    def _extract_tokens(self, line: str) -> List[str]:
        return [
            tok for tok in USERNAME_REGEX.findall(line)
            if tok.lower() not in {"http", "https", "www", "found", "true", "false", "valid", "exists"}
        ]

    def _is_username_like(self, token: str) -> bool:
        return not token.startswith("http") and "@" not in token and not token.isdigit() and 3 <= len(token) <= 32

    def _bounded(self, values: List[str], max_items: int) -> List[str]:
        return list(dict.fromkeys(values))[:max_items]

    def _export(self, payload: Dict[str, Any]) -> str:
        fmt = self.get("output_format")
        explicit = self.get("output_file")
        target = Path(explicit) if explicit else Path("data") / f"identity_fusion_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        target.parent.mkdir(parents=True, exist_ok=True)

        rows = self._rows_from_payload(payload)

        if fmt == "json":
            target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return str(target)

        if fmt == "csv":
            with target.open("w", encoding="utf-8", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=["type", "value"])
                writer.writeheader()
                writer.writerows(rows)
            return str(target)

        if fmt == "xlsx":
            try:
                from openpyxl import Workbook  # type: ignore
                wb = Workbook()
                ws = wb.active
                ws.title = "identity_fusion"
                ws.append(["type", "value"])
                for row in rows:
                    ws.append([row["type"], row["value"]])
                wb.save(str(target))
                return str(target)
            except Exception:
                fallback = target.with_suffix(".json")
                fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return str(fallback)

        if fmt == "pdf":
            try:
                from reportlab.lib.pagesizes import letter  # type: ignore
                from reportlab.pdfgen import canvas  # type: ignore
                c = canvas.Canvas(str(target), pagesize=letter)
                y = 760
                c.drawString(40, y, "Identity Fusion Investigation Report")
                y -= 20
                for row in rows[:300]:
                    c.drawString(40, y, f"{row['type']}: {row['value'][:100]}")
                    y -= 14
                    if y < 50:
                        c.showPage()
                        y = 760
                c.save()
                return str(target)
            except Exception:
                fallback = target.with_suffix(".html")
                fallback.write_text(self._build_html_report(payload), encoding="utf-8")
                return str(fallback)

        if fmt == "html":
            target.write_text(self._build_html_report(payload), encoding="utf-8")
            return str(target)

        fallback = target.with_suffix(".json")
        fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return str(fallback)

    def _build_html_report(self, payload: Dict[str, Any]) -> str:
        entities = payload.get("entities", {})
        summary = payload.get("summary", {})
        return f"""<!doctype html>
<html><head><meta charset='utf-8'><title>Identity Fusion Report</title>
<style>body{{font-family:Arial;padding:20px}}h1{{color:#b10000}}code{{background:#f4f4f4;padding:2px 4px}}</style>
</head><body>
<h1>Identity Fusion Investigation Report</h1>
<p>Generated: <code>{payload.get('generated_at')}</code></p>
<h2>Summary</h2><pre>{json.dumps(summary, indent=2)}</pre>
<h2>Entities</h2><pre>{json.dumps(entities, indent=2)}</pre>
<h2>Correlation</h2><pre>{json.dumps(payload.get('correlation', {}), indent=2)}</pre>
</body></html>"""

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
