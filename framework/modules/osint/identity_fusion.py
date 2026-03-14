"""
RedTeam Framework - Module: osint/identity_fusion
Flagship 9-stage SOCMINT investigation pipeline with resilient multi-tool orchestration.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from framework.modules.base import BaseModule, Finding, ModuleResult, Severity


@dataclass
class ToolSpec:
    name: str
    binary: str
    command: List[str]
    stage: str


@dataclass
class ToolExecResult:
    tool: str
    stage: str
    status: str
    command: str
    return_code: int
    error: str = ""


EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_REGEX = re.compile(r"https?://[^\s\]\)>'\"]+")
USERNAME_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{3,32}\b")


FRAMEWORK_SOCMINT_TOOLS = [
    "sherlock", "maigret", "holehe", "theHarvester", "spiderfoot", "PhoneInfoga",
]

EXTRA_SOCMINT_TOOLS_40 = [
    "socialscan", "ghunt", "twint", "instaloader", "toutatis", "sn0int", "osrframework", "h8mail",
    "dehashed-cli", "blackbird", "whatsmyname", "nexfil", "social-analyzer", "seekr", "namechk",
    "checkusernames", "snoop", "username-anarchy", "profil3r", "recon-ng", "metagoofil", "creepy",
    "gitfive", "dnstwist", "intelx", "haveibeenpwned-cli", "emailrep", "hunterio-cli", "skymem",
    "linkedin2username", "sherlockeye", "maigret-web", "socid-extractor", "waybackpack", "octosuite",
    "googlesearch-cli", "clearbit-cli", "fullcontact-cli", "pipl-cli", "breachdirectory",
]

PIPELINE_TOOLS_48 = {
    "B_username_sweep": [
        "sherlock", "maigret", "nexfil", "blackbird", "socialscan", "whatsmyname", "social-analyzer",
        "checkusernames", "namechk", "snoop", "username-anarchy", "osrframework", "seekr", "profil3r",
    ],
    "C_email_pivot": [
        "holehe", "h8mail", "emailrep", "emailfinder", "ignorant", "breach-parse", "dehashed-cli",
    ],
    "D_social_deep_dive": ["instaloader", "toutatis", "twint", "tinfoleak", "socid-extractor"],
    "E_domain_intel": ["theHarvester", "spiderfoot", "metagoofil", "dnstwist", "linkedin2username", "crosslinked"],
    "F_code_and_secrets": ["gitfive", "octosuite", "trufflehog", "gitleaks", "gitrecon"],
    "G_phone_osint": ["phoneinfoga"],
    "H_darkweb_breach": ["pwndb-cli", "intelx"],
    "I_geolocation_metadata": ["creepy", "waybackpack", "ghunt", "sn0int", "recon-ng", "buster", "osintgram"],
}


class IdentityFusionModule(BaseModule):
    def info(self) -> Dict[str, Any]:
        return {
            "name": "identity_fusion",
            "description": "9-stage SOCMINT fusion pipeline with resilient multi-tool fallback and multi-format export.",
            "author": "RTF Core Team",
            "category": "osint",
            "version": "3.0",
            "references": [
                "https://github.com/sherlock-project/sherlock",
                "https://github.com/soxoj/maigret",
                "https://github.com/laramies/theHarvester",
                "https://github.com/megadose/holehe",
            ],
        }

    def _declare_options(self) -> None:
        self._register_option("username", "Seed username", required=False, default="")
        self._register_option("email", "Seed email", required=False, default="")
        self._register_option("full_name", "Seed full name", required=False, default="")
        self._register_option("domain", "Seed domain", required=False, default="")
        self._register_option("phone", "Seed phone number", required=False, default="")
        self._register_option("max_entities", "Max entities retained per type", required=False, default=400, type=int)
        self._register_option("timeout", "Per-tool timeout (s)", required=False, default=180, type=int)
        self._register_option("enable_stages", "Comma-separated stages e.g. B,C,D,E,F,G,H,I,J,K", required=False, default="B,C,D,E,F,G,H,I,J,K")
        self._register_option("output_format", "json,csv,xlsx,pdf,html", required=False, default="json", choices=["json", "csv", "xlsx", "pdf", "html"])
        self._register_option("output_file", "Output file path", required=False, default="")

    def validate(self) -> None:
        super().validate()
        if not any([self.get("username"), self.get("email"), self.get("full_name"), self.get("domain"), self.get("phone")]):
            raise ValueError("At least one seed is required: username/email/full_name/domain/phone")

    async def run(self) -> ModuleResult:
        username = self.get("username")
        email = self.get("email")
        full_name = self.get("full_name")
        domain = self.get("domain")
        phone = self.get("phone")
        timeout = self.get("timeout")
        max_entities = self.get("max_entities")

        enabled_tokens = {x.strip().upper() for x in self.get("enable_stages").split(",") if x.strip()}

        entities: Dict[str, Set[str]] = {
            "usernames": set([username] if username else []),
            "emails": set([email] if email else []),
            "names": set([full_name] if full_name else []),
            "domains": set([domain] if domain else []),
            "phones": set([phone] if phone else []),
            "urls": set(),
            "mentions": set(),
        }

        stage_plans = self._build_stage_plans(username, email, full_name, domain, phone)
        executions: List[ToolExecResult] = []
        raw_events: List[Dict[str, Any]] = []

        for stage_name, tools in stage_plans.items():
            stage_letter = stage_name.split("_")[0]
            if stage_letter not in enabled_tokens:
                continue

            for spec in tools:
                rendered_cmd = self._render_command(spec.command, entities)
                if not rendered_cmd:
                    executions.append(ToolExecResult(spec.name, stage_name, "skipped", "", -1, "missing required seed for command"))
                    continue

                if not self._tool_exists(spec.binary):
                    executions.append(ToolExecResult(spec.name, stage_name, "missing", " ".join(rendered_cmd), -1, "binary not found"))
                    continue

                stdout, stderr, rc = await self.run_command_async(rendered_cmd, timeout=timeout)
                status = "ok" if rc == 0 else "error"
                executions.append(ToolExecResult(spec.name, stage_name, status, " ".join(rendered_cmd), rc, stderr[:500]))

                parsed = self._parse_universal(stdout)
                self._merge_entities(entities, parsed, max_entities)
                raw_events.append({
                    "tool": spec.name,
                    "stage": stage_name,
                    "status": status,
                    "stdout_preview": stdout[:2000],
                    "stderr_preview": stderr[:500],
                    "parsed": parsed,
                })

        if "J" in enabled_tokens:
            correlation = self._correlate(entities)
        else:
            correlation = {"confidence": [], "graph_edges": []}

        report = {
            "pipeline": {
                "stages": ["B", "C", "D", "E", "F", "G", "H", "I", "J", "K"],
                "framework_tools": FRAMEWORK_SOCMINT_TOOLS,
                "extra_tools_40": EXTRA_SOCMINT_TOOLS_40,
                "requested_pipeline_tools": PIPELINE_TOOLS_48,
            },
            "seed": {
                "username": username,
                "email": email,
                "full_name": full_name,
                "domain": domain,
                "phone": phone,
            },
            "summary": {
                "tools_total": len(executions),
                "tools_ok": len([e for e in executions if e.status == "ok"]),
                "tools_missing": len([e for e in executions if e.status == "missing"]),
                "tools_error": len([e for e in executions if e.status == "error"]),
                "entities_total": {k: len(v) for k, v in entities.items()},
            },
            "entities": {k: sorted(v) for k, v in entities.items()},
            "correlation": correlation,
            "executions": [e.__dict__ for e in executions],
            "events": raw_events,
            "generated_at": datetime.utcnow().isoformat(),
        }

        output_file = self._export_report(report)

        findings: List[Finding] = []
        for u in sorted(entities["urls"]):
            findings.append(self.make_finding(
                title="Identity footprint URL discovered",
                target=u,
                severity=Severity.INFO,
                description="Pivoted mention/profile URL extracted in Identity Fusion pipeline",
                evidence={"url": u},
                tags=["osint", "socmint", "identity_fusion"],
            ))

        return ModuleResult(
            success=True,
            output={
                "output_file": output_file,
                "summary": report["summary"],
                "entities": report["entities"],
                "pipeline_tools": PIPELINE_TOOLS_48,
            },
            findings=findings,
            raw_output=json.dumps(report)[:4000],
        )

    def _build_stage_plans(self, username: str, email: str, full_name: str, domain: str, phone: str) -> Dict[str, List[ToolSpec]]:
        return {
            "B_username_sweep": [
                ToolSpec("sherlock", "sherlock", ["sherlock", "{username}", "--print-found"], "B_username_sweep"),
                ToolSpec("maigret", "maigret", ["maigret", "{username}", "--no-color"], "B_username_sweep"),
                ToolSpec("blackbird", "blackbird", ["blackbird", "-u", "{username}"], "B_username_sweep"),
                ToolSpec("socialscan", "socialscan", ["socialscan", "{username}"], "B_username_sweep"),
                ToolSpec("nexfil", "nexfil", ["nexfil", "-u", "{username}"], "B_username_sweep"),
            ],
            "C_email_pivot": [
                ToolSpec("holehe", "holehe", ["holehe", "{email}"], "C_email_pivot"),
                ToolSpec("h8mail", "h8mail", ["h8mail", "-t", "{email}", "-q"], "C_email_pivot"),
                ToolSpec("emailrep", "emailrep", ["emailrep", "{email}"], "C_email_pivot"),
            ],
            "D_social_deep_dive": [
                ToolSpec("instaloader", "instaloader", ["instaloader", "{username}"], "D_social_deep_dive"),
                ToolSpec("twint", "twint", ["twint", "-u", "{username}"], "D_social_deep_dive"),
                ToolSpec("toutatis", "toutatis", ["toutatis", "{username}"], "D_social_deep_dive"),
            ],
            "E_domain_intel": [
                ToolSpec("theHarvester", "theHarvester", ["theHarvester", "-d", "{domain}", "-b", "all", "-l", "300"], "E_domain_intel"),
                ToolSpec("spiderfoot", "spiderfoot", ["spiderfoot", "-s", "{domain}"], "E_domain_intel"),
                ToolSpec("dnstwist", "dnstwist", ["dnstwist", "{domain}"], "E_domain_intel"),
            ],
            "F_code_and_secrets": [
                ToolSpec("gitfive", "gitfive", ["gitfive", "user", "{username}"], "F_code_and_secrets"),
                ToolSpec("trufflehog", "trufflehog", ["trufflehog", "github", "--repo", "https://github.com/{username}"], "F_code_and_secrets"),
                ToolSpec("gitleaks", "gitleaks", ["gitleaks", "git", "https://github.com/{username}", "--no-git"], "F_code_and_secrets"),
            ],
            "G_phone_osint": [
                ToolSpec("phoneinfoga", "phoneinfoga", ["phoneinfoga", "scan", "-n", "{phone}"], "G_phone_osint"),
            ],
            "H_darkweb_breach": [
                ToolSpec("intelx", "intelx", ["intelx", "search", "{email}"], "H_darkweb_breach"),
                ToolSpec("pwndb-cli", "pwndb-cli", ["pwndb-cli", "{email}"], "H_darkweb_breach"),
            ],
            "I_geolocation_metadata": [
                ToolSpec("ghunt", "ghunt", ["ghunt", "email", "{email}"], "I_geolocation_metadata"),
                ToolSpec("sn0int", "sn0int", ["sn0int", "-q", "{username}"], "I_geolocation_metadata"),
                ToolSpec("recon-ng", "recon-ng", ["recon-ng", "-w", "default", "-m", "recon/domains-hosts/bing_domain_web", "-o", "SOURCE", "{domain}", "-x"], "I_geolocation_metadata"),
                ToolSpec("osintgram", "osintgram", ["osintgram", "{username}"], "I_geolocation_metadata"),
            ],
        }

    def _render_command(self, template: List[str], entities: Dict[str, Set[str]]) -> List[str]:
        token_map = {
            "{username}": self._first_or_empty(entities["usernames"]),
            "{email}": self._first_or_empty(entities["emails"]),
            "{full_name}": self._first_or_empty(entities["names"]),
            "{domain}": self._first_or_empty(entities["domains"]),
            "{phone}": self._first_or_empty(entities["phones"]),
        }
        rendered: List[str] = []
        for part in template:
            if part in token_map:
                value = token_map[part]
                if not value:
                    return []
                rendered.append(value)
            elif "{username}" in part:
                value = token_map["{username}"]
                if not value:
                    return []
                rendered.append(part.replace("{username}", value))
            else:
                rendered.append(part)
        return rendered

    def _tool_exists(self, binary: str) -> bool:
        try:
            from shutil import which
            return which(binary) is not None
        except Exception:
            return False

    def _parse_universal(self, text: str) -> Dict[str, List[str]]:
        usernames = set()
        names = set()
        mentions = set()

        for line in text.splitlines():
            line_l = line.lower()
            if any(k in line_l for k in ["mention", "profile", "account", "username", "handle"]):
                mentions.add(line.strip())
            if "name" in line_l:
                names.update(t for t in USERNAME_REGEX.findall(line) if any(c.isalpha() for c in t))
            if any(k in line_l for k in ["found", "exists", "valid", "user"]):
                usernames.update(t for t in USERNAME_REGEX.findall(line) if self._username_filter(t))

        return {
            "usernames": sorted(usernames),
            "emails": sorted(set(EMAIL_REGEX.findall(text))),
            "urls": sorted(set(URL_REGEX.findall(text))),
            "mentions": sorted(mentions),
            "names": sorted({n.replace("_", " ").replace("-", " ") for n in names if len(n) > 3}),
            "domains": sorted({e.split("@")[-1] for e in EMAIL_REGEX.findall(text)}),
            "phones": sorted(set(re.findall(r"\+?\d[\d\-\s\(\)]{6,}\d", text))),
        }

    def _username_filter(self, token: str) -> bool:
        if token.isdigit() or token.startswith("http") or "@" in token:
            return False
        bad = {"true", "false", "found", "valid", "user", "name", "email", "domain", "profile"}
        return token.lower() not in bad and 3 <= len(token) <= 32

    def _merge_entities(self, entities: Dict[str, Set[str]], parsed: Dict[str, List[str]], max_entities: int) -> None:
        for key, values in parsed.items():
            if key in entities:
                entities[key].update(values)
                entities[key] = set(sorted(entities[key])[:max_entities])

    def _first_or_empty(self, values: Set[str]) -> str:
        return sorted(values)[0] if values else ""

    def _correlate(self, entities: Dict[str, Set[str]]) -> Dict[str, Any]:
        confidence = []
        graph_edges = []

        for user in sorted(entities["usernames"]):
            score = 0.2
            linked = []
            for email in entities["emails"]:
                if user.lower() in email.lower():
                    score += 0.35
                    linked.append(email)
            for url in entities["urls"]:
                if user.lower() in url.lower():
                    score += 0.25
                    linked.append(url)
            confidence.append({"username": user, "score": round(min(score, 0.99), 3), "linked": linked[:20]})

        for email in entities["emails"]:
            domain = email.split("@")[-1]
            graph_edges.append({"from": email, "to": domain, "rel": "belongs_to_domain"})

        for user in entities["usernames"]:
            for url in entities["urls"]:
                if user.lower() in url.lower():
                    graph_edges.append({"from": user, "to": url, "rel": "appears_in_url"})

        return {"confidence": confidence, "graph_edges": graph_edges[:2000]}

    def _export_report(self, report: Dict[str, Any]) -> str:
        fmt = self.get("output_format")
        output_file = self.get("output_file")
        path = Path(output_file) if output_file else Path("data") / f"identity_fusion_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        path.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "json":
            path.write_text(json.dumps(report, indent=2), encoding="utf-8")
            return str(path)

        rows = self._flatten_rows(report)

        if fmt == "csv":
            with path.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["type", "value"])
                writer.writeheader()
                writer.writerows(rows)
            return str(path)

        if fmt == "xlsx":
            try:
                from openpyxl import Workbook  # type: ignore
                wb = Workbook()
                ws = wb.active
                ws.title = "identity_fusion"
                ws.append(["type", "value"])
                for row in rows:
                    ws.append([row["type"], row["value"]])
                wb.save(str(path))
                return str(path)
            except Exception:
                fallback = path.with_suffix(".json")
                fallback.write_text(json.dumps(report, indent=2), encoding="utf-8")
                return str(fallback)

        if fmt == "pdf":
            try:
                from reportlab.lib.pagesizes import letter  # type: ignore
                from reportlab.pdfgen import canvas  # type: ignore
                c = canvas.Canvas(str(path), pagesize=letter)
                y = 760
                c.drawString(40, y, "Identity Fusion Report")
                y -= 20
                for row in rows[:350]:
                    c.drawString(40, y, f"{row['type']}: {row['value'][:110]}")
                    y -= 14
                    if y < 40:
                        c.showPage()
                        y = 760
                c.save()
                return str(path)
            except Exception:
                fallback = path.with_suffix(".json")
                fallback.write_text(json.dumps(report, indent=2), encoding="utf-8")
                return str(fallback)

        if fmt == "html":
            html = [
                "<html><head><meta charset='utf-8'><title>Identity Fusion Report</title></head><body>",
                "<h1>Identity Fusion Report</h1>",
                "<h2>Summary</h2>",
                f"<pre>{json.dumps(report.get('summary', {}), indent=2)}</pre>",
                "<h2>Entities</h2>",
                f"<pre>{json.dumps(report.get('entities', {}), indent=2)}</pre>",
                "<h2>Executions</h2>",
                f"<pre>{json.dumps(report.get('executions', []), indent=2)[:50000]}</pre>",
                "</body></html>",
            ]
            path.write_text("\n".join(html), encoding="utf-8")
            return str(path)

        fallback = path.with_suffix(".json")
        fallback.write_text(json.dumps(report, indent=2), encoding="utf-8")
        return str(fallback)

    def _flatten_rows(self, report: Dict[str, Any]) -> List[Dict[str, str]]:
        rows: List[Dict[str, str]] = []
        for kind, values in report.get("entities", {}).items():
            for value in values:
                rows.append({"type": kind, "value": str(value)})
        return rows
