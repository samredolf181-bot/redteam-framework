"""
RedTeam Framework - Module: osint/identity_fusion
Flagship SOCMINT module implementing a resilient 9-stage investigation pipeline
(B..K) with multi-tool pivots, deduplication, confidence scoring, and
multi-format reporting.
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


EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
URL_REGEX = re.compile(r"https?://[^\s\]\)>'\"]+")
HANDLE_REGEX = re.compile(r"\b[a-zA-Z0-9._-]{3,32}\b")


@dataclass
class PipelineTool:
    stage: str
    name: str
    binary: str
    cmd_template: List[str]


STAGE_TOOLS: Dict[str, List[Tuple[str, str, List[str]]]] = {
    # Stage B — Username sweep
    "B": [
        ("sherlock", "sherlock", ["sherlock", "{username}", "--print-found"]),
        ("maigret", "maigret", ["maigret", "{username}", "--no-color"]),
        ("nexfil", "nexfil", ["nexfil", "-u", "{username}"]),
        ("blackbird", "blackbird", ["blackbird", "-u", "{username}"]),
        ("socialscan", "socialscan", ["socialscan", "{username}"]),
        ("whatsmyname", "whatsmyname", ["whatsmyname", "{username}"]),
        ("social-analyzer", "social-analyzer", ["social-analyzer", "-u", "{username}"]),
        ("checkusernames", "checkusernames", ["checkusernames", "{username}"]),
        ("namechk", "namechk", ["namechk", "{username}"]),
        ("snoop", "snoop", ["snoop", "{username}"]),
        ("username-anarchy", "username-anarchy", ["username-anarchy", "{username}"]),
        ("osrframework", "osrframework", ["osrframework", "usufy", "-n", "{username}"]),
        ("seekr", "seekr", ["seekr", "-u", "{username}"]),
        ("profil3r", "profil3r", ["profil3r", "-u", "{username}"]),
    ],
    # Stage C — Email pivot & breach
    "C": [
        ("holehe", "holehe", ["holehe", "{email}"]),
        ("h8mail", "h8mail", ["h8mail", "-t", "{email}", "-q"]),
        ("emailrep", "emailrep", ["emailrep", "{email}"]),
        ("emailfinder", "emailfinder", ["emailfinder", "{email}"]),
        ("ignorant", "ignorant", ["ignorant", "{email}"]),
        ("breach-parse", "breach-parse", ["breach-parse", "-e", "{email}"]),
        ("dehashed-cli", "dehashed-cli", ["dehashed-cli", "search", "{email}"]),
    ],
    # Stage D — Social media deep dive
    "D": [
        ("instaloader", "instaloader", ["instaloader", "{username}"]),
        ("toutatis", "toutatis", ["toutatis", "-u", "{username}"]),
        ("twint", "twint", ["twint", "-u", "{username}"]),
        ("tinfoleak", "tinfoleak", ["tinfoleak", "-u", "{username}"]),
        ("socid-extractor", "socid-extractor", ["socid-extractor", "{username}"]),
    ],
    # Stage E — Domain intel
    "E": [
        ("theHarvester", "theHarvester", ["theHarvester", "-d", "{domain}", "-b", "all", "-l", "200"]),
        ("spiderfoot", "spiderfoot", ["spiderfoot", "-s", "{domain}"]),
        ("metagoofil", "metagoofil", ["metagoofil", "-d", "{domain}"]),
        ("dnstwist", "dnstwist", ["dnstwist", "{domain}"]),
        ("linkedin2username", "linkedin2username", ["linkedin2username", "-d", "{domain}"]),
        ("crosslinked", "crosslinked", ["crosslinked", "{domain}"]),
    ],
    # Stage F — Code/secrets
    "F": [
        ("gitfive", "gitfive", ["gitfive", "{username}"]),
        ("octosuite", "octosuite", ["octosuite", "-u", "{username}"]),
        ("trufflehog", "trufflehog", ["trufflehog", "filesystem", "."]),
        ("gitleaks", "gitleaks", ["gitleaks", "detect", "--source", "."]),
        ("gitrecon", "gitrecon", ["gitrecon", "{username}"]),
    ],
    # Stage G — Phone OSINT
    "G": [
        ("phoneinfoga", "phoneinfoga", ["phoneinfoga", "scan", "-n", "{phone}"]),
    ],
    # Stage H — Dark web/breach
    "H": [
        ("pwndb-cli", "pwndb-cli", ["pwndb-cli", "-e", "{email}"]),
        ("intelx", "intelx", ["intelx", "{email}"]),
    ],
    # Stage I — Geolocation/metadata
    "I": [
        ("creepy", "creepy", ["creepy", "-u", "{username}"]),
        ("waybackpack", "waybackpack", ["waybackpack", "{domain}"]),
        ("ghunt", "ghunt", ["ghunt", "email", "{email}"]),
        ("sn0int", "sn0int", ["sn0int", "-q", "{username}"]),
        ("recon-ng", "recon-ng", ["recon-ng", "-w", "default", "-r", "{recon_script}"]),
        ("buster", "buster", ["buster", "-u", "{username}"]),
        ("osintgram", "osintgram", ["osintgram", "{username}"]),
        ("linkylady", "linkylady", ["linkylady", "-u", "{username}"]),
    ],
}

# Additional tools relevant to SOCMINT/identity investigations beyond the 48-stage set.
EXTRA_40_TOOLSET: List[str] = [
    "spiderfoot", "osintgram", "twint", "recon-ng", "social-analyzer", "theHarvester", "namechk", "knowem",
    "peekyou-scraper", "usersearch-org-scraper", "foca", "dehashed-cli", "h8mail", "emailrep", "social-searcher-cli", "tineye-cli",
    "netlytic", "mentionmapp", "censys", "shodan", "photon", "linkylady", "phantombuster-cli", "shlink",
    "exiftool", "cybelangel-cli", "kingx-redteam-framework", "maltego", "socialscan", "nexfil", "whatsmyname", "blackbird",
    "snoop", "profil3r", "osrframework", "seekr", "maigret", "sherlock", "intelx", "ghunt",
]


class IdentityFusionModule(BaseModule):
    def info(self) -> Dict[str, Any]:
        return {
            "name": "identity_fusion",
            "description": "48-tool staged SOCMINT identity fusion with resilient execution and multi-format reporting",
            "author": "RTF Core Team",
            "category": "osint",
            "version": "3.0",
        }

    def _declare_options(self) -> None:
        self._register_option("username", "Seed username", required=False, default="")
        self._register_option("email", "Seed email", required=False, default="")
        self._register_option("full_name", "Seed full name", required=False, default="")
        self._register_option("domain", "Seed domain", required=False, default="")
        self._register_option("phone", "Optional phone pivot", required=False, default="")
        self._register_option("max_entities", "Cap entities per type", required=False, default=500, type=int)
        self._register_option("timeout", "Per-tool timeout", required=False, default=180, type=int)
        self._register_option("output_format", "json|csv|xlsx|pdf|html", required=False, default="json", choices=["json", "csv", "xlsx", "pdf", "html"])
        self._register_option("output_file", "Output path", required=False, default="")
        self._register_option("continue_on_error", "Continue when tool fails", required=False, default=True, type=bool)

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
        continue_on_error = self.get("continue_on_error")

        usernames: Set[str] = set([username] if username else [])
        emails: Set[str] = set([email] if email else [])
        names: Set[str] = set([full_name] if full_name else [])
        domains: Set[str] = set([domain] if domain else [])
        urls: Set[str] = set()
        phones: Set[str] = set([phone] if phone else [])

        tool_runs: List[Dict[str, Any]] = []
        stage_outputs: Dict[str, Any] = {}

        for stage in ["B", "C", "D", "E", "F", "G", "H", "I"]:
            stage_entities = {
                "usernames": set(),
                "emails": set(),
                "names": set(),
                "domains": set(),
                "urls": set(),
                "phones": set(),
            }
            for tool_name, binary, cmd_template in STAGE_TOOLS[stage]:
                cmd = self._render_cmd(cmd_template, usernames, emails, names, domains, phones)
                if not cmd:
                    tool_runs.append({"stage": stage, "tool": tool_name, "status": "skipped", "reason": "missing required pivot"})
                    continue
                if not self._is_tool_available(binary):
                    tool_runs.append({"stage": stage, "tool": tool_name, "status": "missing"})
                    continue

                stdout, stderr, rc = await self.run_command_async(cmd, timeout=timeout)
                parsed = self._parse_output(stdout)
                self._merge_entity_set(stage_entities, parsed)
                status = "ok" if rc == 0 else "error"
                tool_runs.append({
                    "stage": stage,
                    "tool": tool_name,
                    "status": status,
                    "return_code": rc,
                    "cmd": " ".join(cmd),
                    "stderr": stderr[:500],
                    "parsed_counts": {k: len(v) for k, v in parsed.items()},
                })

                if status == "error" and not continue_on_error:
                    raise RuntimeError(f"Tool failed with continue_on_error=False: {tool_name}")

            # stage merge into global entity graph
            usernames.update(stage_entities["usernames"])
            emails.update(stage_entities["emails"])
            names.update(stage_entities["names"])
            domains.update(stage_entities["domains"])
            urls.update(stage_entities["urls"])
            phones.update(stage_entities["phones"])

            # enforce caps
            usernames = set(list(usernames)[:max_entities])
            emails = set(list(emails)[:max_entities])
            names = set(list(names)[:max_entities])
            domains = set(list(domains)[:max_entities])
            urls = set(list(urls)[: max_entities * 4])
            phones = set(list(phones)[:max_entities])

            stage_outputs[stage] = {
                "usernames": sorted(stage_entities["usernames"]),
                "emails": sorted(stage_entities["emails"]),
                "names": sorted(stage_entities["names"]),
                "domains": sorted(stage_entities["domains"]),
                "urls": sorted(stage_entities["urls"]),
                "phones": sorted(stage_entities["phones"]),
            }

        # Stage J — Correlation, confidence scoring, deduplication
        correlated = self._stage_j_correlate(usernames, emails, names, domains, urls, phones)

        # Stage K — Reporting
        output_path = self._stage_k_export(correlated, tool_runs, stage_outputs)

        findings: List[Finding] = []
        for url in correlated["entities"]["urls"][:500]:
            findings.append(
                self.make_finding(
                    title="Identity footprint evidence",
                    target=url,
                    severity=Severity.INFO,
                    description="Identity fusion discovered public profile/mention artifact",
                    evidence={"url": url},
                    tags=["identity", "socmint", "fusion"],
                )
            )

        return ModuleResult(
            success=True,
            output={
                "output_file": output_path,
                "summary": correlated["summary"],
                "entities": correlated["entities"],
                "pipeline": {
                    "stages": ["B", "C", "D", "E", "F", "G", "H", "I", "J", "K"],
                    "runs": tool_runs,
                },
                "toolsets": {
                    "stage_pipeline_count": sum(len(v) for v in STAGE_TOOLS.values()),
                    "extra_40_count": len(EXTRA_40_TOOLSET),
                },
            },
            findings=findings,
            raw_output=json.dumps({"summary": correlated["summary"], "output_file": output_path}),
        )

    def _stage_j_correlate(
        self,
        usernames: Set[str],
        emails: Set[str],
        names: Set[str],
        domains: Set[str],
        urls: Set[str],
        phones: Set[str],
    ) -> Dict[str, Any]:
        entities = {
            "usernames": sorted(self._dedup_norm(usernames)),
            "emails": sorted(self._dedup_norm(emails)),
            "names": sorted(self._dedup_norm(names)),
            "domains": sorted(self._dedup_norm(domains)),
            "urls": sorted(self._dedup_norm(urls)),
            "phones": sorted(self._dedup_norm(phones)),
        }

        confidence = []
        for u in entities["usernames"]:
            score = 0
            if any(u in x for x in entities["urls"]):
                score += 35
            if any(u in x for x in entities["emails"]):
                score += 30
            if any(u in x for x in entities["names"]):
                score += 20
            if score == 0:
                score = 10
            confidence.append({"entity_type": "username", "value": u, "score": min(score, 100)})

        summary = {
            "generated_at": datetime.utcnow().isoformat(),
            "usernames": len(entities["usernames"]),
            "emails": len(entities["emails"]),
            "names": len(entities["names"]),
            "domains": len(entities["domains"]),
            "urls": len(entities["urls"]),
            "phones": len(entities["phones"]),
            "confidence_records": len(confidence),
        }

        return {"summary": summary, "entities": entities, "confidence": confidence}

    def _stage_k_export(self, correlated: Dict[str, Any], tool_runs: List[Dict[str, Any]], stage_outputs: Dict[str, Any]) -> str:
        payload = {
            "pipeline": {
                "name": "identity_fusion",
                "stages": ["B", "C", "D", "E", "F", "G", "H", "I", "J", "K"],
            },
            "summary": correlated["summary"],
            "entities": correlated["entities"],
            "confidence": correlated["confidence"],
            "tool_runs": tool_runs,
            "stage_outputs": stage_outputs,
            "extra_40_toolset": EXTRA_40_TOOLSET,
            "exported_at": datetime.utcnow().isoformat(),
        }

        fmt = self.get("output_format")
        explicit = self.get("output_file")
        out = Path(explicit) if explicit else Path("data") / f"identity_fusion_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        out.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "json":
            out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            return str(out)

        rows = self._flatten_rows(payload)

        if fmt == "csv":
            with out.open("w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=["type", "value"])
                writer.writeheader()
                writer.writerows(rows)
            return str(out)

        if fmt == "xlsx":
            try:
                from openpyxl import Workbook  # type: ignore
                wb = Workbook()
                ws = wb.active
                ws.title = "identity_fusion"
                ws.append(["type", "value"])
                for row in rows:
                    ws.append([row["type"], row["value"]])
                wb.save(str(out))
                return str(out)
            except Exception:
                fallback = out.with_suffix(".json")
                fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return str(fallback)

        if fmt == "pdf":
            try:
                from reportlab.lib.pagesizes import letter  # type: ignore
                from reportlab.pdfgen import canvas  # type: ignore
                c = canvas.Canvas(str(out), pagesize=letter)
                y = 760
                c.setFont("Helvetica", 11)
                c.drawString(30, y, "Identity Fusion Report")
                y -= 20
                for row in rows[:300]:
                    c.drawString(30, y, f"{row['type']}: {row['value'][:100]}")
                    y -= 14
                    if y < 40:
                        c.showPage()
                        y = 760
                c.save()
                return str(out)
            except Exception:
                fallback = out.with_suffix(".json")
                fallback.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                return str(fallback)

        if fmt == "html":
            html_rows = "\n".join(f"<tr><td>{r['type']}</td><td>{r['value']}</td></tr>" for r in rows)
            html = (
                "<html><head><title>Identity Fusion</title></head><body>"
                f"<h1>Identity Fusion Report</h1><pre>{json.dumps(correlated['summary'], indent=2)}</pre>"
                f"<table border='1'><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>{html_rows}</tbody></table>"
                "</body></html>"
            )
            out.write_text(html, encoding="utf-8")
            return str(out)

        out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return str(out)

    def _flatten_rows(self, payload: Dict[str, Any]) -> List[Dict[str, str]]:
        rows: List[Dict[str, str]] = []
        entities = payload.get("entities", {})
        for t in ["usernames", "emails", "names", "domains", "urls", "phones"]:
            for v in entities.get(t, []):
                rows.append({"type": t, "value": str(v)})
        for c in payload.get("confidence", []):
            rows.append({"type": f"confidence:{c.get('entity_type','unknown')}", "value": f"{c.get('value')}|{c.get('score')}"})
        return rows

    def _render_cmd(self, template: List[str], usernames: Set[str], emails: Set[str], names: Set[str], domains: Set[str], phones: Set[str]) -> List[str]:
        token_map = {
            "{username}": sorted(usernames)[0] if usernames else "",
            "{email}": sorted(emails)[0] if emails else "",
            "{full_name}": sorted(names)[0] if names else "",
            "{domain}": sorted(domains)[0] if domains else "",
            "{phone}": sorted(phones)[0] if phones else "",
            "{recon_script}": "",
        }
        rendered = []
        for part in template:
            if part in token_map:
                if not token_map[part]:
                    return []
                rendered.append(token_map[part])
            else:
                rendered.append(part)
        return rendered

    def _parse_output(self, text: str) -> Dict[str, Set[str]]:
        emails = set(EMAIL_REGEX.findall(text))
        urls = set(URL_REGEX.findall(text))

        usernames: Set[str] = set()
        names: Set[str] = set()
        domains: Set[str] = set()
        phones: Set[str] = set(re.findall(r"\+?[0-9][0-9\-\s]{6,}[0-9]", text))

        for token in HANDLE_REGEX.findall(text):
            t = token.strip()
            low = t.lower()
            if low in {"http", "https", "www", "found", "valid", "error", "true", "false"}:
                continue
            if "." in t and "@" not in t and not t.startswith("http") and len(t) > 4:
                domains.add(t)
            if "_" in t or "-" in t or any(c.isdigit() for c in t):
                usernames.add(t)
            elif len(t) > 3:
                names.add(t)

        for url in urls:
            try:
                dom = url.split("//", 1)[1].split("/", 1)[0]
                domains.add(dom)
            except Exception:
                pass

        return {
            "usernames": usernames,
            "emails": emails,
            "names": names,
            "domains": domains,
            "urls": urls,
            "phones": phones,
        }

    def _merge_entity_set(self, target: Dict[str, Set[str]], parsed: Dict[str, Set[str]]) -> None:
        for key in target.keys():
            target[key].update(parsed.get(key, set()))

    def _is_tool_available(self, binary: str) -> bool:
        try:
            from shutil import which
            return which(binary) is not None
        except Exception:
            return False

    def _dedup_norm(self, values: Set[str]) -> Set[str]:
        norm: Dict[str, str] = {}
        for v in values:
            raw = str(v).strip()
            if not raw:
                continue
            key = raw.lower()
            norm[key] = raw
        return set(norm.values())
