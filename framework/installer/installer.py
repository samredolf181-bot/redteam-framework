"""
RedTeam Framework - Python Installer
Replicates and extends the original ultimate_kali_redteam_installer.sh
with parallel execution, progress tracking, and error recovery.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from framework.core.config import config
from framework.core.logger import get_logger
from framework.registry.tool_registry import tool_registry, TOOL_CATALOGUE, InstallType, ToolCategory

log = get_logger("rtf.installer")


@dataclass
class InstallResult:
    name: str
    success: bool
    error: str = ""
    skipped: bool = False


# ── All GitHub repos from original installer + cleaned_tools_list ────────────────────────
GITHUB_REPOS: Dict[str, List[str]] = {
    "osint": [
        "https://github.com/sherlock-project/sherlock",
        "https://github.com/smicallef/spiderfoot",
        "https://github.com/laramies/theHarvester",
        "https://github.com/mxrch/GHunt",
        "https://github.com/qeeqbox/social-analyzer",
        "https://github.com/sundowndev/PhoneInfoga",
        "https://github.com/megadose/holehe",
        "https://github.com/p1ngul1n0/Blackbird",
        "https://github.com/soxoj/maigret",
        "https://github.com/Datalux/Osintgram",
        "https://github.com/lanmaster53/recon-ng",
        "https://github.com/BrsDincer/Dark_OSINT_AI",
        "https://github.com/s0md3v/Photon",
        "https://github.com/graniet/operative-framework",
    ],
    "active_directory": [
        "https://github.com/SpecterOps/BloodHound",
        "https://github.com/PowerShellMafia/PowerSploit",
        "https://github.com/GhostPack/Rubeus",
        "https://github.com/GhostPack/Seatbelt",
        "https://github.com/GhostPack/SharpUp",
        "https://github.com/GhostPack/Certify",
        "https://github.com/dirkjanm/krbrelayx",
        "https://github.com/ShutdownRepo/pywhisker",
        "https://github.com/ly4k/Certipy",
        "https://github.com/S3cur3Th1sSh1t/WinPwn",
    ],
    "c2": [
        "https://github.com/BishopFox/sliver",
        "https://github.com/BC-SECURITY/Empire",
        "https://github.com/HavocFramework/Havoc",
        "https://github.com/cobbr/Covenant",
        "https://github.com/MythicMeta/Mythic",
        "https://github.com/jm33-m0/emp3r0r",
        "https://github.com/nil0x42/phpsploit",
    ],
    "recon": [
        "https://github.com/six2dez/reconftw",
        "https://github.com/yogeshojha/rengine",
        "https://github.com/1N3/Sn1per",
        "https://github.com/Tib3rius/AutoRecon",
        "https://github.com/ChrisTravers/recon-ng",
        "https://github.com/Security-Tools-Alliance/rengine-ng",
        "https://github.com/owasp-amass/amass",
        "https://github.com/skavngr/rapidscan",
        "https://github.com/Gowtham-Darkseid/AutoPentestX",
    ],
    "cloud": [
        "https://github.com/RhinoSecurityLabs/pacu",
        "https://github.com/nccgroup/ScoutSuite",
        "https://github.com/aquasecurity/trivy",
        "https://github.com/toniblyx/prowler",
        "https://github.com/andresriancho/enumerate-iam",
    ],
    "web": [
        "https://github.com/OWASP/joomscan",
        "https://github.com/wpscanteam/wpscan",
        "https://github.com/s0md3v/XSStrike",
        "https://github.com/hahwul/dalfox",
        "https://github.com/commixproject/commix",
        "https://github.com/sqlmapproject/sqlmap",
        "https://github.com/Tuhinshubhra/CMSeek",
        "https://github.com/Tuhinshubhra/RED_HAWK",
        "https://github.com/xmendez/wfuzz",
        "https://github.com/SamJoan/droopescan",
        "https://github.com/immunIT/drupwn",
        "https://github.com/UnaPibaGeek/ctfr",
        "https://github.com/urbanadventurer/WhatWeb",
        "https://github.com/flipkart-incubator/Astra",
        "https://github.com/swisskyrepo/SSRFmap",
        "https://github.com/koutto/jok3r",
        "https://github.com/OWASP/Nettacker",
        "https://github.com/beefproject/beef",
        "https://github.com/berylliumsec/nebula",
    ],
    "reverse_engineering": [
        "https://github.com/radareorg/radare2",
        "https://github.com/NationalSecurityAgency/ghidra",
        "https://github.com/rizinorg/rizin",
    ],
    "wireless": [
        "https://github.com/wifiphisher/wifiphisher",
        "https://github.com/derv82/wifite2",
        "https://github.com/ZerBea/hcxdumptool",
        "https://github.com/ZerBea/hcxtools",
    ],
    "exploit": [
        "https://github.com/rapid7/metasploit-framework",
        "https://github.com/NullArray/AutoSploit",
        "https://github.com/greenbone/openvas-scanner",
        "https://github.com/cyberark/kubesploit",
        "https://github.com/MobSF/Mobile-Security-Framework-MobSF",
        "https://github.com/offensive-security/exploitdb",
    ],
    "crypto": [
        "https://github.com/hashcat/hashcat",
        "https://github.com/openwall/john",
        "https://github.com/vanhauser-thc/thc-hydra",
        "https://github.com/t3l3machus/psudohash",
        "https://github.com/ignis-sec/Pwdb-Public",
        "https://github.com/duyet/bruteforce-database",
        "https://github.com/HenryLok0/AutoPassCrack",
        "https://github.com/agusmakmun/Python-Wordlist-Generator",
    ],
    "labs": [
        "https://github.com/digininja/DVWA",
        "https://github.com/OWASP/Juice-Shop",
        "https://github.com/vulhub/vulhub",
        "https://github.com/Orange-Cyberdefense/GOAD",
        "https://github.com/kubernetes/minikube",
    ],
    "wordlists": [
        "https://github.com/danielmiessler/SecLists",
        "https://github.com/swisskyrepo/PayloadsAllTheThings",
        "https://github.com/assetnote/wordlists",
        "https://github.com/fuzzdb-project/fuzzdb",
        "https://github.com/drtychai/wordlists",
    ],
    "misc": [
        "https://github.com/The-Art-of-Hacking/h4cker",
        "https://github.com/nmap/nmap",
        "https://github.com/nmap/ncrack",
        "https://github.com/ncsa/ssh-auditor",
        "https://github.com/x90skysn3k/brutespray",
        "https://github.com/1N3/BruteX",
        "https://github.com/ail-project/ail-framework",
        "https://github.com/chopicalqui/KaliIntelligenceSuite",
    ],
}

APT_PACKAGES: List[str] = [
    # Core deps
    "git", "curl", "wget", "unzip", "jq", "build-essential", "make",
    "python3", "python3-pip", "pipx", "python3-venv",
    "golang-go", "cargo",
    "docker.io", "docker-compose",
    # Scanning
    "nmap", "masscan", "netcat-traditional",
    # Exploitation
    "hashcat", "john", "hydra", "sqlmap",
    # Network analysis
    "wireshark", "tcpdump", "tshark",
    # Active Directory
    "neo4j", "bloodhound", "impacket-scripts", "crackmapexec", "evil-winrm",
    # Languages
    "default-jdk", "npm",
    # Databases
    "redis-server", "postgresql",
    # Wireless
    "aircrack-ng", "bettercap", "hcxtools", "hcxdumptool", "wifite",
    # Reverse engineering
    "ghidra", "radare2", "cutter", "binwalk", "foremost",
    # GPU cracking
    "hashcat-utils", "ocl-icd-libopencl1",
    # Misc
    "nikto", "gobuster",
]

GO_TOOLS: List[str] = [
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "github.com/projectdiscovery/katana/cmd/katana@latest",
    "github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "github.com/projectdiscovery/tlsx/cmd/tlsx@latest",
    "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
    "github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest",
    "github.com/projectdiscovery/uncover/cmd/uncover@latest",
    "github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest",
    "github.com/tomnomnom/assetfinder@latest",
    "github.com/tomnomnom/httprobe@latest",
    "github.com/tomnomnom/waybackurls@latest",
    "github.com/tomnomnom/gf@latest",
    "github.com/ffuf/ffuf/v2@latest",
    "github.com/OJ/gobuster/v3@latest",
    "github.com/lc/gau/v2/cmd/gau@latest",
    "github.com/hakluke/hakrawler@latest",
    "github.com/jaeles-project/gospider@latest",
    "github.com/owasp-amass/amass/v4/...@latest",
    "github.com/hahwul/dalfox/v2@latest",
    "github.com/ropnop/kerbrute@latest",
]

RUST_TOOLS: List[str] = [
    "feroxbuster",
    "rustscan",
    "ripgrep",
    "fd-find",
    "xh",
    "bat",
    "cargo-update",
]

PIPX_TOOLS: List[str] = [
    "arjun",
    "paramspider",
    "trufflehog",
    "gitleaks",
    "holehe",
    "social-analyzer",
    "wafw00f",
    "bloodhound",
]


GO_FALLBACKS: Dict[str, List[List[str]]] = {
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest": [["go", "install", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"]],
    "github.com/projectdiscovery/httpx/cmd/httpx@latest": [["go", "install", "github.com/projectdiscovery/httpx/cmd/httpx@latest"]],
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest": [["go", "install", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"]],
}

PIPX_FALLBACKS: Dict[str, List[List[str]]] = {
    "social-analyzer": [["pipx", "install", "social-analyzer", "--force"], ["pipx", "install", "social-analyzer", "--pip-args", "--upgrade", "--force"]],
    "holehe": [["pipx", "install", "holehe", "--force"], ["python3", "-m", "pip", "install", "--user", "holehe"]],
    "bloodhound": [["pipx", "install", "bloodhound", "--force"], ["python3", "-m", "pip", "install", "--user", "bloodhound"]],
}

# Identity-fusion supportive tooling
PIPX_TOOLS.extend([
    "instaloader",
    "twint",
    "h8mail",
    "emailrep",
    "waybackpack",
    "metagoofil",
    "crosslinked",
    "socialscan",
    "linkylady",
])

GITHUB_REPOS.setdefault("osint", []).extend([
    "https://github.com/thewhiteh4t/nexfil",
    "https://github.com/sundowndev/phoneinfoga",
    "https://github.com/p1ngul1n0/blackbird",
    "https://github.com/soxoj/maigret",
])

if "libimage-exiftool-perl" not in APT_PACKAGES:
    APT_PACKAGES.append("libimage-exiftool-perl")



class Installer:
    """
    Framework installer. Replaces the monolithic bash installer while
    maintaining 100% functional parity and adding:
    - Async parallel cloning
    - Fine-grained error recovery
    - Progress reporting
    - Registry integration
    """

    def __init__(self, base_dir: Optional[str] = None):
        self._base = Path(base_dir or config.get("base_dir"))
        self._tools_dir = Path(config.get("tools_dir"))
        self._wordlists_dir = Path(config.get("wordlists_dir"))
        self._payloads_dir = Path(config.get("payloads_dir"))
        self._labs_dir = Path(config.get("labs_dir"))
        self._data_dir = Path(config.get("data_dir"))
        self._logs_dir = Path(config.get("logs_dir"))
        self._scripts_dir = Path(config.get("scripts_dir"))
        self._results: List[InstallResult] = []
        self._failed_commands: List[Dict[str, Any]] = []

    # ── main entry ────────────────────────────────────────────────────

    async def install_all(
        self,
        skip_apt: bool = False,
        skip_go: bool = False,
        skip_rust: bool = False,
        skip_python: bool = False,
        skip_repos: bool = False,
        categories: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Run the full installer pipeline."""
        self._ensure_dirs()
        log.info("═" * 60)
        log.info("  RedTeam Framework — Full Installer")
        log.info("═" * 60)

        # System prep
        if not skip_apt:
            await self.install_apt_packages()

        # Language ecosystems
        if not skip_go:
            await self.install_go_tools()
        if not skip_rust:
            await self.install_rust_tools()
        if not skip_python:
            await self.install_python_tools()

        # Git repos (parallel)
        if not skip_repos:
            target_categories = categories or list(GITHUB_REPOS.keys())
            await self.install_github_repos(categories=target_categories)

        # Nuclei templates
        await self.install_nuclei_templates()

        # Generate updater script
        self._create_updater_script()
        # Generate tool index
        self._create_tool_index()
        # Create vuln db
        self._create_vuln_db()
        # Generate recon pipeline script
        self._create_recon_pipeline()

        # Recovery helpers
        self._create_recovery_script()

        # Summary
        ok = sum(1 for r in self._results if r.success)
        fail = sum(1 for r in self._results if not r.success and not r.skipped)
        skipped = sum(1 for r in self._results if r.skipped)
        summary = {
            "total": len(self._results),
            "success": ok,
            "failed": fail,
            "skipped": skipped,
        }
        log.info(f"Installation complete: {ok} ok / {fail} failed / {skipped} skipped")
        return summary

    # ── APT ───────────────────────────────────────────────────────────

    async def install_apt_packages(self) -> List[InstallResult]:
        log.info("Installing APT packages")
        results = []
        # Update first
        await self._run(["sudo", "apt", "update", "-y"])
        # Install all in one call (faster)
        cmd = ["sudo", "apt", "install", "-y"] + APT_PACKAGES
        ok, err = await self._run(cmd, timeout=600)
        if ok:
            for pkg in APT_PACKAGES:
                r = InstallResult(pkg, True)
                results.append(r)
                self._results.append(r)
        else:
            # Retry individually on failure
            for pkg in APT_PACKAGES:
                ok, err = await self._run(["sudo", "apt", "install", "-y", pkg], timeout=120)
                r = InstallResult(pkg, ok, err)
                results.append(r)
                self._results.append(r)
                if not ok:
                    log.warning(f"  APT: {pkg} failed: {err[:80]}")

        # Enable docker
        await self._run(["sudo", "systemctl", "enable", "docker"])
        await self._run(["sudo", "systemctl", "start", "docker"])
        await self._run(["pipx", "ensurepath"])
        return results

    # ── Go ────────────────────────────────────────────────────────────

    async def install_go_tools(self) -> List[InstallResult]:
        if not shutil.which("go"):
            log.warning("go not found — skipping Go tools")
            return []
        log.info(f"Installing {len(GO_TOOLS)} Go tools")
        # Slight speed boost with higher concurrency + retries
        results = await self._parallel_run(
            [["go", "install", t] for t in GO_TOOLS],
            names=GO_TOOLS,
            concurrency=8,
            timeout=300,
            retries=1,
        )

        for tool, result in zip(GO_TOOLS, results):
            if not result.success:
                fallback_cmds = GO_FALLBACKS.get(tool, [])
                for fb in fallback_cmds:
                    ok, err = await self._run(fb, timeout=300)
                    if ok:
                        result = InstallResult(tool, True, "")
                        break
                    self._record_failure(tool, fb, err)
            if not result.success:
                self._record_failure(tool, ["go", "install", tool], result.error)
            self._results.append(result)
        return results

    # ── Rust ──────────────────────────────────────────────────────────

    async def install_rust_tools(self) -> List[InstallResult]:
        if not shutil.which("cargo"):
            log.warning("cargo not found — skipping Rust tools")
            return []
        log.info(f"Installing {len(RUST_TOOLS)} Rust tools")
        results = await self._parallel_run(
            [["cargo", "install", t] for t in RUST_TOOLS],
            names=RUST_TOOLS,
            concurrency=3,
            timeout=600,
        )
        for r in results:
            self._results.append(r)
        return results

    # ── Python / pipx ─────────────────────────────────────────────────

    async def install_python_tools(self) -> List[InstallResult]:
        if not shutil.which("pipx"):
            log.warning("pipx not found — skipping pipx tools")
            return []
        log.info(f"Installing {len(PIPX_TOOLS)} Python/pipx tools")
        results = await self._parallel_run(
            [["pipx", "install", t, "--force"] for t in PIPX_TOOLS],
            names=PIPX_TOOLS,
            concurrency=6,
            timeout=300,
            retries=1,
        )
        for tool, result in zip(PIPX_TOOLS, results):
            if not result.success:
                for fb in PIPX_FALLBACKS.get(tool, []):
                    ok, err = await self._run(fb, timeout=300)
                    if ok:
                        result = InstallResult(tool, True, "")
                        break
                    self._record_failure(tool, fb, err)
            if not result.success:
                self._record_failure(tool, ["pipx", "install", tool, "--force"], result.error)
            self._results.append(result)
        return results

    # ── GitHub repos ──────────────────────────────────────────────────

    async def install_github_repos(
        self, categories: Optional[List[str]] = None
    ) -> Dict[str, List[InstallResult]]:
        all_results: Dict[str, List[InstallResult]] = {}
        target_cats = categories or list(GITHUB_REPOS.keys())
        for cat in target_cats:
            repos = GITHUB_REPOS.get(cat, [])
            if not repos:
                continue
            log.info(f"Cloning {len(repos)} repos → {cat}")
            dest_dir = self._get_dest_dir(cat)
            dest_dir.mkdir(parents=True, exist_ok=True)
            commands = []
            names = []
            for repo_url in repos:
                repo_name = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
                dest = dest_dir / repo_name
                if dest.exists():
                    commands.append(["git", "-C", str(dest), "pull", "--ff-only"])
                else:
                    commands.append(["git", "clone", "--depth=1", repo_url, str(dest)])
                names.append(repo_name)
            results = await self._parallel_run(commands, names=names, concurrency=10, timeout=120)
            for r in results:
                self._results.append(r)
            all_results[cat] = results
        return all_results

    # ── Nuclei templates ─────────────────────────────────────────────

    async def install_nuclei_templates(self) -> InstallResult:
        log.info("Installing Nuclei templates")
        nuclei_dir = self._base / "nuclei-templates"
        if nuclei_dir.exists():
            ok, err = await self._run(["git", "-C", str(nuclei_dir), "pull", "--ff-only"], timeout=120)
        else:
            ok, err = await self._run(
                ["git", "clone", "--depth=1",
                 "https://github.com/projectdiscovery/nuclei-templates",
                 str(nuclei_dir)],
                timeout=300,
            )
        r = InstallResult("nuclei-templates", ok, err)
        self._results.append(r)
        return r

    # ── Generated scripts ─────────────────────────────────────────────

    def _create_updater_script(self) -> None:
        script = self._scripts_dir / "update-redteam-lab.sh"
        script.write_text(r"""#!/usr/bin/env bash
# Auto-generated by RedTeam Framework Installer
set -euo pipefail

BASE="$HOME/redteam-lab"
TOOLS="$BASE/tools"
WORDLISTS="$BASE/wordlists"

echo "[+] Updating system packages"
sudo apt update && sudo apt upgrade -y

echo "[+] Updating Go tools"
for pkg in $(go list -m -f '{{.Path}}' all 2>/dev/null); do
  go install "$pkg@latest" || true
done

echo "[+] Updating Rust tools"
cargo install-update -a 2>/dev/null || true

echo "[+] Updating pipx tools"
pipx upgrade-all

echo "[+] Updating git repos"
find "$TOOLS" -maxdepth 1 -type d -exec git -C {} pull --ff-only \; 2>/dev/null || true

find "$WORDLISTS" -maxdepth 1 -type d -exec git -C {} pull --ff-only \; 2>/dev/null || true

echo "[+] Updating Nuclei templates"
nuclei -update-templates 2>/dev/null || true

echo "[+] Update complete"
""")
        script.chmod(0o755)

    def _create_recon_pipeline(self) -> None:
        script = self._scripts_dir / "recon-pipeline.sh"
        script.write_text(r"""#!/usr/bin/env bash
# Auto-generated recon pipeline — Authorized testing only
set -euo pipefail

domain="${1:?Usage: recon-pipeline.sh <domain>}"
outdir="$HOME/redteam-lab/data/recon-$domain"
mkdir -p "$outdir"

echo "[*] Subdomain enumeration"
subfinder -d "$domain" -silent > "$outdir/subs.txt" 2>/dev/null || true
assetfinder "$domain" >> "$outdir/subs.txt" 2>/dev/null || true
sort -u "$outdir/subs.txt" > "$outdir/all-subs.txt"

echo "[*] HTTP probing"
httpx -l "$outdir/all-subs.txt" -silent > "$outdir/live.txt" 2>/dev/null || true

echo "[*] Port scanning"
naabu -list "$outdir/live.txt" -silent > "$outdir/ports.txt" 2>/dev/null || true

echo "[*] Nuclei scanning"
nuclei -l "$outdir/live.txt" -silent -o "$outdir/nuclei.txt" 2>/dev/null || true

echo "[*] Web crawling"
katana -list "$outdir/live.txt" -silent > "$outdir/crawl.txt" 2>/dev/null || true

echo "[*] Directory fuzzing (top-level)"
ffuf -u "https://FUZZ.$domain" \
  -w "$HOME/redteam-lab/wordlists/SecLists/Discovery/DNS/subdomains-top1million-5000.txt" \
  -mc 200,301,302 -of csv -o "$outdir/ffuf.csv" 2>/dev/null || true

echo "[+] Recon pipeline complete → $outdir"
""")
        script.chmod(0o755)

    def _create_tool_index(self) -> None:
        index = self._data_dir / "tool-index.txt"
        lines = []
        for cat, repos in GITHUB_REPOS.items():
            for repo in repos:
                name = repo.rstrip("/").split("/")[-1]
                lines.append(f"{name}\t{cat}\t{repo}")
        index.write_text("\n".join(lines))

    def _create_vuln_db(self) -> None:
        import json
        vuln_db = self._data_dir / "vuln-db.json"
        if not vuln_db.exists():
            vuln_db.write_text(json.dumps({"vulnerabilities": [], "version": "1.0"}, indent=2))

    # ── helpers ───────────────────────────────────────────────────────

    def _ensure_dirs(self) -> None:
        for d in [self._tools_dir, self._wordlists_dir, self._payloads_dir,
                  self._labs_dir, self._data_dir, self._logs_dir, self._scripts_dir]:
            d.mkdir(parents=True, exist_ok=True)

    def _get_dest_dir(self, category: str) -> Path:
        mapping = {
            "wordlists": self._wordlists_dir,
            "labs": self._labs_dir,
        }
        return mapping.get(category, self._tools_dir / category)

    @staticmethod
    async def _run(
        cmd: List[str],
        timeout: int = 180,
        cwd: Optional[str] = None,
    ) -> Tuple[bool, str]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            ok = proc.returncode == 0
            err = stderr.decode("utf-8", errors="replace").strip()[:400]
            return ok, err
        except asyncio.TimeoutError:
            return False, f"Timed out after {timeout}s"
        except Exception as exc:
            return False, str(exc)

    async def _parallel_run(
        self,
        commands: List[List[str]],
        names: Optional[List[str]] = None,
        concurrency: int = 10,
        timeout: int = 300,
        retries: int = 0,
    ) -> List[InstallResult]:
        sem = asyncio.Semaphore(concurrency)
        names = names or [" ".join(c) for c in commands]

        async def _task(cmd: List[str], name: str) -> InstallResult:
            async with sem:
                ok, err = await self._run(cmd, timeout=timeout)
                attempt = 0
                while not ok and attempt < retries:
                    attempt += 1
                    ok, err = await self._run(cmd, timeout=timeout)
                if not ok:
                    log.warning(f"  ✗ {name}: {err[:80]}")
                else:
                    log.debug(f"  ✓ {name}")
                return InstallResult(name, ok, err)

        tasks = [_task(cmd, name) for cmd, name in zip(commands, names)]
        return list(await asyncio.gather(*tasks, return_exceptions=False))

    def _record_failure(self, tool_name: str, cmd: List[str], error: str) -> None:
        self._failed_commands.append({
            "tool": tool_name,
            "cmd": cmd,
            "error": error,
        })

    def _create_recovery_script(self) -> None:
        script = self._scripts_dir / "installer-recovery.sh"
        lines = [
            "#!/usr/bin/env bash",
            "set -euo pipefail",
            "",
            "echo '[+] Running installer recovery commands'",
        ]
        for item in self._failed_commands:
            cmd = " ".join(item.get("cmd", []))
            lines.append(f"echo '[*] retry {item.get('tool')}'")
            lines.append(f"{cmd} || true")
        if not self._failed_commands:
            lines.append("echo 'No failed commands recorded in last installer run.'")
        script.write_text("\n".join(lines) + "\n")
        script.chmod(0o755)



async def run_installer(
    skip_apt: bool = False,
    skip_go: bool = False,
    skip_rust: bool = False,
    skip_python: bool = False,
    skip_repos: bool = False,
    categories: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Convenience async entry-point for the installer."""
    config.load()
    inst = Installer()
    return await inst.install_all(
        skip_apt=skip_apt,
        skip_go=skip_go,
        skip_rust=skip_rust,
        skip_python=skip_python,
        skip_repos=skip_repos,
        categories=categories,
    )
