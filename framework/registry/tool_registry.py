"""
RedTeam Framework - Tool Registry
Central registry for every tool in the ecosystem.
Tracks installation state, binary paths, categories, and install methods.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

from framework.core.config import config
from framework.core.logger import get_logger

log = get_logger("rtf.registry")


class InstallType(str, Enum):
    APT = "apt"
    GO = "go"
    CARGO = "cargo"
    PIPX = "pipx"
    PIP = "pip"
    GIT = "git"
    BINARY = "binary"
    DOCKER = "docker"
    MANUAL = "manual"


class ToolCategory(str, Enum):
    RECON = "recon"
    OSINT = "osint"
    EXPLOIT = "exploit"
    AD = "active_directory"
    CLOUD = "cloud"
    WIRELESS = "wireless"
    CRYPTO = "crypto"
    C2 = "c2"
    POST = "post_exploitation"
    WEB = "web"
    RE = "reverse_engineering"
    FORENSICS = "forensics"
    LAB = "lab"
    WORDLIST = "wordlist"
    UTILITY = "utility"


@dataclass
class ToolEntry:
    name: str
    category: ToolCategory
    install_type: InstallType
    binary: str                     # binary name checked via shutil.which
    description: str = ""
    repo_url: str = ""
    install_cmd: str = ""           # e.g. "go install github.com/…@latest"
    apt_package: str = ""           # e.g. "nmap"
    installed: bool = False
    version: str = ""
    binary_path: str = ""
    last_checked: str = ""
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["category"] = self.category.value
        d["install_type"] = self.install_type.value
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ToolEntry":
        d = dict(d)
        d["category"] = ToolCategory(d.get("category", "utility"))
        d["install_type"] = InstallType(d.get("install_type", "manual"))
        d.pop("binary_path", None)
        d.pop("installed", None)
        d.pop("last_checked", None)
        return cls(**d)


# ── Master tool catalogue ─────────────────────────────────────────────────
TOOL_CATALOGUE: List[Dict[str, Any]] = [
    # ── Recon / Network ──────────────────────────────────────────────
    {"name": "nmap", "category": ToolCategory.RECON, "install_type": InstallType.APT, "binary": "nmap", "apt_package": "nmap", "description": "Network port scanner"},
    {"name": "masscan", "category": ToolCategory.RECON, "install_type": InstallType.APT, "binary": "masscan", "apt_package": "masscan", "description": "Internet-scale port scanner"},
    {"name": "naabu", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "naabu", "install_cmd": "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest", "description": "Fast port scanner by ProjectDiscovery"},
    {"name": "nuclei", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "nuclei", "install_cmd": "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "description": "Template-based vulnerability scanner"},
    {"name": "httpx", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "httpx", "install_cmd": "go install github.com/projectdiscovery/httpx/cmd/httpx@latest", "description": "HTTP toolkit"},
    {"name": "subfinder", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "subfinder", "install_cmd": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest", "description": "Subdomain enumeration"},
    {"name": "assetfinder", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "assetfinder", "install_cmd": "go install github.com/tomnomnom/assetfinder@latest", "description": "Asset discovery"},
    {"name": "amass", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "amass", "install_cmd": "go install github.com/owasp-amass/amass/v4/...@latest", "description": "In-depth attack surface mapping"},
    {"name": "katana", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "katana", "install_cmd": "go install github.com/projectdiscovery/katana/cmd/katana@latest", "description": "Web crawler"},
    {"name": "dnsx", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "dnsx", "install_cmd": "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest", "description": "DNS toolkit"},
    {"name": "tlsx", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "tlsx", "install_cmd": "go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest", "description": "TLS/SSL scanner"},
    {"name": "uncover", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "uncover", "install_cmd": "go install github.com/projectdiscovery/uncover/cmd/uncover@latest", "description": "Internet-exposed asset discovery"},
    {"name": "shuffledns", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "shuffledns", "install_cmd": "go install github.com/projectdiscovery/shuffledns/cmd/shuffledns@latest", "description": "Mass DNS brute-forcing"},
    {"name": "waybackurls", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "waybackurls", "install_cmd": "go install github.com/tomnomnom/waybackurls@latest", "description": "Fetch URLs from Wayback Machine"},
    {"name": "gau", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "gau", "install_cmd": "go install github.com/lc/gau/v2/cmd/gau@latest", "description": "Get All URLs"},
    {"name": "hakrawler", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "hakrawler", "install_cmd": "go install github.com/hakluke/hakrawler@latest", "description": "Web spider"},
    {"name": "gospider", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "gospider", "install_cmd": "go install github.com/jaeles-project/gospider@latest", "description": "Fast web spider"},
    {"name": "gf", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "gf", "install_cmd": "go install github.com/tomnomnom/gf@latest", "description": "Grep patterns helper"},
    {"name": "mapcidr", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "mapcidr", "install_cmd": "go install github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest", "description": "CIDR manipulation"},
    {"name": "interactsh-client", "category": ToolCategory.RECON, "install_type": InstallType.GO, "binary": "interactsh-client", "install_cmd": "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest", "description": "OOB interaction server client"},
    # ── Web ──────────────────────────────────────────────────────────
    {"name": "ffuf", "category": ToolCategory.WEB, "install_type": InstallType.GO, "binary": "ffuf", "install_cmd": "go install github.com/ffuf/ffuf/v2@latest", "description": "Web fuzzer"},
    {"name": "gobuster", "category": ToolCategory.WEB, "install_type": InstallType.GO, "binary": "gobuster", "install_cmd": "go install github.com/OJ/gobuster/v3@latest", "description": "Directory/DNS brute-forcing"},
    {"name": "feroxbuster", "category": ToolCategory.WEB, "install_type": InstallType.CARGO, "binary": "feroxbuster", "install_cmd": "cargo install feroxbuster", "description": "Fast directory brute-forcer"},
    {"name": "sqlmap", "category": ToolCategory.WEB, "install_type": InstallType.APT, "binary": "sqlmap", "apt_package": "sqlmap", "description": "SQL injection automation"},
    {"name": "dalfox", "category": ToolCategory.WEB, "install_type": InstallType.GO, "binary": "dalfox", "install_cmd": "go install github.com/hahwul/dalfox/v2@latest", "description": "XSS scanner"},
    {"name": "arjun", "category": ToolCategory.WEB, "install_type": InstallType.PIPX, "binary": "arjun", "install_cmd": "pipx install arjun", "description": "HTTP parameter discovery"},
    {"name": "paramspider", "category": ToolCategory.WEB, "install_type": InstallType.PIPX, "binary": "paramspider", "install_cmd": "pipx install paramspider", "description": "Parameter mining from web archives"},
    {"name": "wafw00f", "category": ToolCategory.WEB, "install_type": InstallType.PIPX, "binary": "wafw00f", "install_cmd": "pipx install wafw00f", "description": "WAF fingerprinting"},
    {"name": "nikto", "category": ToolCategory.WEB, "install_type": InstallType.APT, "binary": "nikto", "apt_package": "nikto", "description": "Web server vulnerability scanner"},
    {"name": "wpscan", "category": ToolCategory.WEB, "install_type": InstallType.GIT, "binary": "wpscan", "repo_url": "https://github.com/wpscanteam/wpscan", "description": "WordPress vulnerability scanner"},
    {"name": "commix", "category": ToolCategory.WEB, "install_type": InstallType.GIT, "binary": "commix", "repo_url": "https://github.com/commixproject/commix", "description": "Command injection exploitation"},
    # ── OSINT ────────────────────────────────────────────────────────
    {"name": "sherlock", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "sherlock", "repo_url": "https://github.com/sherlock-project/sherlock", "description": "Username enumeration"},
    {"name": "theHarvester", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "theHarvester", "repo_url": "https://github.com/laramies/theHarvester", "description": "Email/domain intelligence"},
    {"name": "spiderfoot", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "sf.py", "repo_url": "https://github.com/smicallef/spiderfoot", "description": "OSINT automation framework"},
    {"name": "holehe", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "holehe", "install_cmd": "pipx install holehe", "description": "Email account checker"},
    {"name": "maigret", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "maigret", "repo_url": "https://github.com/soxoj/maigret", "description": "Username OSINT"},
    {"name": "trufflehog", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "trufflehog", "install_cmd": "pipx install trufflehog", "description": "Secret/credential scanner"},
    {"name": "gitleaks", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "gitleaks", "install_cmd": "pipx install gitleaks", "description": "Git secret scanner"},
    {"name": "PhoneInfoga", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "phoneinfoga", "repo_url": "https://github.com/sundowndev/PhoneInfoga", "description": "Phone number OSINT"},
    # ── Active Directory ─────────────────────────────────────────────
    {"name": "bloodhound-python", "category": ToolCategory.AD, "install_type": InstallType.PIP, "binary": "bloodhound-python", "install_cmd": "pip install bloodhound", "description": "BloodHound Python ingestor"},
    {"name": "crackmapexec", "category": ToolCategory.AD, "install_type": InstallType.APT, "binary": "crackmapexec", "apt_package": "crackmapexec", "description": "AD network attacks"},
    {"name": "evil-winrm", "category": ToolCategory.AD, "install_type": InstallType.APT, "binary": "evil-winrm", "apt_package": "evil-winrm", "description": "WinRM shell"},
    {"name": "impacket-scripts", "category": ToolCategory.AD, "install_type": InstallType.APT, "binary": "GetUserSPNs.py", "apt_package": "impacket-scripts", "description": "Impacket AD tools"},
    {"name": "certipy", "category": ToolCategory.AD, "install_type": InstallType.GIT, "binary": "certipy", "repo_url": "https://github.com/ly4k/Certipy", "description": "AD Certificate Services attacks"},
    {"name": "kerbrute", "category": ToolCategory.AD, "install_type": InstallType.GO, "binary": "kerbrute", "install_cmd": "go install github.com/ropnop/kerbrute@latest", "description": "Kerberos brute-forcing"},
    # ── Crypto / Password Cracking ───────────────────────────────────
    {"name": "hashcat", "category": ToolCategory.CRYPTO, "install_type": InstallType.APT, "binary": "hashcat", "apt_package": "hashcat", "description": "GPU password cracker"},
    {"name": "john", "category": ToolCategory.CRYPTO, "install_type": InstallType.APT, "binary": "john", "apt_package": "john", "description": "John the Ripper"},
    {"name": "hydra", "category": ToolCategory.CRYPTO, "install_type": InstallType.APT, "binary": "hydra", "apt_package": "hydra", "description": "Network login brute-forcer"},
    # ── Wireless ─────────────────────────────────────────────────────
    {"name": "aircrack-ng", "category": ToolCategory.WIRELESS, "install_type": InstallType.APT, "binary": "aircrack-ng", "apt_package": "aircrack-ng", "description": "Wireless auditing suite"},
    {"name": "bettercap", "category": ToolCategory.WIRELESS, "install_type": InstallType.APT, "binary": "bettercap", "apt_package": "bettercap", "description": "Network attack framework"},
    {"name": "hcxtools", "category": ToolCategory.WIRELESS, "install_type": InstallType.APT, "binary": "hcxdumptool", "apt_package": "hcxtools", "description": "WPA/WPA2 PMKID tools"},
    # ── Cloud ─────────────────────────────────────────────────────────
    {"name": "pacu", "category": ToolCategory.CLOUD, "install_type": InstallType.GIT, "binary": "pacu", "repo_url": "https://github.com/RhinoSecurityLabs/pacu", "description": "AWS exploitation framework"},
    {"name": "scoutsuite", "category": ToolCategory.CLOUD, "install_type": InstallType.GIT, "binary": "scout", "repo_url": "https://github.com/nccgroup/ScoutSuite", "description": "Multi-cloud security auditing"},
    {"name": "trivy", "category": ToolCategory.CLOUD, "install_type": InstallType.GIT, "binary": "trivy", "repo_url": "https://github.com/aquasecurity/trivy", "description": "Container/cloud vulnerability scanner"},
    {"name": "prowler", "category": ToolCategory.CLOUD, "install_type": InstallType.GIT, "binary": "prowler", "repo_url": "https://github.com/toniblyx/prowler", "description": "AWS security checks"},
    # ── C2 ───────────────────────────────────────────────────────────
    {"name": "sliver", "category": ToolCategory.C2, "install_type": InstallType.GIT, "binary": "sliver", "repo_url": "https://github.com/BishopFox/sliver", "description": "Cross-platform C2 framework"},
    {"name": "empire", "category": ToolCategory.C2, "install_type": InstallType.GIT, "binary": "empire", "repo_url": "https://github.com/BC-SECURITY/Empire", "description": "PowerShell C2"},
    {"name": "havoc", "category": ToolCategory.C2, "install_type": InstallType.GIT, "binary": "havoc", "repo_url": "https://github.com/HavocFramework/Havoc", "description": "Havoc C2"},
    {"name": "mythic", "category": ToolCategory.C2, "install_type": InstallType.GIT, "binary": "mythic-cli", "repo_url": "https://github.com/MythicMeta/Mythic", "description": "Mythic C2 platform"},
    # ── Reverse Engineering ──────────────────────────────────────────
    {"name": "ghidra", "category": ToolCategory.RE, "install_type": InstallType.APT, "binary": "ghidra", "apt_package": "ghidra", "description": "NSA reverse engineering suite"},
    {"name": "radare2", "category": ToolCategory.RE, "install_type": InstallType.APT, "binary": "r2", "apt_package": "radare2", "description": "Reverse engineering framework"},
    {"name": "binwalk", "category": ToolCategory.RE, "install_type": InstallType.APT, "binary": "binwalk", "apt_package": "binwalk", "description": "Firmware extraction"},
    # ── Recon frameworks ─────────────────────────────────────────────
    {"name": "reconftw", "category": ToolCategory.RECON, "install_type": InstallType.GIT, "binary": "reconftw.sh", "repo_url": "https://github.com/six2dez/reconftw", "description": "Full recon automation"},
    {"name": "rengine", "category": ToolCategory.RECON, "install_type": InstallType.GIT, "binary": "rengine", "repo_url": "https://github.com/yogeshojha/rengine", "description": "Automated recon framework"},
    {"name": "sn1per", "category": ToolCategory.RECON, "install_type": InstallType.GIT, "binary": "sniper", "repo_url": "https://github.com/1N3/Sn1per", "description": "Automated pentest framework"},
    {"name": "autorecon", "category": ToolCategory.RECON, "install_type": InstallType.GIT, "binary": "autorecon", "repo_url": "https://github.com/Tib3rius/AutoRecon", "description": "Multi-threaded recon"},
    # ── Utility ───────────────────────────────────────────────────────
    {"name": "rustscan", "category": ToolCategory.UTILITY, "install_type": InstallType.CARGO, "binary": "rustscan", "install_cmd": "cargo install rustscan", "description": "Fast port scanner"},
    {"name": "ripgrep", "category": ToolCategory.UTILITY, "install_type": InstallType.CARGO, "binary": "rg", "install_cmd": "cargo install ripgrep", "description": "Fast grep"},
    {"name": "xh", "category": ToolCategory.UTILITY, "install_type": InstallType.CARGO, "binary": "xh", "install_cmd": "cargo install xh", "description": "HTTP client"},
    {"name": "wireshark", "category": ToolCategory.UTILITY, "install_type": InstallType.APT, "binary": "wireshark", "apt_package": "wireshark", "description": "Network packet analyser"},
    {"name": "tcpdump", "category": ToolCategory.UTILITY, "install_type": InstallType.APT, "binary": "tcpdump", "apt_package": "tcpdump", "description": "CLI packet capture"},
]


EXTRA_SOCMINT_TOOLS: List[Dict[str, Any]] = [
    {"name": "osintgram", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "osintgram", "repo_url": "https://github.com/Datalux/Osintgram", "description": "Instagram OSINT framework"},
    {"name": "twint", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "twint", "install_cmd": "pipx install twint", "description": "Twitter intelligence collector"},
    {"name": "recon-ng", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "recon-ng", "repo_url": "https://github.com/lanmaster53/recon-ng", "description": "Recon framework with workspace support"},
    {"name": "namechk", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "namechk", "install_cmd": "pipx install namechk", "description": "Username availability checks"},
    {"name": "h8mail", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "h8mail", "install_cmd": "pipx install h8mail", "description": "Email breach search"},
    {"name": "emailrep", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "emailrep", "install_cmd": "pipx install emailrep", "description": "Email reputation lookup"},
    {"name": "instaloader", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "instaloader", "install_cmd": "pipx install instaloader", "description": "Instagram data extractor"},
    {"name": "nexfil", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "nexfil", "repo_url": "https://github.com/thewhiteh4t/nexfil", "description": "Username intel framework"},
    {"name": "socialscan", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "socialscan", "install_cmd": "pipx install socialscan", "description": "Social account scanner"},
    {"name": "ghunt", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "ghunt", "repo_url": "https://github.com/mxrch/GHunt", "description": "Google account OSINT"},
    {"name": "waybackpack", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "waybackpack", "install_cmd": "pipx install waybackpack", "description": "Historical capture retrieval"},
    {"name": "metagoofil", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "metagoofil", "install_cmd": "pipx install metagoofil", "description": "Metadata extraction from indexed files"},
    {"name": "crosslinked", "category": ToolCategory.OSINT, "install_type": InstallType.PIPX, "binary": "crosslinked", "install_cmd": "pipx install crosslinked", "description": "LinkedIn OSINT username harvesting"},
    {"name": "exiftool", "category": ToolCategory.OSINT, "install_type": InstallType.APT, "binary": "exiftool", "apt_package": "libimage-exiftool-perl", "description": "Image metadata extraction"},
    {"name": "linkylady", "category": ToolCategory.OSINT, "install_type": InstallType.GIT, "binary": "linkylady", "repo_url": "https://github.com/m8sec/linky-lady", "description": "Linked profile relationship analysis"},
]

for _extra in EXTRA_SOCMINT_TOOLS:
    if not any(t.get("name") == _extra.get("name") for t in TOOL_CATALOGUE):
        TOOL_CATALOGUE.append(_extra)


class ToolRegistry:
    """
    Central registry for all framework tools.
    Wraps the catalogue with live installation checks and DB persistence.
    """

    def __init__(self) -> None:
        self._entries: Dict[str, ToolEntry] = {}
        self._load_catalogue()

    # ── public API ──────────────────────────────────────────────────

    def refresh(self) -> None:
        """Re-check which tools are installed on this system."""
        for entry in self._entries.values():
            self._check_installed(entry)
        log.info(
            f"Registry refreshed. "
            f"Installed: {sum(1 for e in self._entries.values() if e.installed)} / {len(self._entries)}"
        )

    def get(self, name: str) -> Optional[ToolEntry]:
        return self._entries.get(name)

    def list_all(self, category: Optional[ToolCategory] = None) -> List[ToolEntry]:
        entries = list(self._entries.values())
        if category:
            entries = [e for e in entries if e.category == category]
        return sorted(entries, key=lambda e: e.name)

    def list_installed(self) -> List[ToolEntry]:
        return [e for e in self._entries.values() if e.installed]

    def list_missing(self) -> List[ToolEntry]:
        return [e for e in self._entries.values() if not e.installed]

    def categories(self) -> List[str]:
        return sorted({e.category.value for e in self._entries.values()})

    def is_installed(self, name: str) -> bool:
        entry = self._entries.get(name)
        if entry is None:
            return bool(shutil.which(name))
        return entry.installed

    def install(self, name: str, force: bool = False) -> bool:
        """Attempt to install a tool using its declared install method."""
        entry = self._entries.get(name)
        if not entry:
            log.warning(f"Unknown tool: {name}")
            return False
        if entry.installed and not force:
            log.info(f"{name} already installed at {entry.binary_path}")
            return True
        return self._do_install(entry)

    def install_category(self, category: ToolCategory) -> Dict[str, bool]:
        """Install all tools in a category. Returns {name: success}."""
        results = {}
        for entry in self.list_all(category):
            results[entry.name] = self.install(entry.name)
        return results

    def to_json(self) -> str:
        return json.dumps(
            {name: entry.to_dict() for name, entry in self._entries.items()},
            indent=2,
        )

    def summary(self) -> Dict[str, Any]:
        installed = sum(1 for e in self._entries.values() if e.installed)
        by_cat: Dict[str, Dict[str, int]] = {}
        for e in self._entries.values():
            cat = e.category.value
            by_cat.setdefault(cat, {"total": 0, "installed": 0})
            by_cat[cat]["total"] += 1
            if e.installed:
                by_cat[cat]["installed"] += 1
        return {
            "total_tools": len(self._entries),
            "installed": installed,
            "missing": len(self._entries) - installed,
            "by_category": by_cat,
        }

    # ── internals ────────────────────────────────────────────────────

    def _load_catalogue(self) -> None:
        for spec in TOOL_CATALOGUE:
            spec = dict(spec)
            name = spec["name"]
            entry = ToolEntry(**{
                k: v for k, v in spec.items()
                if k in ToolEntry.__dataclass_fields__
            })
            self._entries[name] = entry

    def _check_installed(self, entry: ToolEntry) -> None:
        path = shutil.which(entry.binary)
        entry.installed = path is not None
        entry.binary_path = path or ""
        entry.last_checked = datetime.utcnow().isoformat()
        if path:
            entry.version = self._get_version(entry.binary)

    def _get_version(self, binary: str) -> str:
        for flag in ("--version", "-version", "version", "-V"):
            try:
                result = subprocess.run(
                    [binary, flag],
                    capture_output=True, text=True, timeout=5
                )
                out = (result.stdout + result.stderr).strip().split("\n")[0]
                if out:
                    return out[:80]
            except Exception:
                pass
        return ""

    def _do_install(self, entry: ToolEntry) -> bool:
        log.info(f"Installing {entry.name} via {entry.install_type.value}")
        try:
            if entry.install_type == InstallType.APT and entry.apt_package:
                cmd = ["sudo", "apt", "install", "-y", entry.apt_package]
            elif entry.install_type == InstallType.GO and entry.install_cmd:
                cmd = entry.install_cmd.split()
            elif entry.install_type == InstallType.CARGO and entry.install_cmd:
                cmd = entry.install_cmd.split()
            elif entry.install_type == InstallType.PIPX and entry.install_cmd:
                cmd = entry.install_cmd.split()
            elif entry.install_type == InstallType.PIP and entry.install_cmd:
                cmd = entry.install_cmd.split()
            elif entry.install_type == InstallType.GIT and entry.repo_url:
                tools_dir = config.get("tools_dir")
                dest = Path(tools_dir) / entry.name
                if dest.exists():
                    cmd = ["git", "-C", str(dest), "pull"]
                else:
                    cmd = ["git", "clone", entry.repo_url, str(dest)]
            else:
                log.warning(f"No install command for {entry.name}")
                return False

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            success = result.returncode == 0
            if success:
                self._check_installed(entry)
                log.info(f"✓ {entry.name} installed successfully")
            else:
                log.error(f"✗ {entry.name} install failed: {result.stderr[:200]}")
            return success
        except Exception as exc:
            log.error(f"Exception installing {entry.name}: {exc}")
            return False


# Module-level singleton
tool_registry = ToolRegistry()
