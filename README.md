# ⚔ RedTeam Framework (RTF)

> **Modular, extensible offensive security framework — for authorized testing only.**  
> Converts the monolithic `ultimate_kali_redteam_installer.sh` into a production-grade Python platform inspired by Metasploit and Recon-ng.

---

## Architecture

```
redteam-framework/
├── rtf.py                          ← Main entry-point (CLI)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── config/
│   └── framework.yaml              ← Runtime configuration
├── framework/
│   ├── core/
│   │   ├── config.py               ← Singleton config manager (YAML + env overrides)
│   │   ├── logger.py               ← Structured logging (Rich)
│   │   └── exceptions.py           ← Typed exception hierarchy
│   ├── db/
│   │   └── database.py             ← SQLite layer: jobs, findings, targets, tools
│   ├── modules/
│   │   ├── base.py                 ← BaseModule ABC (options, validate, execute)
│   │   ├── loader.py               ← Dynamic module loader & registry
│   │   ├── recon/
│   │   │   ├── subdomain_enum.py   ← subfinder + assetfinder + httpx
│   │   │   ├── port_scan.py        ← naabu + nmap service detection
│   │   │   └── nuclei_scan.py      ← Nuclei template scanning
│   │   ├── osint/
│   │   │   ├── username_enum.py    ← Sherlock (300+ social networks)
│   │   │   └── email_harvest.py    ← theHarvester multi-source
│   │   ├── active_directory/
│   │   │   ├── bloodhound_collect.py  ← BloodHound Python ingestor
│   │   │   ├── kerberoast.py          ← GetUserSPNs / TGS capture
│   │   │   └── asreproast.py          ← GetNPUsers / AS-REP capture
│   │   ├── cloud/
│   │   │   └── aws_enum.py         ← boto3: IAM, S3, EC2, Lambda
│   │   ├── web/
│   │   │   ├── dir_fuzz.py         ← ffuf directory/file fuzzing
│   │   │   ├── xss_scan.py         ← dalfox + XSStrike fallback
│   │   │   └── sqli_scan.py        ← sqlmap automation
│   │   ├── crypto/
│   │   │   └── hash_crack.py       ← hashcat (dict/rules/brute/hybrid)
│   │   ├── wireless/
│   │   │   └── wpa2_capture.py     ← aircrack-ng WPA2 handshake
│   │   └── post_exploitation/
│   │       └── privesc_check.py    ← SUID/sudo/cron/caps + LinPEAS
│   ├── registry/
│   │   └── tool_registry.py        ← 70+ tool catalogue, install/check
│   ├── scheduler/
│   │   └── scheduler.py            ← Async job queue (interval + one-shot)
│   ├── workflows/
│   │   └── engine.py               ← Pipeline engine + 4 built-in workflows
│   ├── api/
│   │   └── server.py               ← FastAPI REST API (modules, jobs, findings)
│   ├── dashboard/
│   │   └── app.py                  ← Flask web dashboard (charts, live jobs)
│   ├── cli/
│   │   └── console.py              ← Rich interactive console (Metasploit-style)
│   └── installer/
│       └── installer.py            ← Full async installer (replaces bash script)
├── tests/
│   └── test_framework.py           ← 40+ unit & integration tests
├── data/                           ← SQLite DB, vuln-db, tool-index
├── logs/                           ← Rotating log files
├── tools/                          ← Cloned tool repositories
├── wordlists/                      ← SecLists, PayloadsAllTheThings, etc.
├── payloads/                       ← Payload staging
└── labs/                           ← DVWA, Juice-Shop, GOAD, etc.
```

---

## Quick Start

### Install Python dependencies
```bash
pip install -r requirements.txt
```

### Run the full installer (mirrors original bash script)
```bash
python rtf.py install
# Skip sections you don't need:
python rtf.py install --skip-apt --skip-rust --categories recon,web,osint
```

### Start the interactive console
```bash
python rtf.py console
```

### Start the REST API
```bash
python rtf.py api --port 8000
```

### Start the web dashboard
```bash
python rtf.py dashboard --port 5000
# Open http://localhost:5000
```

### Docker Compose (API + Dashboard + Neo4j + Redis)
```bash
docker-compose up -d
```

---

## Console Usage (Metasploit-style)

```
[RTF] > search subdomain
[RTF] > use recon/subdomain_enum
[RTF: recon/subdomain_enum] > show options
[RTF: recon/subdomain_enum] > set target example.com
[RTF: recon/subdomain_enum] > run

[RTF] > use recon/nuclei_scan
[RTF: recon/nuclei_scan] > set targets example.com
[RTF: recon/nuclei_scan] > set severity critical,high
[RTF: recon/nuclei_scan] > exploit

[RTF] > workflows
[RTF] > run_workflow full_recon {"target": "example.com"}
[RTF] > jobs
[RTF] > findings --severity high
[RTF] > tools --missing
[RTF] > install nuclei
```

---

## Module Categories

| Category           | Modules                                      |
|--------------------|----------------------------------------------|
| `recon`            | subdomain_enum, port_scan, nuclei_scan       |
| `osint`            | username_enum, email_harvest, identity_fusion |
| `active_directory` | bloodhound_collect, kerberoast, asreproast   |
| `cloud`            | aws_enum                                     |
| `web`              | dir_fuzz, xss_scan, sqli_scan                |
| `crypto`           | hash_crack                                   |
| `wireless`         | wpa2_capture                                 |
| `post_exploitation`| privesc_check                                |

---

## Writing a Custom Module

```python
# framework/modules/recon/my_module.py
from framework.modules.base import BaseModule, ModuleResult, Severity

class MyModule(BaseModule):

    def info(self):
        return {
            "name": "my_module",
            "description": "My custom recon module",
            "author": "Your Name",
            "category": "recon",
            "version": "1.0",
        }

    def _declare_options(self):
        self._register_option("target", "Target domain", required=True)
        self._register_option("timeout", "Timeout", required=False, default=60, type=int)

    async def run(self) -> ModuleResult:
        target = self.get("target")
        timeout = self.get("timeout")

        # Use built-in helpers
        self.require_tool("nmap")
        stdout, stderr, rc = await self.run_command_async(
            ["nmap", "-T4", target], timeout=timeout
        )

        findings = [
            self.make_finding(
                title="Scan completed",
                target=target,
                severity=Severity.INFO,
                description=f"Nmap output: {stdout[:200]}",
            )
        ]
        return ModuleResult(success=True, output={"raw": stdout}, findings=findings)
```

The module is auto-discovered on the next `reload` or framework restart.

---

## Built-in Workflows

| Workflow       | Pipeline                                     |
|----------------|----------------------------------------------|
| `full_recon`   | subdomain_enum → port_scan → nuclei_scan     |
| `ad_attack`    | bloodhound_collect → kerberoast → asreproast |
| `web_audit`    | dir_fuzz → xss_scan → sqli_scan              |
| `osint_person` | username_enum → email_harvest                |

```bash
# Run via CLI
python rtf.py workflow run full_recon --options '{"target":"example.com"}'

# Run via API
curl -X POST http://localhost:8000/workflows/full_recon/run \
  -H "Content-Type: application/json" \
  -d '{"options": {"target": "example.com"}}'
```

---

## REST API Reference

| Method | Endpoint                          | Description                  |
|--------|-----------------------------------|------------------------------|
| GET    | `/health`                         | Health check                 |
| GET    | `/stats`                          | System stats                 |
| GET    | `/modules`                        | List all modules             |
| GET    | `/modules/search?q=...`           | Search modules               |
| GET    | `/modules/{cat}/{name}`           | Module info + options        |
| POST   | `/modules/{cat}/{name}/run`       | Execute a module (async)     |
| GET    | `/workflows`                      | List workflows               |
| POST   | `/workflows/{name}/run`           | Run a workflow (async)       |
| GET    | `/jobs`                           | List jobs                    |
| GET    | `/jobs/{id}`                      | Job detail                   |
| GET    | `/findings`                       | List findings (filterable)   |
| GET    | `/targets`                        | List targets                 |
| POST   | `/targets`                        | Add a target                 |
| GET    | `/tools`                          | List tool registry           |
| GET    | `/tools/summary`                  | Tool installation summary    |
| POST   | `/tools/{name}/install`           | Install a tool               |
| POST   | `/tools/refresh`                  | Re-check installed tools     |
| GET    | `/scheduler/jobs`                 | Scheduler job list           |
| DELETE | `/scheduler/jobs/{id}`            | Cancel a scheduled job       |

### API hardening + scaling improvements

- **Versioned API namespace**: all endpoints are also available under `/api/v1/...` for forward-compatible clients.
- **Optional API key auth**: set `api_keys` in config (or `RTF_API_KEYS=key1,key2`) and provide `X-API-Key` in requests.
- **Consistent pagination envelopes** on jobs/findings/targets endpoints with `limit`, `offset`, `total`, and `has_more`.



### Installer resiliency upgrades

- Parallel Go/Python installs now include retry logic for transient failures.
- Fallback install commands are attempted for selected tools when primary install paths fail.
- Auto-generated recovery script: `scripts/installer-recovery.sh` with retry commands for failed tools.

### Identity Fusion (flagship SOCMINT)

- 9-stage pipeline (`B`..`K`) with resilient tool chaining (missing or failing tools are skipped and pipeline continues).
- Cross-pivot correlation (username/email/name/domain/phone), deduplication, and confidence scoring.
- Multi-format output: `json`, `csv`, `xlsx`, `pdf`, `html` (with graceful fallback to JSON).

---

## Tool Registry (70+ Tools)

All tools from the original bash installer are registered:

- **Recon / Network**: nmap, masscan, naabu, nuclei, httpx, subfinder, assetfinder, amass, katana, dnsx, tlsx, waybackurls, gau, hakrawler, gospider, gf, shuffledns
- **Web**: ffuf, gobuster, feroxbuster, sqlmap, dalfox, arjun, wafw00f, nikto, wpscan, commix
- **OSINT**: sherlock, theHarvester, spiderfoot, holehe, maigret, trufflehog, gitleaks, PhoneInfoga
- **Active Directory**: bloodhound-python, crackmapexec, evil-winrm, impacket-scripts, certipy, kerbrute
- **Cloud**: pacu, scoutsuite, trivy, prowler
- **C2**: sliver, empire, havoc, mythic
- **Crypto**: hashcat, john, hydra
- **Wireless**: aircrack-ng, bettercap, hcxtools, wifite
- **Reverse Engineering**: ghidra, radare2, binwalk

---

## Running Tests

```bash
python -m pytest tests/ -v
# or
python tests/test_framework.py
```


## Merge-conflict helper (Version 3 branch)

If GitHub reports conflicts on the V3 branch for:
- `README.md`
- `SOCMINT_IDENTITY_OPERATIONS_GUIDE.md`
- `framework/modules/osint/identity_fusion.py`
- `tests/test_identity_fusion_module.py`

you can resolve them locally with:

```bash
scripts/resolve_v3_conflicts.sh --check
scripts/resolve_v3_conflicts.sh --apply
git commit -m "Resolve V3 merge conflicts"
```

## Expansion planning

- `REPOSITORY_UPGRADE_IDEAS.md` → prioritized improvement backlog.
- `ENTERPRISE_EXPANSION_BLUEPRINT.md` → phased enterprise-scale expansion blueprint.
- `SOCMINT_IDENTITY_OPERATIONS_GUIDE.md` → combined SOCMINT toolset + staged identity investigation methodology.

---

## Environment Variables

All config keys can be overridden with `RTF_<KEY_UPPERCASE>`:

```bash
export RTF_API_PORT=9000
export RTF_LOG_LEVEL=DEBUG
export RTF_SHODAN_API_KEY=your_key_here
```

---

## Legal Notice

This framework is intended exclusively for:
- Authorized penetration testing engagements
- Red team operations with written permission
- CTF competitions
- Internal security research in controlled lab environments

**Unauthorized use against systems you do not own or have explicit permission to test is illegal and unethical.**
