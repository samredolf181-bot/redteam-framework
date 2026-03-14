"""
RedTeam Framework - Workflow Engine
Declarative multi-module automation pipelines.

A Workflow is a DAG of Steps.  Each Step wraps a module, receives the
previous step's output as context, and can apply pre/post processors.

Built-in workflows:
  - full_recon         → subdomain → port scan → nuclei → report
  - ad_audit           → bloodhound → kerberoast → asreproast
  - web_audit          → dir_fuzz → xss_scan → sqli_scan
  - osint_person       → username_enum → email_harvest
"""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Union

from framework.core.logger import get_logger
from framework.modules.base import BaseModule, ModuleResult

log = get_logger("rtf.workflow")


@dataclass
class StepResult:
    step_name: str
    module_name: str
    success: bool
    result: Optional[ModuleResult]
    error: Optional[str] = None
    elapsed: float = 0.0


@dataclass
class WorkflowResult:
    workflow_name: str
    run_id: str
    steps: List[StepResult] = field(default_factory=list)
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None
    success: bool = False

    @property
    def elapsed(self) -> float:
        if self.started_at and self.finished_at:
            return (self.finished_at - self.started_at).total_seconds()
        return 0.0

    @property
    def total_findings(self) -> int:
        total = 0
        for sr in self.steps:
            if sr.result:
                total += len(sr.result.findings)
        return total

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workflow": self.workflow_name,
            "run_id": self.run_id,
            "success": self.success,
            "elapsed": round(self.elapsed, 2),
            "total_findings": self.total_findings,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "steps": [
                {
                    "name": s.step_name,
                    "module": s.module_name,
                    "success": s.success,
                    "elapsed": round(s.elapsed, 2),
                    "findings": len(s.result.findings) if s.result else 0,
                    "error": s.error,
                }
                for s in self.steps
            ],
        }


# Type for an option transformer: receives previous step's ModuleResult
# and returns an options dict to merge into the next step's options.
OptionTransformer = Callable[[Optional[ModuleResult]], Dict[str, Any]]


@dataclass
class Step:
    """A single step in a workflow."""
    name: str
    module_class: type                          # BaseModule subclass
    options: Dict[str, Any] = field(default_factory=dict)
    option_transformer: Optional[OptionTransformer] = None
    # If True, a step failure aborts the pipeline
    required: bool = True
    # If set, only run if previous step succeeded
    depends_on_success: bool = True


class Workflow:
    """
    Base class for all workflows.
    Subclass and override `steps()` to build a pipeline,
    or use `WorkflowBuilder` for a fluent API.
    """

    name: str = "base_workflow"
    description: str = ""

    def __init__(self, base_options: Optional[Dict[str, Any]] = None) -> None:
        self._base_options = base_options or {}
        self._steps: List[Step] = self.steps()

    def steps(self) -> List[Step]:
        """Override in subclasses to define the pipeline."""
        return []

    async def run(
        self,
        initial_options: Optional[Dict[str, Any]] = None,
        output_dir: Optional[str] = None,
    ) -> WorkflowResult:
        """Execute the workflow pipeline."""
        opts = {**self._base_options, **(initial_options or {})}
        run_id = str(uuid.uuid4())
        result = WorkflowResult(
            workflow_name=self.name,
            run_id=run_id,
            started_at=datetime.utcnow(),
        )

        log.info(f"[bold green]▶ Workflow:[/bold green] {self.name}  run={run_id[:8]}")

        previous_result: Optional[ModuleResult] = None
        all_ok = True

        for step in self._steps:
            if step.depends_on_success and not all_ok:
                log.warning(f"  ⏭ Skipping step '{step.name}' (previous step failed)")
                result.steps.append(
                    StepResult(step.name, step.module_class.__name__, False, None, "Skipped")
                )
                continue

            log.info(f"  ▷ Step: {step.name}")
            step_start = datetime.utcnow()

            # Merge options: base → step opts → transformer output
            step_opts = {**opts, **step.options}
            if step.option_transformer:
                try:
                    extra = step.option_transformer(previous_result)
                    step_opts.update(extra)
                except Exception as exc:
                    log.warning(f"  Option transformer failed for {step.name}: {exc}")

            try:
                module: BaseModule = step.module_class()
                module_result = await module.execute(step_opts)
                elapsed = (datetime.utcnow() - step_start).total_seconds()
                step_result = StepResult(
                    step_name=step.name,
                    module_name=step.module_class.__name__,
                    success=module_result.success,
                    result=module_result,
                    elapsed=elapsed,
                )
                if not module_result.success:
                    all_ok = False
                    if step.required:
                        log.error(f"  ✗ Required step '{step.name}' failed: {module_result.error}")
                previous_result = module_result
            except Exception as exc:
                elapsed = (datetime.utcnow() - step_start).total_seconds()
                log.error(f"  ✗ Step '{step.name}' raised: {exc}")
                step_result = StepResult(
                    step_name=step.name,
                    module_name=step.module_class.__name__,
                    success=False,
                    result=None,
                    error=str(exc),
                    elapsed=elapsed,
                )
                all_ok = False
                if step.required:
                    result.steps.append(step_result)
                    break

            result.steps.append(step_result)

        result.finished_at = datetime.utcnow()
        result.success = all_ok

        log.info(
            f"[bold]{'✓' if all_ok else '✗'}[/bold] Workflow '{self.name}' done "
            f"| elapsed={result.elapsed:.1f}s | findings={result.total_findings}"
        )

        if output_dir:
            self._save_report(result, output_dir)

        return result

    def _save_report(self, result: WorkflowResult, output_dir: str) -> None:
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        report_path = out / f"workflow_{result.run_id[:8]}.json"
        report_path.write_text(json.dumps(result.to_dict(), indent=2))
        log.info(f"Report saved → {report_path}")

        # Markdown summary
        md_path = out / f"workflow_{result.run_id[:8]}.md"
        lines = [
            f"# Workflow Report: {result.workflow_name}",
            f"**Run ID:** {result.run_id}",
            f"**Status:** {'✅ Success' if result.success else '❌ Failed'}",
            f"**Elapsed:** {result.elapsed:.1f}s",
            f"**Total Findings:** {result.total_findings}",
            "",
            "## Steps",
        ]
        for s in result.steps:
            lines.append(f"- **{s.step_name}**: {'✓' if s.success else '✗'} ({s.elapsed:.1f}s)")
            if s.error:
                lines.append(f"  - Error: {s.error}")
            if s.result and s.result.findings:
                lines.append(f"  - Findings: {len(s.result.findings)}")
        md_path.write_text("\n".join(lines))


# ── Concrete built-in workflows ──────────────────────────────────────────


class FullReconWorkflow(Workflow):
    """
    Full reconnaissance pipeline:
      1. Subdomain enumeration
      2. Port scanning of live hosts
      3. Nuclei vulnerability scanning
    """
    name = "full_recon"
    description = "Complete external recon: subdomain → ports → nuclei"

    def steps(self) -> List[Step]:
        from framework.modules.recon.subdomain_enum import SubdomainEnumModule
        from framework.modules.recon.port_scan import PortScanModule
        from framework.modules.recon.nuclei_scan import NucleiScanModule

        def ports_from_subs(prev: Optional[ModuleResult]) -> Dict[str, Any]:
            if prev and prev.output and prev.output.get("live_hosts"):
                hosts = prev.output["live_hosts"]
                # Feed comma-joined live hosts as the targets for port scanning
                return {"target": hosts[0] if len(hosts) == 1 else ",".join(hosts[:50])}
            return {}

        def nuclei_from_ports(prev: Optional[ModuleResult]) -> Dict[str, Any]:
            if prev and prev.output and prev.output.get("open_ports"):
                # Build URL targets from open ports
                urls = []
                for p in prev.output["open_ports"][:30]:
                    port = p["port"]
                    host = p["host"]
                    scheme = "https" if port in (443, 8443) else "http"
                    urls.append(f"{scheme}://{host}:{port}")
                if urls:
                    return {"targets": ",".join(urls)}
            return {}

        return [
            Step(
                name="subdomain_enum",
                module_class=SubdomainEnumModule,
                required=True,
            ),
            Step(
                name="port_scan",
                module_class=PortScanModule,
                options={"ports": "top-100", "service_detection": False},
                option_transformer=ports_from_subs,
                required=False,
            ),
            Step(
                name="nuclei_scan",
                module_class=NucleiScanModule,
                options={"severity": "critical,high,medium"},
                option_transformer=nuclei_from_ports,
                required=False,
            ),
        ]


class ADAttackWorkflow(Workflow):
    """
    Active Directory attack chain:
      1. BloodHound data collection
      2. Kerberoasting
      3. AS-REP Roasting
    """
    name = "ad_attack"
    description = "AD attack chain: BloodHound → Kerberoast → ASREPRoast"

    def steps(self) -> List[Step]:
        from framework.modules.active_directory.bloodhound_collect import BloodHoundCollectModule
        from framework.modules.active_directory.kerberoast import KerberoastModule
        from framework.modules.active_directory.asreproast import ASREPRoastModule

        return [
            Step(name="bloodhound_collect", module_class=BloodHoundCollectModule, required=False),
            Step(name="kerberoast", module_class=KerberoastModule, required=False),
            Step(name="asreproast", module_class=ASREPRoastModule, required=False),
        ]


class WebAuditWorkflow(Workflow):
    """
    Web application audit pipeline:
      1. Directory fuzzing
      2. XSS scanning
      3. SQLi scanning
    """
    name = "web_audit"
    description = "Web audit: dir_fuzz → XSS → SQLi"

    def steps(self) -> List[Step]:
        from framework.modules.web.dir_fuzz import DirFuzzModule
        from framework.modules.web.xss_scan import XSSScanModule
        from framework.modules.web.sqli_scan import SQLiScanModule

        def xss_url(prev: Optional[ModuleResult]) -> Dict[str, Any]:
            return {}  # url already in base_options

        return [
            Step(name="dir_fuzz", module_class=DirFuzzModule, required=False),
            Step(name="xss_scan", module_class=XSSScanModule, required=False),
            Step(name="sqli_scan", module_class=SQLiScanModule, required=False),
        ]


class OSINTPersonWorkflow(Workflow):
    """
    OSINT person investigation:
      1. Username enumeration
      2. Email harvesting
    """
    name = "osint_person"
    description = "OSINT: username_enum → email_harvest"

    def steps(self) -> List[Step]:
        from framework.modules.osint.username_enum import UsernameEnumModule
        from framework.modules.osint.email_harvest import EmailHarvestModule

        def harvest_from_username(prev: Optional[ModuleResult]) -> Dict[str, Any]:
            # If we find accounts associated with a domain, harvest that domain
            return {}

        return [
            Step(name="username_enum", module_class=UsernameEnumModule, required=True),
            Step(
                name="email_harvest",
                module_class=EmailHarvestModule,
                option_transformer=harvest_from_username,
                required=False,
            ),
        ]


# ── Workflow registry ────────────────────────────────────────────────────

BUILTIN_WORKFLOWS: Dict[str, type] = {
    "full_recon": FullReconWorkflow,
    "ad_attack": ADAttackWorkflow,
    "web_audit": WebAuditWorkflow,
    "osint_person": OSINTPersonWorkflow,
}


class WorkflowBuilder:
    """Fluent builder for one-off custom workflows."""

    def __init__(self, name: str) -> None:
        self._name = name
        self._steps: List[Step] = []
        self._base_opts: Dict[str, Any] = {}

    def with_options(self, **kwargs: Any) -> "WorkflowBuilder":
        self._base_opts.update(kwargs)
        return self

    def add_step(
        self,
        name: str,
        module_class: type,
        options: Optional[Dict[str, Any]] = None,
        transformer: Optional[OptionTransformer] = None,
        required: bool = False,
    ) -> "WorkflowBuilder":
        self._steps.append(
            Step(
                name=name,
                module_class=module_class,
                options=options or {},
                option_transformer=transformer,
                required=required,
            )
        )
        return self

    def build(self) -> Workflow:
        wf = Workflow(self._base_opts)
        wf.name = self._name
        wf._steps = self._steps
        return wf


def get_workflow(name: str, base_options: Optional[Dict[str, Any]] = None) -> Workflow:
    """Instantiate a named workflow by name."""
    cls = BUILTIN_WORKFLOWS.get(name)
    if not cls:
        raise KeyError(f"Unknown workflow: '{name}'. Available: {list(BUILTIN_WORKFLOWS)}")
    return cls(base_options)
