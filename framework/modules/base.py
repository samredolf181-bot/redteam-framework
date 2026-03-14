"""
RedTeam Framework - Base Module
All framework modules inherit from BaseModule.

Design mirrors Metasploit's module API:
  - info()       → module metadata dict
  - options      → declared options with types/defaults/required flags
  - set(k, v)    → set an option value
  - validate()   → check required options are set
  - run()        → execute the module (override in subclasses)
  - execute()    → public entry-point (validates then runs)
"""

from __future__ import annotations

import abc
import asyncio
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from framework.core.exceptions import (
    ModuleExecutionError,
    OptionValidationError,
    ToolNotInstalledError,
)
from framework.core.logger import get_logger


class ModuleCategory(str, Enum):
    RECON = "recon"
    OSINT = "osint"
    EXPLOIT = "exploit"
    POST_EXPLOITATION = "post_exploitation"
    ACTIVE_DIRECTORY = "active_directory"
    CLOUD = "cloud"
    WIRELESS = "wireless"
    CRYPTO = "crypto"
    C2 = "c2"
    WEB = "web"
    UTILITY = "utility"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Option:
    """Declares a single module option."""
    name: str
    description: str
    required: bool = True
    default: Any = None
    type: type = str
    choices: Optional[List[Any]] = None

    def coerce(self, value: Any) -> Any:
        """Cast string input to the declared type."""
        if value is None:
            return self.default
        if self.type is bool and isinstance(value, str):
            return value.lower() in ("1", "true", "yes", "on")
        return self.type(value)


@dataclass
class Finding:
    """A single intelligence/vulnerability finding produced by a module."""
    title: str
    target: str
    category: str
    severity: Severity = Severity.INFO
    description: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "target": self.target,
            "category": self.category,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence,
            "tags": self.tags,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class ModuleResult:
    """Returned by every module's execute() call."""
    success: bool
    output: Any = None              # Free-form output (list, dict, str)
    findings: List[Finding] = field(default_factory=list)
    raw_output: str = ""
    error: Optional[str] = None
    elapsed: float = 0.0
    job_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "output": self.output,
            "findings": [f.to_dict() for f in self.findings],
            "raw_output": self.raw_output,
            "error": self.error,
            "elapsed": round(self.elapsed, 3),
            "job_id": self.job_id,
        }


class BaseModule(abc.ABC):
    """
    Abstract base class for all framework modules.

    Subclasses MUST implement:
      - info()   → Dict with name, description, author, category, references
      - run()    → async def run(self) → ModuleResult
      - _declare_options() → populate self._option_defs
    """

    def __init__(self) -> None:
        self._options: Dict[str, Any] = {}
        self._option_defs: Dict[str, Option] = {}
        self._results: List[ModuleResult] = []
        self.log = get_logger(f"rtf.module.{self.info()['name']}")
        self._declare_options()
        # Apply defaults
        for opt in self._option_defs.values():
            if opt.default is not None:
                self._options[opt.name] = opt.default

    # ------------------------------------------------------------------
    # Abstract interface
    # ------------------------------------------------------------------

    @abc.abstractmethod
    def info(self) -> Dict[str, Any]:
        """
        Return module metadata.

        Required keys: name, description, author, category
        Optional keys: version, references (list of URLs), cve, tags
        """
        ...

    @abc.abstractmethod
    def _declare_options(self) -> None:
        """Register all options via self._register_option(...)."""
        ...

    @abc.abstractmethod
    async def run(self) -> ModuleResult:
        """Core module logic. Must return a ModuleResult."""
        ...

    # ------------------------------------------------------------------
    # Options management
    # ------------------------------------------------------------------

    def _register_option(
        self,
        name: str,
        description: str,
        required: bool = True,
        default: Any = None,
        type: type = str,
        choices: Optional[List[Any]] = None,
    ) -> None:
        self._option_defs[name] = Option(
            name=name,
            description=description,
            required=required,
            default=default,
            type=type,
            choices=choices,
        )

    def set(self, key: str, value: Any) -> None:
        """Set an option value."""
        if key not in self._option_defs:
            raise OptionValidationError(key, f"Unknown option '{key}' for module {self.info()['name']}")
        opt = self._option_defs[key]
        coerced = opt.coerce(value)
        if opt.choices and coerced not in opt.choices:
            raise OptionValidationError(
                key, f"Value '{coerced}' not in allowed choices: {opt.choices}"
            )
        self._options[key] = coerced

    def get(self, key: str) -> Any:
        """Get a resolved option value."""
        return self._options.get(key)

    def show_options(self) -> List[Dict[str, Any]]:
        """Return options suitable for display (CLI / API)."""
        rows = []
        for name, opt in self._option_defs.items():
            rows.append({
                "name": name,
                "current_value": self._options.get(name, ""),
                "required": opt.required,
                "default": opt.default,
                "description": opt.description,
            })
        return rows

    def validate(self) -> None:
        """Raise OptionValidationError if a required option is not set."""
        for name, opt in self._option_defs.items():
            if opt.required and self._options.get(name) in (None, "", []):
                raise OptionValidationError(name)

    def set_options(self, options: Dict[str, Any]) -> None:
        """Bulk-set options from a dict. Unknown keys are silently skipped."""
        for k, v in options.items():
            if k in self._option_defs:
                self.set(k, v)

    # ------------------------------------------------------------------
    # Execution entry-point
    # ------------------------------------------------------------------

    async def execute(self, options: Optional[Dict[str, Any]] = None) -> ModuleResult:
        """
        Public entry-point: validates options then calls run().
        Captures timing, exceptions, and persists results.
        """
        if options:
            self.set_options(options)

        meta = self.info()
        self.log.info(f"[bold cyan]→ Running module:[/bold cyan] {meta['name']}")
        start = datetime.utcnow()

        try:
            self.validate()
            result = await self.run()
        except ToolNotInstalledError as exc:
            result = ModuleResult(
                success=False,
                error=f"Required tool not installed: {exc.tool_name}",
            )
        except (OptionValidationError, ModuleExecutionError) as exc:
            result = ModuleResult(success=False, error=str(exc))
        except Exception as exc:
            self.log.exception(f"Unhandled exception in {meta['name']}")
            result = ModuleResult(success=False, error=str(exc))

        result.elapsed = (datetime.utcnow() - start).total_seconds()
        self._results.append(result)

        status = "[green]✓ OK[/green]" if result.success else "[red]✗ FAILED[/red]"
        self.log.info(
            f"{status} | elapsed={result.elapsed:.2f}s | findings={len(result.findings)}"
        )
        return result

    # ------------------------------------------------------------------
    # Utility helpers available to all modules
    # ------------------------------------------------------------------

    def require_tool(self, binary: str) -> str:
        """Raise ToolNotInstalledError if binary not on PATH. Returns full path."""
        path = shutil.which(binary)
        if not path:
            raise ToolNotInstalledError(binary)
        return path

    def run_command(
        self,
        cmd: List[str],
        timeout: int = 300,
        capture: bool = True,
        cwd: Optional[str] = None,
    ) -> subprocess.CompletedProcess:
        """Run a subprocess, logging the command."""
        self.log.debug(f"CMD: {' '.join(cmd)}")
        return subprocess.run(
            cmd,
            capture_output=capture,
            text=True,
            timeout=timeout,
            cwd=cwd,
        )

    async def run_command_async(
        self,
        cmd: List[str],
        timeout: int = 300,
        cwd: Optional[str] = None,
    ) -> tuple[str, str, int]:
        """Async subprocess wrapper. Returns (stdout, stderr, returncode)."""
        self.log.debug(f"ASYNC CMD: {' '.join(cmd)}")
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            raise ModuleExecutionError(f"Command timed out after {timeout}s: {' '.join(cmd)}")

        return stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace"), proc.returncode  # type: ignore

    def make_finding(
        self,
        title: str,
        target: str,
        severity: Severity = Severity.INFO,
        description: str = "",
        evidence: Optional[Dict] = None,
        tags: Optional[List[str]] = None,
    ) -> Finding:
        """Convenience factory for creating Finding objects."""
        return Finding(
            title=title,
            target=target,
            category=self.info().get("category", "general"),
            severity=severity,
            description=description,
            evidence=evidence or {},
            tags=tags or [],
        )

    def __repr__(self) -> str:
        meta = self.info()
        return f"<Module [{meta.get('category', '?')}] {meta.get('name', '?')}>"
