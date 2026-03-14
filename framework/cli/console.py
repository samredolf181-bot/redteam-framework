"""
RedTeam Framework - Interactive CLI Console
Rich terminal UI with tab-completion, module execution, and live job monitoring.
"""

from __future__ import annotations

import asyncio
import cmd
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    from rich.live import Live
    from rich.layout import Layout
    _HAS_RICH = True
except ImportError:
    _HAS_RICH = False

from framework.core.config import config
from framework.core.logger import get_logger
from framework.db.database import db
from framework.modules.loader import module_loader
from framework.registry.tool_registry import tool_registry
from framework.scheduler.scheduler import scheduler
from framework.workflows.engine import BUILTIN_WORKFLOWS, get_workflow

log = get_logger("rtf.cli")

BANNER = r"""
 ██████╗ ████████╗███████╗
 ██╔══██╗╚══██╔══╝██╔════╝
 ██████╔╝   ██║   █████╗
 ██╔══██╗   ██║   ██╔══╝
 ██║  ██║   ██║   ██║
 ╚═╝  ╚═╝   ╚═╝   ╚═╝  RedTeam Framework v1.0
 ═══════════════════════  Authorized Use Only
"""


class Console_:
    """Thin wrapper so we always have a console object."""
    def __init__(self):
        if _HAS_RICH:
            self._c = Console()
        else:
            self._c = None

    def print(self, *args, **kwargs):
        if self._c:
            self._c.print(*args, **kwargs)
        else:
            print(*args)

    def rule(self, title=""):
        if self._c:
            self._c.rule(title)
        else:
            print(f"─── {title} ───")


_con = Console_()


class RTFConsole(cmd.Cmd):
    """
    Interactive operator console for the RedTeam Framework.

    Commands mirror Metasploit's UX:
      use      <module_path>       — select a module
      set      <option> <value>    — set option on active module
      show     options             — list current module's options
      run / exploit               — execute active module
      back                        — deselect module
      search   <query>            — search modules
      info     <module_path>      — show module details
      workflows                   — list built-in workflows
      run_workflow <name>          — run a workflow interactively
      jobs                        — list recent jobs
      findings [--severity SEVE]  — list findings
      tools    [--installed]      — list tool registry
      install  <tool_name>        — install a tool
      reload                      — reload all modules
      exit / quit                 — leave the console
    """

    intro = ""
    prompt = "\nrtf > "

    def __init__(self):
        super().__init__()
        self._active_module = None
        self._active_module_path: Optional[str] = None
        self._active_options: Dict[str, Any] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._history: List[str] = []
        self._spool_file: Optional[Path] = None

    # ── startup ────────────────────────────────────────────────────────
    def start(self):
        """Initialise framework and start the REPL."""
        if _HAS_RICH:
            from rich.console import Console as RichConsole
            rc = RichConsole()
            rc.print(f"[bold red]{BANNER}[/bold red]")
        else:
            print(BANNER)

        config.load()
        db.init(config.get("db_path"))
        module_loader.load_all()
        tool_registry.refresh()

        _con.print(f"[green]✓[/green] Modules loaded: [bold]{len(module_loader.list_modules())}[/bold]")
        _con.print(f"[green]✓[/green] Tools registered: [bold]{len(tool_registry.list_all())}[/bold]  "
                   f"(installed: {len(tool_registry.list_installed())})")

        self._loop = asyncio.new_event_loop()
        try:
            self.cmdloop()
        finally:
            self._loop.close()

    # ── module management ─────────────────────────────────────────────

    def do_use(self, arg: str):
        """use <module_path>  — select a module (e.g. use recon/port_scan)"""
        path = arg.strip()
        if not path:
            _con.print("[red]Usage: use <category/module_name>[/red]")
            return
        try:
            cls = module_loader.get(path)
            self._active_module = cls()
            self._active_module_path = path
            self._active_options = {}
            meta = self._active_module.info()
            _con.print(f"[bold green]Using module:[/bold green] {path}")
            _con.print(f"[dim]{meta.get('description', '')}[/dim]")
            RTFConsole.prompt = f"\nrtf ({path}) > "
        except Exception as exc:
            _con.print(f"[red]Error:[/red] {exc}")

    def complete_use(self, text, line, begidx, endidx):
        paths = [m["path"] for m in module_loader.list_modules()]
        return [p for p in paths if p.startswith(text)]

    def do_back(self, _):
        """back — deselect the current module"""
        self._active_module = None
        self._active_module_path = None
        self._active_options = {}
        RTFConsole.prompt = "\nrtf > "

    def do_set(self, arg: str):
        """set <option> <value>  — set an option on the active module"""
        if not self._active_module:
            _con.print("[yellow]No module selected. Use 'use <module>'[/yellow]")
            return
        parts = arg.split(None, 1)
        if len(parts) != 2:
            _con.print("[red]Usage: set <option> <value>[/red]")
            return
        key, val = parts
        try:
            self._active_module.set(key, val)
            self._active_options[key] = val
            _con.print(f"[green]{key}[/green] => {val}")
        except Exception as exc:
            _con.print(f"[red]Error:[/red] {exc}")

    def do_show(self, arg: str):
        """show options|modules|categories|findings|jobs"""
        arg = arg.strip().lower()
        if arg in ("", "options"):
            self._show_options()
        elif arg == "modules":
            self._show_modules()
        elif arg == "categories":
            self._show_categories()
        elif arg == "findings":
            self._show_findings()
        elif arg == "jobs":
            self._show_jobs()
        else:
            _con.print("[red]Usage: show [options|modules|categories|findings|jobs][/red]")

    def _show_options(self):
        if not self._active_module:
            _con.print("[yellow]No module selected.[/yellow]")
            return
        if _HAS_RICH:
            from rich.console import Console as RC
            from rich.table import Table as RT
            rc = RC()
            t = RT(title=f"Options: {self._active_module_path}", border_style="red")
            t.add_column("Name", style="cyan")
            t.add_column("Current Value", style="green")
            t.add_column("Required", style="yellow")
            t.add_column("Default")
            t.add_column("Description", style="dim")
            for opt in self._active_module.show_options():
                t.add_row(
                    opt["name"],
                    str(opt["current_value"] or ""),
                    "✓" if opt["required"] else "",
                    str(opt["default"] or ""),
                    opt["description"],
                )
            rc.print(t)
        else:
            for opt in self._active_module.show_options():
                print(f"  {opt['name']:20} {str(opt['current_value'] or ''):20} {opt['description']}")

    def _show_modules(self):
        modules = module_loader.list_modules()
        if _HAS_RICH:
            from rich.console import Console as RC
            from rich.table import Table as RT
            rc = RC()
            t = RT(title="Loaded Modules", border_style="red")
            t.add_column("Path", style="cyan bold")
            t.add_column("Category", style="yellow")
            t.add_column("Description", style="dim")
            for m in modules:
                t.add_row(m["path"], m["category"], m["description"][:60])
            rc.print(t)
        else:
            for m in modules:
                print(f"  {m['path']:40} {m['category']:20} {m['description'][:40]}")

    def _show_categories(self):
        for cat in module_loader.categories():
            mods = module_loader.list_modules(category=cat)
            _con.print(f"  [cyan]{cat}[/cyan] ({len(mods)} modules)")

    def _show_findings(self):
        findings = db.list_findings(limit=50)
        if not findings:
            _con.print("[dim]No findings recorded yet.[/dim]")
            return
        if _HAS_RICH:
            from rich.console import Console as RC
            from rich.table import Table as RT
            rc = RC()
            t = RT(title="Findings", border_style="red")
            t.add_column("Severity", style="bold")
            t.add_column("Title")
            t.add_column("Target", style="cyan")
            t.add_column("Date", style="dim")
            sev_colors = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "green", "info": "blue"}
            for f in findings:
                sev = f.get("severity", "info")
                t.add_row(
                    f"[{sev_colors.get(sev,'white')}]{sev.upper()}[/]",
                    f.get("title", "")[:60],
                    f.get("target", ""),
                    str(f.get("created_at", ""))[:16],
                )
            rc.print(t)
        else:
            for f in findings:
                print(f"  [{f.get('severity','').upper():8}] {f.get('title','')[:50]:50} {f.get('target','')}")

    def _show_jobs(self):
        jobs = db.list_jobs(limit=20)
        if not jobs:
            _con.print("[dim]No jobs yet.[/dim]")
            return
        for j in jobs:
            status_color = {"completed": "green", "failed": "red", "running": "yellow"}.get(j.get("status",""), "white")
            _con.print(
                f"  [dim]{j.get('id','')[:8]}[/dim]  "
                f"[bold]{j.get('name','')}[/bold]  "
                f"[{status_color}]{j.get('status','').upper()}[/{status_color}]  "
                f"[dim]{str(j.get('created_at',''))[:16]}[/dim]"
            )

    def do_info(self, arg: str):
        """info <module_path>  — show module metadata and options"""
        path = arg.strip() or self._active_module_path
        if not path:
            _con.print("[red]Usage: info <module_path>[/red]")
            return
        try:
            cls = module_loader.get(path)
            inst = cls()
            meta = inst.info()
            _con.print(f"\n[bold red]Module:[/bold red] {path}")
            for k, v in meta.items():
                _con.print(f"  [cyan]{k:12}[/cyan] {v}")
            _con.print("\n[bold]Options:[/bold]")
            for opt in inst.show_options():
                req = "[red]*[/red]" if opt["required"] else " "
                _con.print(f"  {req} [cyan]{opt['name']:20}[/cyan] {opt['description']}")
        except Exception as exc:
            _con.print(f"[red]Error:[/red] {exc}")

    # ── execution ─────────────────────────────────────────────────────

    def do_run(self, arg: str):
        """run  — execute the active module with current options"""
        self._history.append(f"run {arg}".strip())
        self._execute_active()

    do_exploit = do_run  # Metasploit alias

    def _execute_active(self):
        if not self._active_module:
            _con.print("[yellow]No module selected. Use 'use <module>'[/yellow]")
            return
        _con.print(f"[bold cyan]Executing:[/bold cyan] {self._active_module_path}")
        try:
            result = self._loop.run_until_complete(
                self._active_module.execute(self._active_options)
            )
            if result.success:
                _con.print(f"[green]✓ Success[/green] | elapsed={result.elapsed:.2f}s | findings={len(result.findings)}")
                if result.output:
                    _con.print("[dim]Output:[/dim]")
                    _con.print(json.dumps(result.output, indent=2, default=str)[:2000])
            else:
                _con.print(f"[red]✗ Failed:[/red] {result.error}")
        except KeyboardInterrupt:
            _con.print("\n[yellow]Interrupted[/yellow]")
        except Exception as exc:
            _con.print(f"[red]Error:[/red] {exc}")

    # ── search ────────────────────────────────────────────────────────

    def do_search(self, arg: str):
        """search <query>  — search modules by name/description/category"""
        self._history.append(f"search {arg}".strip())
        if not arg.strip():
            _con.print("[red]Usage: search <query>[/red]")
            return
        results = module_loader.search(arg.strip())
        if not results:
            _con.print("[dim]No results found.[/dim]")
            return
        _con.print(f"[bold]Found {len(results)} modules:[/bold]")
        for m in results:
            _con.print(
                f"  [cyan]{m['path']:40}[/cyan] "
                f"[yellow]{m['category']:20}[/yellow] "
                f"[dim]{m['description'][:50]}[/dim]"
            )

    # ── workflows ─────────────────────────────────────────────────────

    def do_workflows(self, _):
        """workflows  — list available workflows"""
        _con.print("\n[bold red]Available Workflows:[/bold red]")
        for name, cls in BUILTIN_WORKFLOWS.items():
            _con.print(f"  [cyan]{name:20}[/cyan] {cls().description}")

    def do_run_workflow(self, arg: str):
        """run_workflow <name> [options_json]  — execute a workflow"""
        parts = arg.strip().split(None, 1)
        if not parts:
            _con.print("[red]Usage: run_workflow <name> ['{\"target\": \"example.com\"}'][/red]")
            return
        wf_name = parts[0]
        opts = {}
        if len(parts) > 1:
            try:
                opts = json.loads(parts[1])
            except json.JSONDecodeError:
                _con.print("[red]Invalid JSON options[/red]")
                return
        try:
            wf = get_workflow(wf_name, opts)
        except KeyError as exc:
            _con.print(f"[red]Error:[/red] {exc}")
            return

        _con.print(f"[bold cyan]Running workflow:[/bold cyan] {wf_name}")
        try:
            result = self._loop.run_until_complete(wf.run(opts))
            _con.print(
                f"[{'green' if result.success else 'red'}]"
                f"{'✓' if result.success else '✗'} Workflow done[/]"
                f" | elapsed={result.elapsed:.1f}s | findings={result.total_findings}"
            )
        except KeyboardInterrupt:
            _con.print("\n[yellow]Workflow interrupted[/yellow]")
        except Exception as exc:
            _con.print(f"[red]Error:[/red] {exc}")

    # ── tools ─────────────────────────────────────────────────────────

    def do_tools(self, arg: str):
        """tools [--installed | --missing | <category>]  — list registered tools"""
        arg = arg.strip()
        tools = tool_registry.list_all()
        if arg == "--installed":
            tools = [t for t in tools if t.installed]
        elif arg == "--missing":
            tools = [t for t in tools if not t.installed]
        elif arg:
            from framework.registry.tool_registry import ToolCategory as TC
            try:
                tools = tool_registry.list_all(TC(arg))
            except ValueError:
                pass

        if _HAS_RICH:
            from rich.console import Console as RC
            from rich.table import Table as RT
            rc = RC()
            t = RT(title=f"Tool Registry ({len(tools)} tools)", border_style="red")
            t.add_column("Name", style="bold")
            t.add_column("Category", style="yellow")
            t.add_column("Method", style="dim")
            t.add_column("Installed")
            t.add_column("Description", style="dim")
            for tool in tools:
                status = "[green]✓[/green]" if tool.installed else "[red]✗[/red]"
                t.add_row(tool.name, tool.category.value, tool.install_type.value, status, tool.description[:50])
            rc.print(t)
        else:
            for tool in tools:
                print(f"  {'✓' if tool.installed else '✗'} {tool.name:25} {tool.category.value:20} {tool.description[:40]}")

    def do_install(self, arg: str):
        """install <tool_name>  — install a tool from the registry"""
        self._history.append(f"install {arg}".strip())
        name = arg.strip()
        if not name:
            _con.print("[red]Usage: install <tool_name>[/red]")
            return
        _con.print(f"Installing [bold]{name}[/bold]…")
        ok = tool_registry.install(name)
        if ok:
            _con.print(f"[green]✓ {name} installed[/green]")
        else:
            _con.print(f"[red]✗ Failed to install {name}[/red]")

    # ── misc ──────────────────────────────────────────────────────────

    def do_reload(self, _):
        """reload  — hot-reload all modules from disk"""
        self._history.append("reload")
        count = module_loader.load_all()
        _con.print(f"[green]Reloaded {count} modules[/green]")

    def do_unset(self, arg: str):
        """unset <option>  — clear current module option value"""
        if not self._active_module:
            _con.print("[yellow]No module selected.[/yellow]")
            return
        key = arg.strip()
        if not key:
            _con.print("[red]Usage: unset <option>[/red]")
            return
        if key in self._active_options:
            del self._active_options[key]
            _con.print(f"[green]Unset {key}[/green]")
        else:
            _con.print(f"[yellow]{key} not set[/yellow]")

    def do_options(self, _):
        """options  — metasploit-style alias for: show options"""
        self._show_options()

    def do_save(self, arg: str):
        """save <file.json>  — save active module + options as a resource file"""
        path = arg.strip()
        if not path:
            _con.print("[red]Usage: save <file.json>[/red]")
            return
        payload = {
            "module": self._active_module_path,
            "options": self._active_options,
            "saved_at": datetime.utcnow().isoformat(),
        }
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        _con.print(f"[green]Saved resource file:[/green] {path}")

    def do_load(self, arg: str):
        """load <file.json>  — load module/options resource file"""
        path = arg.strip()
        if not path:
            _con.print("[red]Usage: load <file.json>[/red]")
            return
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        module = data.get("module")
        if module:
            self.do_use(module)
        for k, v in (data.get("options") or {}).items():
            self._active_options[k] = v
        _con.print(f"[green]Loaded:[/green] {path}")

    def do_history(self, _):
        """history  — show recent console commands"""
        if not self._history:
            _con.print("[dim]No command history.[/dim]")
            return
        for idx, item in enumerate(self._history[-100:], 1):
            _con.print(f"  {idx:3d}  {item}")

    def do_jobs(self, _):
        """jobs  — show recent jobs"""
        self._show_jobs()

    def do_findings(self, arg: str):
        """findings [--severity critical|high|medium|low|info]"""
        severity = None
        if "--severity" in arg:
            parts = arg.split()
            idx = parts.index("--severity")
            if idx + 1 < len(parts):
                severity = parts[idx + 1]
        findings = db.list_findings(severity=severity, limit=50)
        for f in findings:
            sev = f.get("severity", "info").upper()
            _con.print(f"  [{sev:8}] {f.get('title', '')[:60]:60} {f.get('target', '')}")

    def do_exit(self, _):
        """exit — quit the console"""
        _con.print("[dim]Goodbye.[/dim]")
        return True

    do_quit = do_exit

    def default(self, line: str):
        _con.print(f"[red]Unknown command:[/red] {line}  (type 'help' for commands)")


def run_console():
    """Entry point for the interactive console."""
    console = RTFConsole()
    console.start()
