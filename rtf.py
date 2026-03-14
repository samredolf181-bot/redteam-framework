#!/usr/bin/env python3
"""
RedTeam Framework (RTF) — Main Entry Point

Usage:
  rtf console                    — Interactive operator console
  rtf api                        — Start REST API server
  rtf dashboard                  — Start web dashboard
  rtf install [--skip-apt] …     — Run the installer
  rtf module run <path> [opts]   — Run a single module (CLI)
  rtf workflow run <n> [opts]  — Run a workflow (CLI)
  rtf tools list [--installed]   — List registered tools
  rtf tools install <name>       — Install a specific tool
  rtf jobs                       — Show recent jobs
  rtf findings                   — Show recent findings
  rtf version                    — Print version
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

# Ensure framework is importable
sys.path.insert(0, str(Path(__file__).resolve().parent))

from framework.core.config import config
from framework.core.logger import configure_root_logger, get_logger

log = get_logger("rtf.main")

VERSION = "1.0.0"


def _init_framework() -> None:
    config.load()
    configure_root_logger(
        level=config.get("log_level", "INFO"),
        log_file=config.get("log_file"),
    )
    from framework.db.database import db
    db.init(config.get("db_path"))


# ── Sub-command handlers ──────────────────────────────────────────────────

def cmd_console(_args: argparse.Namespace) -> None:
    _init_framework()
    from framework.cli.console import run_console
    run_console()


def cmd_api(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.api.server import run_server
    run_server(
        host=args.host or None,
        port=args.port or None,
    )


def cmd_dashboard(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.dashboard.app import run_dashboard
    run_dashboard(
        host=args.host or None,
        port=args.port or None,
    )


def cmd_install(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.installer.installer import run_installer

    cats = args.categories.split(",") if args.categories else None
    summary = asyncio.run(
        run_installer(
            skip_apt=args.skip_apt,
            skip_go=args.skip_go,
            skip_rust=args.skip_rust,
            skip_python=args.skip_python,
            skip_repos=args.skip_repos,
            categories=cats,
        )
    )
    print(json.dumps(summary, indent=2))


def cmd_module(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.modules.loader import module_loader

    module_loader.load_all()

    if args.module_subcommand == "list":
        mods = module_loader.list_modules(category=args.category or None)
        for m in mods:
            print(f"  {m['path']:45} {m['category']:20} {m['description'][:60]}")

    elif args.module_subcommand == "info":
        cls = module_loader.get(args.path)
        inst = cls()
        print(json.dumps(inst.info(), indent=2))
        for opt in inst.show_options():
            req = "*" if opt["required"] else " "
            print(f"  {req} {opt['name']:20} {opt['description']}")

    elif args.module_subcommand == "run":
        cls = module_loader.get(args.path)
        opts = json.loads(args.options) if args.options else {}
        inst = cls()
        result = asyncio.run(inst.execute(opts))
        print(json.dumps(result.to_dict(), indent=2, default=str))

    elif args.module_subcommand == "search":
        results = module_loader.search(args.query)
        for m in results:
            print(f"  {m['path']:45} {m['category']:20} {m['description'][:60]}")


def cmd_workflow(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.workflows.engine import BUILTIN_WORKFLOWS, get_workflow

    if args.workflow_subcommand == "list":
        for name, cls in BUILTIN_WORKFLOWS.items():
            print(f"  {name:25} {cls().description}")

    elif args.workflow_subcommand == "run":
        opts = json.loads(args.options) if args.options else {}
        wf = get_workflow(args.name, opts)
        result = asyncio.run(wf.run(
            output_dir=args.output_dir or None
        ))
        print(json.dumps(result.to_dict(), indent=2, default=str))


def cmd_tools(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.registry.tool_registry import tool_registry, ToolCategory

    if args.tools_subcommand == "list":
        tool_registry.refresh()
        cat = ToolCategory(args.category) if args.category else None
        tools = tool_registry.list_all(category=cat)
        if args.installed:
            tools = [t for t in tools if t.installed]
        elif args.missing:
            tools = [t for t in tools if not t.installed]
        for t in tools:
            status = "✓" if t.installed else "✗"
            print(f"  {status} {t.name:30} {t.category.value:20} {t.description[:50]}")

    elif args.tools_subcommand == "install":
        tool_registry.refresh()
        ok = tool_registry.install(args.name)
        print("OK" if ok else "FAILED")

    elif args.tools_subcommand == "summary":
        tool_registry.refresh()
        print(json.dumps(tool_registry.summary(), indent=2))


def cmd_jobs(_args: argparse.Namespace) -> None:
    _init_framework()
    from framework.db.database import db
    jobs = db.list_jobs(limit=50)
    for j in jobs:
        print(f"  {j['id'][:8]}  {j['name']:30} {j['status']:12} {str(j.get('created_at',''))[:16]}")


def cmd_findings(args: argparse.Namespace) -> None:
    _init_framework()
    from framework.db.database import db
    findings = db.list_findings(severity=args.severity or None, limit=100)
    for f in findings:
        print(f"  [{f.get('severity','info').upper():8}] {f.get('title','')[:60]:60}  {f.get('target','')}")


def cmd_version(_args: argparse.Namespace) -> None:
    print(f"RedTeam Framework v{VERSION}")


# ── Argument parser ───────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rtf",
        description="RedTeam Framework — Modular Offensive Security Platform",
    )
    subs = parser.add_subparsers(dest="command")

    # console
    subs.add_parser("console", help="Start interactive operator console")

    # api
    api_p = subs.add_parser("api", help="Start REST API server")
    api_p.add_argument("--host", default="")
    api_p.add_argument("--port", type=int, default=0)

    # dashboard
    dash_p = subs.add_parser("dashboard", help="Start web dashboard")
    dash_p.add_argument("--host", default="")
    dash_p.add_argument("--port", type=int, default=0)

    # install
    inst_p = subs.add_parser("install", help="Run the full installer")
    inst_p.add_argument("--skip-apt", action="store_true")
    inst_p.add_argument("--skip-go", action="store_true")
    inst_p.add_argument("--skip-rust", action="store_true")
    inst_p.add_argument("--skip-python", action="store_true")
    inst_p.add_argument("--skip-repos", action="store_true")
    inst_p.add_argument("--categories", default="", help="Comma-separated categories to clone")

    # module
    mod_p = subs.add_parser("module", help="Module management")
    mod_subs = mod_p.add_subparsers(dest="module_subcommand")
    mod_list = mod_subs.add_parser("list")
    mod_list.add_argument("--category", default="")
    mod_info = mod_subs.add_parser("info")
    mod_info.add_argument("path")
    mod_run = mod_subs.add_parser("run")
    mod_run.add_argument("path")
    mod_run.add_argument("--options", default="", help="JSON options dict")
    mod_search = mod_subs.add_parser("search")
    mod_search.add_argument("query")

    # workflow
    wf_p = subs.add_parser("workflow", help="Workflow management")
    wf_subs = wf_p.add_subparsers(dest="workflow_subcommand")
    wf_subs.add_parser("list")
    wf_run = wf_subs.add_parser("run")
    wf_run.add_argument("name")
    wf_run.add_argument("--options", default="", help="JSON options dict")
    wf_run.add_argument("--output-dir", default="", dest="output_dir")

    # tools
    tools_p = subs.add_parser("tools", help="Tool registry")
    tools_subs = tools_p.add_subparsers(dest="tools_subcommand")
    tools_list = tools_subs.add_parser("list")
    tools_list.add_argument("--installed", action="store_true")
    tools_list.add_argument("--missing", action="store_true")
    tools_list.add_argument("--category", default="")
    tools_subs.add_parser("summary")
    tools_inst = tools_subs.add_parser("install")
    tools_inst.add_argument("name")

    # jobs
    subs.add_parser("jobs", help="List recent jobs")

    # findings
    find_p = subs.add_parser("findings", help="List findings")
    find_p.add_argument("--severity", default="")

    # version
    subs.add_parser("version")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "console": cmd_console,
        "api": cmd_api,
        "dashboard": cmd_dashboard,
        "install": cmd_install,
        "module": cmd_module,
        "workflow": cmd_workflow,
        "tools": cmd_tools,
        "jobs": cmd_jobs,
        "findings": cmd_findings,
        "version": cmd_version,
    }

    if not args.command:
        parser.print_help()
        sys.exit(0)

    fn = dispatch.get(args.command)
    if fn:
        fn(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
