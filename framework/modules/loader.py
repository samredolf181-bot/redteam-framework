"""
RedTeam Framework - Module Loader
Discovers, imports, and caches all BaseModule subclasses found in the
framework/modules/**  and any user-provided external module directories.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import pkgutil
import sys
from pathlib import Path
from typing import Dict, List, Optional, Type

from framework.core.exceptions import ModuleLoadError, ModuleNotFoundError
from framework.core.logger import get_logger
from framework.modules.base import BaseModule

log = get_logger("rtf.loader")


class ModuleLoader:
    """
    Dynamic module loader with a flat module path registry.

    Module paths follow the convention:
        <category>/<module_filename>   e.g. "recon/subdomain_enum"

    Usage
    -----
    loader = ModuleLoader()
    loader.load_all()
    mod_class = loader.get("recon/subdomain_enum")
    instance  = mod_class()
    """

    def __init__(self) -> None:
        # path → class mapping
        self._registry: Dict[str, Type[BaseModule]] = {}
        # extra search directories registered by user/plugins
        self._extra_dirs: List[Path] = []

    # ── public interface ────────────────────────────────────────────

    def load_all(self, extra_dirs: Optional[List[str]] = None) -> int:
        """
        Discover and load all modules.
        Returns the number of modules successfully loaded.
        """
        # Built-in module package
        base = Path(__file__).parent
        count = self._scan_package_dir(base)

        # Extra user directories
        if extra_dirs:
            for d in extra_dirs:
                p = Path(d)
                if p.is_dir():
                    self._extra_dirs.append(p)
                    count += self._scan_filesystem_dir(p)

        for d in self._extra_dirs:
            count += self._scan_filesystem_dir(d)

        log.info(f"Loaded {count} modules from {len(self._registry)} registered paths")
        return count

    def get(self, module_path: str) -> Type[BaseModule]:
        """
        Retrieve a module class by its path.

        Raises ModuleNotFoundError if not found.
        """
        cls = self._registry.get(module_path)
        if cls is None:
            # Try partial / fuzzy match
            matches = [k for k in self._registry if module_path.lower() in k.lower()]
            if len(matches) == 1:
                return self._registry[matches[0]]
            if len(matches) > 1:
                raise ModuleNotFoundError(
                    f"Ambiguous path '{module_path}'. Matches: {matches}"
                )
            raise ModuleNotFoundError(f"Module not found: '{module_path}'")
        return cls

    def instantiate(self, module_path: str) -> BaseModule:
        """Convenience: get class + instantiate."""
        return self.get(module_path)()

    def list_modules(
        self, category: Optional[str] = None
    ) -> List[Dict[str, object]]:
        """Return metadata for all loaded modules, optionally filtered by category."""
        result = []
        for path, cls in self._registry.items():
            try:
                meta = cls().info()
            except Exception:
                meta = {"name": path, "description": "", "category": "unknown"}
            if category and meta.get("category") != category:
                continue
            result.append(
                {
                    "path": path,
                    "name": meta.get("name", path),
                    "description": meta.get("description", ""),
                    "category": meta.get("category", "unknown"),
                    "author": meta.get("author", ""),
                    "version": meta.get("version", "1.0"),
                }
            )
        return sorted(result, key=lambda x: (x["category"], x["name"]))  # type: ignore

    def categories(self) -> List[str]:
        """Return sorted list of distinct module categories."""
        cats: set = set()
        for cls in self._registry.values():
            try:
                cats.add(cls().info().get("category", "unknown"))
            except Exception:
                pass
        return sorted(cats)

    def search(self, query: str) -> List[Dict[str, object]]:
        """Full-text search across module name + description."""
        q = query.lower()
        results = []
        for m in self.list_modules():
            blob = f"{m['name']} {m['description']} {m['category']} {m.get('author','')}".lower()
            if q in blob:
                results.append(m)
        return results

    def reload(self, module_path: str) -> None:
        """Hot-reload a single module (for dev use)."""
        cls = self._registry.get(module_path)
        if cls is None:
            raise ModuleNotFoundError(module_path)
        mod = sys.modules.get(cls.__module__)
        if mod:
            importlib.reload(mod)
            self._register_from_module(mod, module_path.rsplit("/", 1)[0])
        log.info(f"Reloaded: {module_path}")

    # ── scanning helpers ─────────────────────────────────────────────

    def _scan_package_dir(self, base: Path) -> int:
        """Walk the framework/modules package tree."""
        count = 0
        for importer, pkg_name, is_pkg in pkgutil.walk_packages(
            path=[str(base)],
            prefix="framework.modules.",
            onerror=lambda name: log.warning(f"Import error scanning {name}"),
        ):
            if is_pkg or pkg_name.endswith(".base"):
                continue
            try:
                mod = importlib.import_module(pkg_name)
                # category = second-to-last segment  e.g. framework.modules.recon.subdomain
                parts = pkg_name.split(".")
                if len(parts) >= 3:
                    category = parts[-2]  # e.g. "recon"
                    count += self._register_from_module(mod, category)
            except Exception as exc:
                log.warning(f"Failed to import {pkg_name}: {exc}")
        return count

    def _scan_filesystem_dir(self, directory: Path) -> int:
        """Load .py files from an arbitrary filesystem directory."""
        count = 0
        for py_file in directory.rglob("*.py"):
            if py_file.name.startswith("_"):
                continue
            category = py_file.parent.name
            try:
                spec = importlib.util.spec_from_file_location(
                    f"ext_modules.{category}.{py_file.stem}", py_file
                )
                if spec is None or spec.loader is None:
                    continue
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore
                count += self._register_from_module(mod, category)
            except Exception as exc:
                log.warning(f"Failed to load {py_file}: {exc}")
        return count

    def _register_from_module(self, mod: object, category: str) -> int:
        """
        Find all BaseModule subclasses in a loaded Python module
        and register them under  <category>/<filename_stem>.
        """
        count = 0
        for _name, cls in inspect.getmembers(mod, inspect.isclass):
            if (
                issubclass(cls, BaseModule)
                and cls is not BaseModule
                and cls.__module__ == getattr(mod, "__name__", None)
            ):
                try:
                    # derive path from module filename stem
                    src = inspect.getfile(cls)
                    stem = Path(src).stem
                    path = f"{category}/{stem}"
                    if path not in self._registry:
                        self._registry[path] = cls
                        log.debug(f"  ↳ registered {path} → {cls.__name__}")
                        count += 1
                except Exception as exc:
                    log.warning(f"Could not register {cls}: {exc}")
        return count


# Module-level singleton
module_loader = ModuleLoader()
