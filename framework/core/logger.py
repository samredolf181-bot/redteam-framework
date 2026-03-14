"""
RedTeam Framework - Logging System
Structured logging with optional Rich console output.
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path
from typing import Optional


# ── optional Rich integration ──────────────────────────────────────────────
try:
    from rich.logging import RichHandler
    from rich.console import Console
    _RICH = True
    _console = Console(stderr=True)
except ImportError:
    _RICH = False
    _console = None  # type: ignore


# ── log format ──────────────────────────────────────────────────────────────
_FMT = "%(asctime)s | %(levelname)-8s | %(name)-30s | %(message)s"
_DATE_FMT = "%Y-%m-%d %H:%M:%S"

# Keep a registry of already-configured loggers to avoid double-handlers
_configured: set[str] = set()


def get_logger(
    name: str = "rtf",
    level: str = "INFO",
    log_file: Optional[str] = None,
    rich_console: bool = True,
) -> logging.Logger:
    """
    Return a configured logger.

    Parameters
    ----------
    name        : Logger name (dotted hierarchy supported).
    level       : Logging level string (DEBUG / INFO / WARNING / ERROR).
    log_file    : Optional path to a rotating log file.
    rich_console: Use Rich handler when the library is available.
    """
    logger = logging.getLogger(name)

    if name in _configured:
        return logger

    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    # ── console handler ───────────────────────────────────────────────
    if _RICH and rich_console:
        console_handler: logging.Handler = RichHandler(
            rich_tracebacks=True,
            show_path=False,
            markup=True,
        )
        console_handler.setFormatter(logging.Formatter("%(message)s", datefmt="[%X]"))
    else:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(logging.Formatter(_FMT, datefmt=_DATE_FMT))

    logger.addHandler(console_handler)

    # ── file handler ─────────────────────────────────────────────────
    if log_file:
        _ensure_dir(log_file)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=10 * 1024 * 1024,  # 10 MB
            backupCount=5,
            encoding="utf-8",
        )
        file_handler.setFormatter(logging.Formatter(_FMT, datefmt=_DATE_FMT))
        logger.addHandler(file_handler)

    _configured.add(name)
    return logger


def configure_root_logger(level: str = "INFO", log_file: Optional[str] = None) -> None:
    """Configure the root 'rtf' logger used by the entire framework."""
    get_logger("rtf", level=level, log_file=log_file, rich_console=True)


def _ensure_dir(file_path: str) -> None:
    Path(file_path).parent.mkdir(parents=True, exist_ok=True)
