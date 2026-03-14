from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

from framework.modules.osint.identity_fusion import IdentityFusionModule


class _DummyIdentity(IdentityFusionModule):
    async def run_command_async(self, cmd, timeout=300, cwd=None):
        joined = " ".join(cmd)
        if "sherlock" in joined:
            return "[+] GitHub: https://github.com/targetuser\nEmail: target@example.com", "", 0
        if "maigret" in joined:
            return "FOUND username target_user on https://x.com/targetuser", "", 0
        return "", "", 0


def test_identity_fusion_json_export(tmp_path: Path):
    mod = _DummyIdentity()
    with patch.object(_DummyIdentity, "_tool_exists", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "output_format": "json",
                    "output_file": str(tmp_path / "out.json"),
                    "enable_stages": "B,J,K",
                }
            )
        )
    assert result.success is True
    out = Path(result.output["output_file"])
    assert out.exists()
    data = json.loads(out.read_text())
    assert "target@example.com" in data["entities"]["emails"]
    assert any(u.startswith("http") for u in data["entities"]["urls"])


def test_identity_fusion_csv_export(tmp_path: Path):
    mod = _DummyIdentity()
    with patch.object(_DummyIdentity, "_tool_exists", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "output_format": "csv",
                    "output_file": str(tmp_path / "out.csv"),
                    "enable_stages": "B,K",
                }
            )
        )
    assert result.success is True
    out = Path(result.output["output_file"])
    assert out.exists()
    text = out.read_text()
    assert "type,value" in text


def test_identity_fusion_resilient_when_tools_missing(tmp_path: Path):
    mod = _DummyIdentity()
    with patch.object(_DummyIdentity, "_tool_exists", return_value=False):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "output_format": "json",
                    "output_file": str(tmp_path / "missing.json"),
                    "enable_stages": "B,J,K",
                }
            )
        )
    assert result.success is True
    summary = result.output["summary"]
    assert summary["tools_missing"] > 0
