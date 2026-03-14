from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

from framework.modules.osint.identity_fusion import IdentityFusionModule


class _DummyIdentity(IdentityFusionModule):
    async def run_command_async(self, cmd, timeout=300, cwd=None):
        if "sherlock" in cmd:
            return "[+] GitHub: https://github.com/targetuser\nEmail: target@example.com", "", 0
        if "maigret" in cmd:
            return "FOUND username target_user on https://x.com/targetuser", "", 0
        return "", "", 0


def test_identity_fusion_json_export(tmp_path: Path):
    mod = _DummyIdentity()
    with patch("framework.modules.osint.identity_fusion.shutil_which", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "output_format": "json",
                    "output_file": str(tmp_path / "out.json"),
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
    with patch("framework.modules.osint.identity_fusion.shutil_which", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "output_format": "csv",
                    "output_file": str(tmp_path / "out.csv"),
                }
            )
        )
    assert result.success is True
    out = Path(result.output["output_file"])
    assert out.exists()
    text = out.read_text()
    assert "type,value" in text
