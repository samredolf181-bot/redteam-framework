from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

from framework.modules.osint.identity_fusion import IdentityFusionModule


class _DummyIdentity(IdentityFusionModule):
    async def run_command_async(self, cmd, timeout=300, cwd=None):
        head = cmd[0]
        if head in {"sherlock", "maigret", "socialscan", "blackbird"}:
            return "[+] GitHub: https://github.com/targetuser\nEmail: target@example.com\nhandle: target_user", "", 0
        if head in {"holehe", "h8mail", "emailrep"}:
            return "target@example.com found on service, profile https://x.com/targetuser", "", 0
        return "", "", 0


def test_identity_fusion_json_export(tmp_path: Path):
    mod = _DummyIdentity()
    with patch.object(mod, "_is_tool_available", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "email": "target@example.com",
                    "output_format": "json",
                    "output_file": str(tmp_path / "out.json"),
                }
            )
        )
    assert result.success is True
    out = Path(result.output["output_file"])
    data = json.loads(out.read_text())
    assert "target@example.com" in data["entities"]["emails"]
    assert "B" in data["pipeline"]["stages"]
    assert "K" in data["pipeline"]["stages"]


def test_identity_fusion_html_export(tmp_path: Path):
    mod = _DummyIdentity()
    with patch.object(mod, "_is_tool_available", return_value=True):
        result = asyncio.run(
            mod.execute(
                {
                    "username": "targetuser",
                    "email": "target@example.com",
                    "output_format": "html",
                    "output_file": str(tmp_path / "out.html"),
                }
            )
        )
    assert result.success is True
    out = Path(result.output["output_file"])
    assert out.exists()
    assert "<html>" in out.read_text()
