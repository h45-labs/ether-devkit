"""Tests for adapter generator."""

import tempfile
from pathlib import Path

from ether_devkit.generator import scaffold_adapter
from ether_devkit.validator import validate_adapter_directory


def test_scaffold_subprocess_adapter():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        paths = scaffold_adapter(
            tool_name="dummy_tool",
            target_root=tmp_path,
            tier="subprocess",
            binary="dummy",
            category="Network Reconnaissance",
            categories=["network"],
            accepts=["network.host"],
            produces=["network.service"],
        )

        assert paths["manifest"].exists()
        assert paths["adapter"].exists()
        assert paths["fixture"].exists()
        assert paths["test"].exists()

        # Verify adapter has sanitize_output, ether imports, and test file has test_sanitize_output
        adapter_code = paths["adapter"].read_text(encoding="utf-8")
        assert "def sanitize_output(self, raw_stdout: str) -> str:" in adapter_code
        assert "from ether.registry.adapter import ToolAdapter" in adapter_code
        assert "from ether.schemas.network import NetworkService" in adapter_code

        test_code = paths["test"].read_text(encoding="utf-8")
        assert "def test_sanitize_output():" in test_code
        assert "from ether.schemas.base import BaseFinding" in test_code

        # Validate generated adapter directory
        tool_dir = tmp_path / "tools" / "dummy_tool"
        result = validate_adapter_directory(tool_dir)
        assert result.is_valid
        assert len(result.errors) == 0


def test_scaffold_coroutine_adapter():
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        paths = scaffold_adapter(
            tool_name="coroutine_dummy",
            target_root=tmp_path,
            tier="coroutine",
            category="Web Reconnaissance",
            categories=["web"],
            accepts=["web.endpoint"],
            produces=["web.endpoint"],
        )

        assert paths["manifest"].exists()
        manifest_text = paths["manifest"].read_text(encoding="utf-8")
        assert 'execution_tier = "coroutine"' in manifest_text
        assert 'binary = ""' in manifest_text

        tool_dir = tmp_path / "tools" / "coroutine_dummy"
        result = validate_adapter_directory(tool_dir)
        assert result.is_valid
        assert len(result.errors) == 0
