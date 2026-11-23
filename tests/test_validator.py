"""Tests for manifest and adapter validation."""

import tempfile
from pathlib import Path

import pytest

from ether_devkit.validator import (
    validate_adapter_directory,
    validate_manifest_content,
)


def test_valid_manifest_content():
    content = """
[meta]
name = "testtool"
description = "A comprehensive test tool"
one_line_summary = "test tool summary"
category = "Network Reconnaissance"
categories = ["network"]
binary = "testtool"
execution_tier = "subprocess"
theory = "RFC 793 compliance"

[modes]
learning = true
power = false

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]

[learning]
enabled = true

[[learning.recipes]]
name = "Standard Run"
difficulty = "Beginner"
description = "Default scan"
flags = ["-t", "{target}"]

[learning.recipes.theory]
concept = "Testing Concept"
explanation = "Detailed explanation"
packet_wire_summary = "SYN -> ACK"
remediation = "Fix ports"
"""
    result, _data = validate_manifest_content(content)
    assert result.is_valid
    assert len(result.errors) == 0


def test_valid_coroutine_manifest_content():
    content = """
[meta]
name = "coroutinetool"
description = "A pure-Python coroutine tool"
one_line_summary = "pure python discovery engine"
category = "Web Reconnaissance"
categories = ["web", "recon"]
binary = ""
execution_tier = "coroutine"

[modes]
learning = true
power = true

[input]
accepts = ["web.endpoint"]

[output]
produces = ["web.endpoint"]
"""
    result, _data = validate_manifest_content(content)
    assert result.is_valid
    assert len(result.errors) == 0


def test_invalid_execution_tier():
    content = """
[meta]
name = "badtier"
description = "Bad tier tool"
one_line_summary = "summary"
category = "Network"
categories = ["network"]
binary = "badtier"
execution_tier = "quantum"

[modes]
learning = false
power = false

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
"""
    result, _ = validate_manifest_content(content)
    assert not result.is_valid
    assert any("execution_tier ('quantum') must be one of" in e for e in result.errors)


def test_invalid_manifest_missing_meta():
    content = """
[modes]
learning = true
power = false
"""
    result, _ = validate_manifest_content(content)
    assert not result.is_valid
    assert any("Missing or invalid [meta]" in e for e in result.errors)


def test_invalid_difficulty():
    content = """
[meta]
name = "testtool"
description = "A test tool"
one_line_summary = "test summary"
category = "Network Reconnaissance"
categories = ["network"]
binary = "testtool"

[modes]
learning = true
power = false

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]

[learning]
enabled = true

[[learning.recipes]]
name = "Standard Run"
difficulty = "SuperHard"
description = "Default scan"
flags = ["-t", "{target}"]

[learning.recipes.theory]
concept = "Concept"
explanation = "Explanation"
packet_wire_summary = "Wire"
remediation = "Remediation"
"""
    result, _ = validate_manifest_content(content)
    assert not result.is_valid
    assert any("invalid 'difficulty'" in e for e in result.errors)


def test_validate_adapter_sanitize_output():
    with tempfile.TemporaryDirectory() as tmpdir:
        tool_dir = Path(tmpdir)
        (tool_dir / "__init__.py").write_text("", encoding="utf-8")
        (tool_dir / "manifest.toml").write_text("""
[meta]
name = "santool"
description = "Sanitizer test tool"
one_line_summary = "test summary"
category = "Network"
categories = ["network"]
binary = "santool"

[modes]
learning = true
power = true

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
""", encoding="utf-8")

        # 1. Valid synchronous sanitize_output
        (tool_dir / "adapter.py").write_text("""
class SantoolAdapter:
    def validate_install(self): return True
    def build_command(self, target, params): return ["santool"]
    async def parse_output(self, raw_stdout, target, context=None): pass
    def sanitize_output(self, raw_stdout: str) -> str: return raw_stdout.strip()
""", encoding="utf-8")

        res = validate_adapter_directory(tool_dir)
        assert res.is_valid

        # 2. Invalid async sanitize_output
        (tool_dir / "adapter.py").write_text("""
class SantoolAdapter:
    def validate_install(self): return True
    def build_command(self, target, params): return ["santool"]
    async def parse_output(self, raw_stdout, target, context=None): pass
    async def sanitize_output(self, raw_stdout: str) -> str: return raw_stdout.strip()
""", encoding="utf-8")

        res_async = validate_adapter_directory(tool_dir)
        assert not res_async.is_valid
        assert any("defines 'sanitize_output' as async" in e for e in res_async.errors)


def test_validate_adapter_directory_rejects_dunder_and_hidden():
    with tempfile.TemporaryDirectory() as tmpdir:
        dunder_dir = Path(tmpdir) / "__pycache__"
        dunder_dir.mkdir()
        res = validate_adapter_directory(dunder_dir)
        assert not res.is_valid
        assert any("Cannot validate internal or hidden directory" in e for e in res.errors)

        hidden_dir = Path(tmpdir) / ".git"
        hidden_dir.mkdir()
        res_hidden = validate_adapter_directory(hidden_dir)
        assert not res_hidden.is_valid
        assert any("Cannot validate internal or hidden directory" in e for e in res_hidden.errors)


def test_validate_adapter_ast_security_shell_true():
    with tempfile.TemporaryDirectory() as tmpdir:
        tool_dir = Path(tmpdir)
        (tool_dir / "__init__.py").write_text("", encoding="utf-8")
        (tool_dir / "manifest.toml").write_text("""
[meta]
name = "shelltool"
description = "Shell tool"
one_line_summary = "test summary"
category = "Network"
categories = ["network"]
binary = "shelltool"

[modes]
learning = true
power = true

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
""", encoding="utf-8")

        (tool_dir / "adapter.py").write_text("""
import subprocess

class ShellToolAdapter:
    def validate_install(self): return True
    def build_command(self, target, params):
        subprocess.run("echo hi", shell=True)
        return ["shelltool"]
    async def parse_output(self, raw_stdout, target, context=None): pass
""", encoding="utf-8")

        res = validate_adapter_directory(tool_dir)
        assert not res.is_valid
        assert any("invokes process with shell=True" in e for e in res.errors)


def test_validate_adapter_ast_security_unsafe_functions():
    with tempfile.TemporaryDirectory() as tmpdir:
        tool_dir = Path(tmpdir)
        (tool_dir / "__init__.py").write_text("", encoding="utf-8")
        (tool_dir / "manifest.toml").write_text("""
[meta]
name = "unsafetool"
description = "Unsafe tool"
one_line_summary = "test summary"
category = "Network"
categories = ["network"]
binary = "unsafetool"

[modes]
learning = true
power = true

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
""", encoding="utf-8")

        (tool_dir / "adapter.py").write_text("""
import os

class UnsafeToolAdapter:
    def validate_install(self): return True
    def build_command(self, target, params):
        os.system("whoami")
        return ["unsafetool"]
    async def parse_output(self, raw_stdout, target, context=None): pass
""", encoding="utf-8")

        res = validate_adapter_directory(tool_dir)
        assert not res.is_valid
        assert any("invokes unsafe shell execution" in e for e in res.errors)


def test_validate_adapter_catches_deprecated_cyguide_import():
    with tempfile.TemporaryDirectory() as tmpdir:
        tool_dir = Path(tmpdir)
        (tool_dir / "__init__.py").write_text("", encoding="utf-8")
        (tool_dir / "manifest.toml").write_text("""
[meta]
name = "legacytool"
description = "Legacy import test tool"
one_line_summary = "test summary"
category = "Network"
categories = ["network"]
binary = "legacytool"

[modes]
learning = true
power = true

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
""", encoding="utf-8")

        (tool_dir / "adapter.py").write_text("""
from cyguide.engine.adapter import ToolAdapter

class LegacyToolAdapter(ToolAdapter):
    def validate_install(self): return True
    def build_command(self, target, params): return ["legacytool"]
    async def parse_output(self, raw_stdout, target, context=None): pass
""", encoding="utf-8")

        res = validate_adapter_directory(tool_dir)
        assert not res.is_valid
        assert any("deprecated namespace 'cyguide.engine.adapter'" in e for e in res.errors)


def test_validate_coroutine_adapter_passes():
    with tempfile.TemporaryDirectory() as tmpdir:
        tool_dir = Path(tmpdir)
        (tool_dir / "__init__.py").write_text("", encoding="utf-8")
        (tool_dir / "manifest.toml").write_text("""
[meta]
name = "coroutinetool"
description = "Coroutine test tool"
one_line_summary = "test summary"
category = "Network"
categories = ["network"]
binary = ""
execution_tier = "coroutine"

[modes]
learning = true
power = true

[input]
accepts = ["network.host"]

[output]
produces = ["network.service"]
""", encoding="utf-8")

        (tool_dir / "adapter.py").write_text("""
from ether.registry.adapter import ToolAdapter

class CoroutineToolAdapter(ToolAdapter):
    execution_tier = "coroutine"
    def validate_install(self): return True
    async def execute_action(self, target, params, context): yield target
""", encoding="utf-8")

        res = validate_adapter_directory(tool_dir)
        assert res.is_valid


def test_validate_real_ether_tools():
    """Verify that all production tools in ether/tools pass validation without errors."""
    ether_tools = Path("/home/harsh/Documents/ether/tools")
    if not ether_tools.exists():
        pytest.skip("Ether tools directory not found")

    candidates = [p for p in ether_tools.iterdir() if p.is_dir() and not p.name.startswith((".", "__"))]
    assert len(candidates) >= 12

    for tool_dir in candidates:
        res = validate_adapter_directory(tool_dir)
        assert res.is_valid, f"Tool {tool_dir.name} failed validation with errors: {res.errors}"
