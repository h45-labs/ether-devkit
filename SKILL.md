---
name: ether-devkit
description: Expert developer toolkit and authoring skill for Ether security tool adapters and OS kernel extensions. Use when creating or scaffolding a new tool adapter in tools/, editing manifest.toml recipes or protocol theory, implementing ToolAdapter parsers and command builders, sanitizing CLI output, writing hermetic parser tests, or running ether-devkit validation.
---

# Ether Adapter & Extension Authoring Skill

This skill guides the creation and maintenance of production-grade, deep tool adapters for **Ether**. Ether is a headless, reactive process supervisor, AST validator, and deterministic graph telemetry engine for cybersecurity tooling and autonomous AI agents.

Ether adheres to the **Smart Adapter / Simple Core** and **Deep Modules** architecture. The core kernel manages process lifecycles, streaming ring buffers, disk log spooling, deterministic SQLite graph persistence, and MCP interfaces without hardcoding tool-specific execution flags or output parsing logic.

Consult the standalone developer toolkit and CLI at [`h45-labs/ether-devkit`](https://github.com/h45-labs/ether-devkit) for automated scaffolding (`ether-devkit new`) and static AST validation (`ether-devkit validate`).

---

## 1. Architectural Invariants & Execution Tiers

### 1.1 Strict Headless Invariant
Ether contains **zero UI code, zero Textual imports, and zero presentation widgets**. Ether is an engine and kernel, not an interactive GUI/TUI application. Tool adapters must focus strictly on argument vector generation, binary validation, process execution, and schema parsing.

### 1.2 Two Execution Tiers
Ether supports two execution tiers:

1. **Tier A: Coroutine (`execution_tier = "coroutine"`)**:
   - Zero-binary, in-process asynchronous tools (e.g., `dnspython`, `http_probe`).
   - Runs directly within the asyncio event loop or thread executor without spawning external OS processes.
   - Manifest declares `binary = ""` and `execution_tier = "coroutine"`.
   - Adapter overrides `execute_action()` or native execution methods.

2. **Tier B: Subprocess (`execution_tier = "subprocess"`, Default)**:
   - Standard security tool binaries installed in the host OS `PATH` (e.g., `nmap`, `ffuf`, `nuclei`).
   - Spawned via argument vectors (`List[str]`) using `asyncio.create_subprocess_exec` through `CommandRunner`.
   - Manifest specifies the executable name in `binary = "<name>"`.
   - Adapter implements `build_command()` and `parse_output()`.

---

## 2. Directory Structure Contract

Every tool plugin in Ether must adhere to this file layout under `tools/<tool_name>/`:

```text
tools/<tool_name>/
├── __init__.py
├── manifest.toml         # Declarative contracts, parameters, curriculum recipes, RFC theory
├── adapter.py            # ToolAdapter (validate_install + build_command + parse_output + sanitize_output)
└── cli.py                # (Optional) Pure-Python CLI entry point for bundled tools (e.g. dnspython)

tests/fixtures/mock_tools/<tool_name>.(json|jsonl|txt)  # Raw sample output captured from tool
tests/unit/test_parsers/test_<tool_name>_parser.py     # Hermetic pytest unit test suite
```

---

## 3. Declarative Manifest Contract (`manifest.toml`)

The manifest defines the tool's integration points, schema input/output contracts, parameter configurations, and RFC protocol theory.

```toml
[meta]
name = "<tool_name>"
description = "Detailed multi-sentence explanation of tool purpose, mechanics, and capabilities."
one_line_summary = "Concise action-oriented summary for telemetry headers and selector badges."
category = "Network Reconnaissance" # Primary categorization
categories = ["recon", "network", "enumeration"] # AI explainer and indexing category tags
binary = "<binary_name>" # Executable name verified via PATH lookup (empty "" for coroutine tools)
execution_tier = "subprocess" # "subprocess" | "coroutine"
theory = """
### Protocol Theory & Standards
Explain underlying RFCs (e.g., RFC 793 TCP, RFC 9110 HTTP, RFC 1035 DNS) and transport mechanics.

### Core Detection & Enumeration Mechanics
* **Wire-Level Probing**: Detail flags, frame sequences, banner queries, and packet states.
* **Response Analysis**: How responses are translated into findings.

### Defensive Hardening & Remediation
* Stateful firewall configurations, ACL rules, and daemon hardening.
"""

[modes]
learning = true
power = true

[input]
accepts = ["network.host", "network.service", "web.endpoint"] # Accepted finding schemas

[output]
produces = ["network.service", "audit.misconfig", "vulnerability.found"] # Emitted finding schemas

[learning]
enabled = true

[[learning.recipes]]
name = "Standard Directory Discovery"
difficulty = "Beginner" # Beginner | Intermediate | Advanced
description = "Enumerate common directories and sensitive configuration files on target server."
flags = ["-u", "{url}", "-w", "{wordlist:common_dirs}"]

[learning.recipes.theory]
concept = "HTTP Response Code Analysis & Forced Browsing"
explanation = """
1. What the tool does: Emits rapid HTTP GET requests for dictionary entries appended to the base URL.
2. Flag selection: '-u' defines the endpoint target; '-w' mounts the wordlist.
3. Response interpretation: Status 200 indicates accessible resources; 301/302 indicates redirects; 403 reveals protected administrative surfaces.
"""
packet_wire_summary = "Client GET /admin -> Server HTTP/1.1 200 OK (Content-Length: 1024)"
remediation = "Disable directory listings, enforce strict role-based access control, and remove exposed backup/test files."

[power]
enabled = true
suggests = []
```

### Supported Macro Variables in Recipe Flags:
* `{target}`: Target IP, hostname, or endpoint URL.
* `{url}`: Full formatted HTTP/HTTPS URL (e.g., `http://10.0.0.1:80`).
* `{ip}`: Target host IP address.
* `{domain}`: Domain name identifier.
* `{port}`: Target service port number.
* `{cve_id}`: CVE identifier for targeted exploit lookups.
* `{wordlist}` / `{wordlist:<name>}`: Centralized wordlist macro expanded by `ether.registry.wordlists`. Built-in bundled wordlists:
  - `common_dirs`: Top web directories and sensitive files (raft / directory-list / common).
  - `subdomains_500`: High-frequency DNS subdomains for prefix enumeration.
  - `common_params`: Frequent HTTP GET/POST parameter names.
  - `common_usernames`: Standard administrative and service usernames.
  - `common_passwords`: Default credentials and common passwords.

---

## 4. Adapter Implementation Contract (`adapter.py`)

All adapters inherit from `ToolAdapter` in `ether.registry.adapter` and implement three core methods (plus an optional hook for output sanitization):

```python
"""<Tool Name> adapter."""

import json
import re
import shlex
from typing import Any, AsyncIterator, Dict, List, Optional

from ether.registry.adapter import ToolAdapter
from ether.registry.wordlists import substitute_wordlist_macros
from ether.schemas.base import BaseFinding
from ether.schemas.network import NetworkService
from ether.schemas.web import WebEndpoint


class ExampleAdapter(ToolAdapter):
    """Adapter for <tool_name>."""

    execution_tier = "subprocess"

    def validate_install(self) -> bool:
        """Verify binary is present in system PATH (or Python dependency is importable)."""
        return self.is_binary_available("<binary_name>")

    def sanitize_output(self, raw_stdout: str) -> str:
        """
        Strip tool-specific ASCII banners, progress lines, or noisy output before AI prompting.
        Conserves prompt tokens and prevents LLMs from hallucinating on ASCII art.
        """
        lines = []
        for line in raw_stdout.splitlines():
            s = line.strip()
            # Strip tool-specific ASCII art, progress meters, or loading logs:
            if s.startswith("::") or "Progress: [" in s or s.startswith("____") or s.startswith("====="):
                continue
            lines.append(line)
        return "\n".join(lines)

    def build_command(self, target: BaseFinding, params: Dict[str, Any]) -> List[str]:
        """Construct CLI arguments safely as an argument list (preventing shell injection)."""
        # 1. Extract target identifiers using ToolAdapter helper methods
        target_val = (
            self.extract_url(target)
            or self.extract_host(target)
            or self.extract_domain(target)
        )
        if not target_val:
            raise ValueError(f"Target finding {target.schema_type} missing valid target identifier.")

        # 2. Process user flags and expand wordlist macros
        raw_flags = params.get("raw_flags", "").strip()
        raw_flags, _ = substitute_wordlist_macros(raw_flags)
        flag_args = shlex.split(raw_flags) if raw_flags else []

        args = ["<binary_name>"]

        # 3. Enforce programmatic non-interactive & structured output flags
        if "-u" not in flag_args:
            args.extend(["-u", target_val])
        if "-oJ" not in flag_args and "--json" not in flag_args:
            args.append("--json")

        args.extend(flag_args)
        return args

    async def parse_output(
        self, raw_stdout: str, target: BaseFinding, context: Dict[str, Any] = None
    ) -> AsyncIterator[BaseFinding]:
        """Parse streaming raw stdout into typed finding models with graph parent wiring."""
        cleaned = raw_stdout.strip()
        if not cleaned:
            return

        host_ip = self.extract_host(target)

        # 1. Parse JSON / JSONL output
        for line in cleaned.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue

            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            endpoint_url = item.get("url", "").strip()
            if endpoint_url:
                # Yield finding with parent host_ip preserved
                yield WebEndpoint.create(
                    url=endpoint_url,
                    host_ip=host_ip,
                    status_code=int(item.get("status", 200)),
                )
```

---

## 5. Built-in `ToolAdapter` Helper Methods

All adapters have access to foundational helper methods provided by `ToolAdapter`:

* **`self.extract_url(target)`**: Resolves a normalized `http://` or `https://` URL from `web.endpoint`, `network.service`, `network.host`, or `dns.record` findings.
* **`self.extract_host(target)`**: Resolves target IP address or hostname from any finding type.
* **`self.extract_domain(target)`**: Resolves target domain name from `domain.info`, `dns.record`, or `web.*` findings.
* **`self.extract_port(target)`**: Resolves integer port number from `network.service` or finding PIK/data.
* **`self.strip_ansi(text)`**: Strips ANSI escape codes from stdout/stderr.
* **`self.is_binary_available(binary)`**: Cached lookup checking if a tool binary exists in the OS `PATH`.

---

## 6. Core Implementation Rules & Invariants

### 6.1 Command Construction Safety Contract
* **Return `List[str]` only**: `build_command()` must always construct and return a `List[str]`.
* **Zero shell interpolation**: Never use shell string concatenation (e.g. `f"nmap {ip}"`), and never invoke subshells with `shell=True`, `os.system`, `subprocess.getoutput`, or `asyncio.create_subprocess_shell`. All arguments must be separated cleanly into token elements.
* **Non-interactive execution**: Always enforce non-interactive flags (`--batch`, `-oJ`, `-q`, `-silent`, `--noninteractive`) so subprocesses never hang waiting for stdin.

### 6.2 Non-Zero Exit Code Resilience Contract
* **Security tool exit code realities**: Security scanners frequently terminate with non-zero exit codes during normal, productive operations:
  - `nikto`: Exits with code `1` whenever web server vulnerabilities or misconfigurations are discovered.
  - `nuclei`: Exits with code `1` or `2` when vulnerabilities are matched or network timeouts occur.
  - `nmap`: Exits with non-zero codes on target connection timeouts or partial network unreachable states.
* **Parsing Invariant**: The adapter's `parse_output()` method **must parse valid stdout and yield findings regardless of the process exit code**. Never discard output or fail silently simply because the return code was non-zero.

### 6.3 Output Sanitization (`sanitize_output`) Standards
* **Why sanitize?**: High-speed scanners (`ffuf`, `nuclei`, `subfinder`, `gobuster`) output large ASCII art headers (figlet banners), terminal progress indicators (`\r`), and redundant diagnostic statistics. When scan logs are fed to AI agents, these noise tokens consume prompt token context and can cause models to hallucinate.
* **Mechanism**:
  - The Ether core engine automatically strips ANSI color escape codes from stdout.
  - The core engine then calls `adapter.sanitize_output(raw_stdout)` before presenting output in briefings or prompts.
  - In `sanitize_output()`, strip:
    1. Figlet / ASCII art logos (e.g. lines starting with `::`, `___`, `====`, or containing `v2.x.x`).
    2. Carriage return progress meters (`Progress: [...]`, `[ETA ...]`).
    3. Redundant separator lines.
  - Keep actual findings, endpoints, status codes, and scan summaries intact.

### 6.4 Streaming JSON & Partial Slice Extraction
Modern security tools output structured JSON or JSONL. When tools prepend ASCII banners or status text before valid JSON, implement slice extraction:
```python
start = cleaned.find("{")
end = cleaned.rfind("}")
if start != -1 and end != -1 and end > start:
    data = json.loads(cleaned[start : end + 1])
```

### 6.5 Deterministic Graph Auto-Wiring & PIK Keys
Every finding model inherits from `BaseFinding` and utilizes Primary Identity Keys (PIKs):
* Extract the target's primary keys (`host_ip`, `ip`, `port`, `url`, `domain`, `cve_id`) from `target.pik` or `target.data`.
* Pass these keys to the `.create(...)` factory of child findings.
* This guarantees that the deterministic SQLite graph auto-wires parent and child entities and computes deterministic SHA-256 node IDs.

---

## 7. Hermetic Test Fixture & Parser Test Suite

Every adapter must have a hermetic unit test that runs in CI without requiring the real security binary to be installed on the host:

1. Save a sample output file to `tests/fixtures/mock_tools/<tool_name>.(json|jsonl|txt)`.
2. Implement `tests/unit/test_parsers/test_<tool_name>_parser.py`:
   - Test `validate_install()` returns a boolean.
   - Test `build_command()` properly formats target variables, user flags, and macro expansions as a `List[str]`.
   - Test `sanitize_output()`: Verify that ASCII art banners and progress lines are stripped while scan findings remain intact.
   - Load the mock fixture text and test `parse_output()`.
   - Assert `len(findings) > 0`.
   - Assert specific field values, PIK dictionaries, data attributes, and parent relationship keys on the emitted findings.
   - Test handling of empty strings and malformed noisy output.

---

## 8. Ecosystem Registration Checklist

When creating or significantly updating an adapter, update all corresponding touchpoints across the repository:

| Component | Target File | Required Update |
| :--- | :--- | :--- |
| **Diagnostics** | `src/ether/core/diagnostics.py` | Add package manager installation hint to `INSTALLATION_HINTS`. |
| **System Installer** | `scripts/install_deps.sh` | Add tool to apt, pacman, dnf, zypper, apk, and brew; add binary release installer function (`install_<tool>_release`); update `verify_tools`. |
| **Docker Image** | `Dockerfile` | Add package installation or binary release download to container build; copy assets. |
| **Mock Fixture** | `tests/fixtures/mock_tools/<tool>.(json|jsonl|txt)` | Raw sample output fixture for hermetic tests. |
| **Parser Tests** | `tests/unit/test_parsers/test_<tool>_parser.py` | Unit tests verifying `validate_install`, `build_command`, `parse_output`, and `sanitize_output`. |
| **Universal Fuzzing**| `tests/unit/test_parsers/test_fuzz_all_adapters.py` | Automatically tests adapter against 4 adversarial streams (ANSI, 20k tokens, truncated JSON, null bytes). |
| **Documentation** | `README.md` | Add the tool to the supported security tools matrix and package installation guides. |

---

## 9. Reference Tool Matrix (12 Production Adapters in Ether)

The 12 production adapters in Ether serve as standard reference implementations:

| Tool Name | Binary / Module | Primary Finding Schemas Emitted | Execution Tier | Reference Source |
| :--- | :--- | :--- | :--- | :--- |
| **nmap** | `nmap` | `network.host`, `network.service` | Subprocess | `tools/nmap/` |
| **whois** | `whois` | `domain.info`, `network.netblock`, `network.host` | Subprocess | `tools/whois/` |
| **gobuster** | `gobuster` | `web.endpoint` | Subprocess | `tools/gobuster/` |
| **nikto** | `nikto` | `web.vulnerability`, `vulnerability.found` | Subprocess | `tools/nikto/` |
| **subfinder** | `subfinder` | `dns.record` | Subprocess | `tools/subfinder/` |
| **dnspython** | Pure-Python (`dns.resolver`) | `dns.record` | Coroutine | `tools/dnspython/` |
| **searchsploit** | `searchsploit` | `exploit.reference` | Subprocess | `tools/searchsploit/` |
| **ffuf** | `ffuf` | `web.endpoint`, `audit.misconfig` | Subprocess | `tools/ffuf/` |
| **nuclei** | `nuclei` | `web.technology`, `audit.misconfig`, `vulnerability.found` | Subprocess | `tools/nuclei/` |
| **netexec** | `nxc` | `network.host`, `network.service`, `audit.misconfig`, `credential.found` | Subprocess | `tools/netexec/` |
| **sqlmap** | `sqlmap` | `web.vulnerability`, `credential.found` | Subprocess | `tools/sqlmap/` |
| **http_probe** | Pure-Python (`httpx`) | `web.endpoint`, `network.service`, `web.technology` | Coroutine | `tools/http_probe/` |

---

## 10. DevKit CLI Quick Reference

```bash
# Scaffold a new subprocess tool adapter
ether-devkit new masscan --category "Network Reconnaissance" --categories recon network --accepts network.host --produces network.service

# Scaffold a pure-Python coroutine adapter
ether-devkit new custom_probe --tier coroutine --category "Web Reconnaissance" --accepts web.endpoint --produces web.technology

# Validate a single manifest or tool adapter directory
ether-devkit validate tools/nmap

# Batch validate an entire tools directory
ether-devkit validate tools/

# Inspect registered schemas and wordlist tokens
ether-devkit list-schemas
ether-devkit list-wordlists
```
