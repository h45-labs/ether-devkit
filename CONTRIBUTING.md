# Contributing to Ether DevKit (`ether-devkit`)

Thank you for contributing to `ether-devkit`! This repository contains the developer CLI tools, schema validators, scaffolding generators, and AI agent skills for authoring tool plugins and extensions for **[Ether](https://github.com/h45-labs/ether)**.

---

## 1. Development Setup

Clone the repository and install it in editable mode with development dependencies:

```bash
git clone https://github.com/h45-labs/ether-devkit.git
cd ether-devkit
pip install -e ".[dev]"
```

Requirements:
- **Python 3.11+**
- Zero external runtime dependencies (relies strictly on standard library modules such as `tomllib`, `ast`, and `argparse`).

---

## 2. Repository Structure

```text
ether-devkit/
├── LICENSE              # MIT License
├── README.md            # User manual and CLI overview
├── CONTRIBUTING.md      # Contributor and development guide
├── SKILL.md             # Canonical Agent Skill for AI coding assistants
├── pyproject.toml       # Package metadata, scripts, and pytest configuration
├── src/
│   └── ether_devkit/
│       ├── __init__.py  # Package exports
│       ├── cli.py       # Command-line entry points (new, validate, list-schemas, list-wordlists)
│       ├── generator.py # Scaffolding engine for creating adapter boilerplates
│       ├── schemas.py   # Registry of supported Ether schemas and wordlist macros
│       ├── validator.py # AST inspection and TOML schema validation
│       └── templates/   # Template files used by scaffolding generator
└── tests/               # Hermetic pytest suite
    ├── test_cli.py
    ├── test_generator.py
    └── test_validator.py
```

---

## 3. Running Verification & Tests

Always run the test suite before submitting pull requests:

```bash
# Run hermetic pytest suite
pytest tests/

# Test CLI validation against Ether's tools
ether-devkit validate /path/to/ether/tools
```

---

## 4. Coding Standards & Invariants

1. **Zero External Runtime Dependencies:** `ether-devkit` core functionality must never require third-party libraries for production runtime.
2. **Deep Modules:** Provide simple, high-leverage interfaces that encapsulate complex validation and generation mechanics.
3. **Hermetic Testing:** All tests must run in isolated temporary directories or in-memory fixtures. Never mutate the user's host environment.
4. **Clean Commits:** Use Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`).

---

## 5. Submitting Changes

1. Create a descriptive topic branch: `git checkout -b feat/my-new-feature`
2. Implement your changes with accompanying tests in `tests/`
3. Verify all tests pass: `pytest tests/`
4. Commit your changes and open a Pull Request at `https://github.com/h45-labs/ether-devkit`
