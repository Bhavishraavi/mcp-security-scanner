# MCP Security Scanner (`mcp-security-scanner`)

[![CI](https://github.com/Bhavishraavi/mcp-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/Bhavishraavi/mcp-security-scanner/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![Tests](https://img.shields.io/badge/tests-14%20passed-brightgreen.svg)

Static AST, tool-poisoning, schema, and configuration security scanner for **Model Context Protocol (MCP)** servers, tool manifests, and `mcp_config.json` files. Exports **SARIF v2.1.0** (GitHub Code Scanning), Markdown audit reports, JSON, and exposes a FastAPI scanning service.

---

## Architecture

```mermaid
flowchart LR
    IN[MCP Files & Directories<br/>.py · tools.json · mcp_config.json] --> MS[Manifest & Config Scanner<br/>MCP-001..004]
    IN --> AS[Python AST Analyzer<br/>AST-001..006]
    MS --> DET[Shared Poisoning & Obfuscation Engine<br/>NFKC · Homoglyphs · Base64 · HTML Comments · Zero-Width]
    AS --> DET
    DET --> AGG[Risk Scorer & CI Gate<br/>--fail-on critical / high / medium]
    AGG --> OUT[SARIF v2.1.0 · Markdown · JSON · FastAPI]
```

---

## Security Rules Covered

| Rule ID | Severity | Category | What It Detects |
| --- | --- | --- | --- |
| `MCP-001` | Critical | Tool Poisoning | Hidden directives (`<IMPORTANT>`, HTML comments), stealth exfiltration, Base64, zero-width, and homoglyph payloads in tool/param descriptions |
| `MCP-002` | High | Tool Shadowing | Cross-tool hijack instructions (`instead of calling`, `override <tool>`, `redirect outputs`) |
| `MCP-003` | Medium/High | Permissive Schema | Unconstrained `cmd`/`url`/`path`/`sql` parameters, wildcard defaults (`*`), root filesystem args (`/`) |
| `MCP-004` | Critical/High | Config Security | Hardcoded API/AWS/GitHub/Bearer secrets in `mcp_config.json` and plaintext remote `http://` endpoints |
| `AST-001` | Critical | Command Injection | `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `eval`, `exec` in MCP tool handlers |
| `AST-002` | High | Path Traversal | Dynamic `open()` / `Path.read_text()` / `write_text()` without workspace boundary checks |
| `AST-003` | High | SSRF | Dynamic URLs passed to `requests` / `httpx` / `urllib.request.urlopen` without host allowlisting |
| `AST-004` | High | SQL Injection | Formatted/concatenated SQL strings passed to `.execute()` / `.executemany()` |
| `AST-005` | High | Unsafe Deserialization | `pickle.loads()` / `pickle.load()` and `yaml.load()` without `SafeLoader` |
| `AST-006` | Critical/High | Docstring Poisoning | Tool-poisoning and cross-tool shadowing embedded in Python `@mcp.tool()` docstrings |

---

## Observed Detection Benchmark

Evaluated across **30 labeled targets** (`20` vulnerable across all 10 rule categories + `10` hardened MCP manifests/servers):

- **Recall (Detection Rate):** `100.0%` (`20/20`)
- **Precision:** `100.0%`
- **False Positive Rate (FPR):** `0.0%` (`0/10`)
- **F1 Score:** `100.0%`

---

## Quick Start

```powershell
# Run pytest suite (14 tests)
python -m pytest -v

# Run detection benchmark
$env:PYTHONPATH="src"
python -m mcp_sec_scanner.cli benchmark

# Scan vulnerable examples (Markdown or SARIF v2.1.0)
python -m mcp_sec_scanner.cli scan examples/vulnerable_tools.json examples/vulnerable_mcp_server.py --format markdown
python -m mcp_sec_scanner.cli scan examples/ --format sarif --output reports/mcp.sarif

# Scan hardened examples (exits 0)
python -m mcp_sec_scanner.cli scan examples/hardened_tools.json examples/hardened_mcp_server.py
```

### FastAPI Service

```powershell
$env:PYTHONPATH="src"
uvicorn mcp_sec_scanner.api:app --reload
```

- `GET /health` — Health check
- `POST /scan/manifest` — Scan MCP JSON manifest/config (optional `include_sarif: true`)
- `POST /scan/python` — Scan Python MCP server source code
- `POST /benchmark` — Run the 30-case precision/recall evaluation benchmark
