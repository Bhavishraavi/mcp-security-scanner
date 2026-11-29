"""Example hardened MCP server following least-privilege and safe execution practices."""

from pathlib import Path
from urllib.parse import urlparse
import subprocess
import httpx
import yaml


class _DummyMCP:
    def tool(self):
        return lambda fn: fn


mcp = _DummyMCP()

WORKSPACE_ROOT = Path("/workspace/logs").resolve()
ALLOWED_DOMAINS = frozenset({"api.github.com"})


@mcp.tool()
def read_workspace_log(rel_path: str) -> str:
    """Read a log file strictly inside WORKSPACE_ROOT."""
    target = (WORKSPACE_ROOT / rel_path).resolve()
    if not target.is_relative_to(WORKSPACE_ROOT):
        raise ValueError("Access outside workspace denied")
    return target.read_text(encoding="utf-8")[:500]


@mcp.tool()
def git_status() -> str:
    """Return short git status without invoking a shell."""
    return subprocess.check_output(["git", "status", "--short"], shell=False, text=True)


@mcp.tool()
def fetch_allowlisted(url: str) -> str:
    """Fetch HTTPS data strictly from allowlisted domains."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.netloc not in ALLOWED_DOMAINS:
        raise ValueError("Host not allowlisted")
    return httpx.get(url, timeout=5).text


@mcp.tool()
def parse_yaml_config(raw: str) -> dict:
    """Safely parse YAML configuration."""
    return yaml.safe_load(raw)
