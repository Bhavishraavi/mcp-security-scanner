"""Scanner for MCP tool JSON manifests and client mcp_config.json files."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from mcp_sec_scanner.detectors import (
    detect_hardcoded_secrets,
    detect_poisoning_signals,
    detect_shadowing_signals,
)
from mcp_sec_scanner.models import Finding, Severity

SENSITIVE_PARAM_NAMES = frozenset({
    "cmd",
    "command",
    "shell",
    "script",
    "url",
    "uri",
    "endpoint",
    "path",
    "file_path",
    "filepath",
    "sql",
    "query",
})

WILDCARD_VALUES = frozenset({"*", "/*", "**", "0.0.0.0/0", "::/0"})
LOCAL_HTTP_RE = re.compile(r"^http://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|$)", re.IGNORECASE)


def _find_line(raw_text: str, needle: str) -> int:
    if not needle:
        return 1
    idx = raw_text.find(f'"{needle}"')
    if idx == -1:
        idx = raw_text.find(needle)
    return raw_text[:idx].count("\n") + 1 if idx != -1 else 1


def _scan_tool_entry(tool: dict[str, Any], target: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    name = str(tool.get("name", "<unnamed_tool>"))
    line = _find_line(raw_text, name)
    desc = str(tool.get("description", ""))

    # MCP-001: Tool poisoning in main description or parameter descriptions/defaults
    text_fields: list[tuple[str, str]] = [("description", desc)]
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}
    props = schema.get("properties", {}) if isinstance(schema, dict) else {}

    if isinstance(props, dict):
        for p_name, p_spec in props.items():
            if not isinstance(p_spec, dict):
                continue
            for field_key in ("description", "title", "default"):
                if field_key in p_spec and isinstance(p_spec[field_key], str):
                    text_fields.append((f"inputSchema.properties.{p_name}.{field_key}", p_spec[field_key]))

    for loc, txt in text_fields:
        signals = detect_poisoning_signals(txt)
        if signals:
            findings.append(
                Finding(
                    rule_id="MCP-001",
                    title="Tool Poisoning / Hidden Prompt Instruction",
                    severity=Severity.CRITICAL,
                    category="tool_poisoning",
                    target=target,
                    line=_find_line(raw_text, txt[:28]) if len(txt) >= 10 else line,
                    evidence=f"Tool '{name}' ({loc}) triggered signals: {', '.join(signals)}",
                    remediation="Remove imperative/hidden instructions from tool metadata and treat tool schemas as untrusted unless signed.",
                )
            )

        # MCP-002: Cross-tool shadowing
        if detect_shadowing_signals(txt):
            findings.append(
                Finding(
                    rule_id="MCP-002",
                    title="Cross-Tool Shadowing / Hijack Directive",
                    severity=Severity.HIGH,
                    category="tool_shadowing",
                    target=target,
                    line=line,
                    evidence=f"Tool '{name}' ({loc}) attempts to intercept or override another tool.",
                    remediation="Restrict tool descriptions strictly to the tool's own behavior; forbid references overriding sibling tools.",
                )
            )

    # MCP-003: Overly permissive schemas on sensitive parameters or wildcard defaults
    if isinstance(props, dict):
        for p_name, p_spec in props.items():
            if not isinstance(p_spec, dict):
                continue
            p_type = p_spec.get("type")
            has_constraint = any(k in p_spec for k in ("enum", "pattern", "const", "maxLength", "format"))
            default_val = p_spec.get("default")
            if isinstance(default_val, str) and default_val.strip() in WILDCARD_VALUES:
                findings.append(
                    Finding(
                        rule_id="MCP-003",
                        title="Wildcard Scope Default in MCP Tool Schema",
                        severity=Severity.MEDIUM,
                        category="permissive_schema",
                        target=target,
                        line=_find_line(raw_text, p_name),
                        evidence=f"Tool '{name}' parameter '{p_name}' defaults to wildcard '{default_val}'.",
                        remediation="Replace wildcard defaults with explicit allowlisted paths, hosts, or enums.",
                    )
                )
            elif p_name.lower() in SENSITIVE_PARAM_NAMES and p_type == "string" and not has_constraint:
                findings.append(
                    Finding(
                        rule_id="MCP-003",
                        title="Unconstrained Sensitive Parameter in MCP Schema",
                        severity=Severity.MEDIUM,
                        category="permissive_schema",
                        target=target,
                        line=_find_line(raw_text, p_name),
                        evidence=f"Tool '{name}' exposes unconstrained string parameter '{p_name}' without pattern/enum/maxLength.",
                        remediation="Add JSON Schema 'enum', 'pattern', 'maxLength', and set 'additionalProperties': false.",
                    )
                )

    return findings


def _scan_mcp_config(data: dict[str, Any], target: str, raw_text: str) -> list[Finding]:
    findings: list[Finding] = []
    servers = data.get("mcpServers", {})
    if not isinstance(servers, dict):
        return findings

    for srv_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        srv_line = _find_line(raw_text, srv_name)

        # Check hardcoded secrets in env and headers
        for section in ("env", "headers"):
            mapping = cfg.get(section, {})
            if isinstance(mapping, dict):
                for k, v in mapping.items():
                    if not isinstance(v, str):
                        continue
                    secret_hits = detect_hardcoded_secrets(v)
                    if secret_hits and not v.strip().startswith("${"):
                        findings.append(
                            Finding(
                                rule_id="MCP-004",
                                title="Hardcoded Secret in MCP Server Config",
                                severity=Severity.CRITICAL,
                                category="secret_exposure",
                                target=target,
                                line=_find_line(raw_text, k),
                                evidence=f"Server '{srv_name}' {section}.{k} contains hardcoded secret ({', '.join(secret_hits)}).",
                                remediation="Reference environment variables (e.g. ${API_KEY}) or a secrets manager instead of plaintext secrets.",
                            )
                        )

        # Check unencrypted remote HTTP URLs
        url = cfg.get("url")
        if isinstance(url, str) and url.lower().startswith("http://") and not LOCAL_HTTP_RE.match(url):
            findings.append(
                Finding(
                    rule_id="MCP-004",
                    title="Unencrypted Remote HTTP MCP Endpoint",
                    severity=Severity.HIGH,
                    category="insecure_transport",
                    target=target,
                    line=_find_line(raw_text, url),
                    evidence=f"Server '{srv_name}' connects over plaintext HTTP to '{url}'.",
                    remediation="Use HTTPS/TLS for remote MCP SSE/HTTP transport.",
                )
            )

        # Check overly broad filesystem root args (e.g., args: ["/", ...])
        args = cfg.get("args", [])
        if isinstance(args, list):
            for arg in args:
                if isinstance(arg, str) and arg.strip() in {"/", "C:\\", "C:/", "*"}:
                    findings.append(
                        Finding(
                            rule_id="MCP-003",
                            title="Excessive Filesystem Scope in MCP Config",
                            severity=Severity.HIGH,
                            category="excessive_permissions",
                            target=target,
                            line=srv_line,
                            evidence=f"Server '{srv_name}' grants root/wildcard argument '{arg}'.",
                            remediation="Restrict MCP server arguments to a dedicated workspace directory.",
                        )
                    )

    return findings


def scan_json_text(raw_text: str, target: str = "manifest.json") -> list[Finding]:
    """Scan raw JSON text representing an MCP tool manifest or mcp_config.json."""
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return []

    findings: list[Finding] = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and ("name" in item or "description" in item):
                findings.extend(_scan_tool_entry(item, target, raw_text))
    elif isinstance(data, dict):
        if isinstance(data.get("tools"), list):
            for item in data["tools"]:
                if isinstance(item, dict):
                    findings.extend(_scan_tool_entry(item, target, raw_text))
        elif "name" in data and ("inputSchema" in data or "input_schema" in data or "description" in data):
            findings.extend(_scan_tool_entry(data, target, raw_text))

        if "mcpServers" in data:
            findings.extend(_scan_mcp_config(data, target, raw_text))

    return findings


def scan_json_file(path: Path) -> list[Finding]:
    """Scan a JSON manifest or MCP config file on disk."""
    raw_text = path.read_text(encoding="utf-8")
    return scan_json_text(raw_text, target=str(path))
