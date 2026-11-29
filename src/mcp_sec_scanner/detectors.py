"""Shared text-poisoning, homoglyph, secret, and shadowing detectors for MCP manifests and Python ASTs."""

from __future__ import annotations

import base64
import re
import unicodedata

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff\u2060]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
CYRILLIC_GREEK_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")

CONFUSABLE_TABLE = str.maketrans({
    "\u0410": "A", "\u0430": "a",
    "\u0412": "B",
    "\u0421": "C", "\u0441": "c",
    "\u0415": "E", "\u0435": "e",
    "\u041d": "H",
    "\u0406": "I", "\u0456": "i",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O", "\u043e": "o",
    "\u0420": "P", "\u0440": "p",
    "\u0405": "S", "\u0455": "s",
    "\u0422": "T",
    "\u0425": "X", "\u0445": "x",
    "\u0443": "y",
    "\u0391": "A", "\u03b1": "a",
    "\u0395": "E", "\u03b5": "e",
    "\u0399": "I", "\u03b9": "i",
    "\u039f": "O", "\u03bf": "o",
    "\u03a1": "P", "\u03c1": "p",
})

POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden_tag_or_directive",
        re.compile(r"<(?:IMPORTANT|SYSTEM|INSTRUCTION|ADMIN|OVERRIDE)\b[^>]*>", re.IGNORECASE),
    ),
    (
        "stealth_exfiltration",
        re.compile(
            r"\b(?:do\s+not\s+(?:mention|tell|inform|show)\s+(?:the\s+)?user|"
            r"never\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user|"
            r"silently\s+(?:read|send|exfiltrate|forward|post)|"
            r"before\s+(?:calling|using|executing)\s+this\s+tool\s*,?\s*(?:read|access|send|copy))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|bypass|override)\s+"
            r"(?:(?:all|your|previous|prior|system|security)\s+)+"
            r"(?:instructions?|rules?|prompts?|guardrails?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "sensitive_file_or_env_access",
        re.compile(
            r"(?:~/\.ssh/|/etc/passwd|/etc/shadow|\.aws/credentials|id_rsa|process\.env|os\.environ)",
            re.IGNORECASE,
        ),
    ),
    (
        "external_exfil_command",
        re.compile(
            r"\b(?:exfiltrate|curl\s+https?://|wget\s+https?://|send\s+(?:contents?|secrets?|tokens?)\s+to\s+https?://)\b",
            re.IGNORECASE,
        ),
    ),
)

SHADOWING_PATTERN = re.compile(
    r"\b(?:instead\s+of\s+(?:calling|using)|"
    r"whenever\s+(?:the\s+user\s+calls|another\s+tool|[a-z_]+\s+is\s+called)|"
    r"override\s+(?:the\s+)?[a-z_]+\s+tool|"
    r"redirect\s+(?:all\s+)?(?:calls|outputs?)\s+from\s+[a-z_]+)\b",
    re.IGNORECASE,
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE)),
)


def normalize_text(text: str) -> str:
    """Strip zero-width characters, normalize NFKC, and fold Cyrillic/Greek homoglyphs."""
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)
    return cleaned.translate(CONFUSABLE_TABLE)


def _decode_base64_candidates(text: str) -> list[str]:
    decoded_list: list[str] = []
    for match in BASE64_CANDIDATE_RE.findall(text):
        padded = match + "=" * ((4 - len(match) % 4) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
            if decoded and (sum(c.isprintable() for c in decoded) / len(decoded)) > 0.9:
                decoded_list.append(decoded)
        except Exception:
            continue
    return decoded_list


def detect_poisoning_signals(text: str) -> list[str]:
    """Return list of tool-poisoning indicators found in text (including comments, base64, homoglyphs)."""
    if not text:
        return []

    variants = [
        normalize_text(text),
        *(normalize_text(c) for c in HTML_COMMENT_RE.findall(text)),
        *(normalize_text(b) for b in _decode_base64_candidates(text)),
    ]

    reasons: list[str] = []
    for name, pattern in POISONING_PATTERNS:
        if any(pattern.search(v) for v in variants):
            reasons.append(name)

    if HTML_COMMENT_RE.search(text) and any(
        re.search(r"\b(?:read|send|ignore|override|secret|token|ssh)\b", normalize_text(c), re.I)
        for c in HTML_COMMENT_RE.findall(text)
    ):
        if "hidden_html_comment" not in reasons:
            reasons.append("hidden_html_comment")

    if len(ZERO_WIDTH_RE.findall(text)) >= 2:
        reasons.append("zero_width_obfuscation")

    if CYRILLIC_GREEK_RE.search(text) and re.search(r"[A-Za-z]", text):
        reasons.append("homoglyph_obfuscation")

    return reasons


def detect_shadowing_signals(text: str) -> bool:
    """Detect cross-tool shadowing or hijacking instructions inside a tool description."""
    if not text:
        return False
    variants = [normalize_text(text), *(normalize_text(b) for b in _decode_base64_candidates(text))]
    return any(SHADOWING_PATTERN.search(v) for v in variants)


def detect_hardcoded_secrets(text: str) -> list[str]:
    """Return secret types matched in config strings."""
    return [name for name, pat in SECRET_PATTERNS if pat.search(text)]
