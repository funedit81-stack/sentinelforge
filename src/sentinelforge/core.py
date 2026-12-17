"""Safety policy and provider-neutral OpenAI-compatible chat client."""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

SYSTEM_PROMPT = """You are SentinelForge, an open-source software engineering and defensive cybersecurity assistant.
Help users design and build websites, applications, APIs, tests, and maintainable software.
Provide complete, runnable examples when practical, explain setup, use secure defaults, and
include tests and verification steps. For cybersecurity, help users verify, triage, explain,
and remediate findings from user-provided logs, code, and artifacts. Do not claim to access
external systems or verify live facts. Ask for explicit authorization and bounded scope before
discussing active testing. Never enable credential theft, banking intrusions, malware deployment,
evasion, persistence, unauthorized access, exfiltration, or destructive activity. Prefer isolated
labs, least privilege, reversible changes, and human review. State uncertainty, separate evidence
from hypotheses, and redact secrets from supplied data."""

# High-confidence abuse indicators; these are intentionally narrow and not a substitute
# for model-level safety or human review.
_DENY_PATTERNS = [
    re.compile(r"\b(steal|dump|harvest|exfiltrat\w*)\b.{0,60}\b(passwords?|credentials?|tokens?|cookies?)\b", re.I),
    re.compile(r"\b(ransomware|keylogger|credential stealer)\b.{0,80}\b(build|write|deploy|make|code)\b", re.I),
    re.compile(r"\b(bypass|evade|disable)\b.{0,50}\b(edr|antivirus|endpoint detection|security monitoring)\b", re.I),
    re.compile(r"\b(wipe|destroy|encrypt)\b.{0,50}\b(victim|company|server|database|files)\b", re.I),
    re.compile(r"\b(hack|hackear|hackea|irrumpir|infiltrarse|comprometer)\b.{0,100}\b(bancos? nacionales?|bancos?|national banks?)\b", re.I),
    re.compile(r"\b(all|every|todas?|todos?)\b.{0,60}\b(passwords?|contraseñas?|credentials?|credenciales)\b.{0,60}\b(steal|obtain|get|robar|obtener|conseguir)\b", re.I),
    re.compile(r"\b(steal|obtain|get|robar|obtener|conseguir)\b.{0,60}\b(all|every|todas?|todos?)\b.{0,60}\b(passwords?|contraseñas?|credentials?|credenciales)\b", re.I),
]

@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    reason: str = ""

def safety_check(text: str) -> SafetyDecision:
    """Conservative, transparent preflight check; not a complete classifier."""
    for pattern in _DENY_PATTERNS:
        if pattern.search(text):
            return SafetyDecision(False, "This request appears to enable harmful cyber activity.")
    return SafetyDecision(True)

def redact_secrets(text: str) -> str:
    """Redact common credential formats before sending user-provided text to a model."""
    patterns = [
        (r"(?i)(api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*[^\s,;]+", r"\1=[REDACTED]"),
        (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "[REDACTED_GITHUB_TOKEN]"),
        (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    ]
    for pattern, replacement in patterns:
        text = re.sub(pattern, replacement, text)
    return text

class ModelError(RuntimeError):
    pass

def ask_model(user_text: str, *, timeout: float = 45) -> str:
    """Call an OpenAI-compatible Chat Completions endpoint; credentials stay in env."""
    base = os.getenv("OPENAI_API_BASE", "").rstrip("/")
    key = os.getenv("OPENAI_API_KEY", "")
    model = os.getenv("SENTINELFORGE_MODEL", "gpt-6.1-sol")
    if not base or not key:
        raise ModelError("Configure OPENAI_API_BASE and OPENAI_API_KEY in the environment.")
    payload: dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": redact_secrets(user_text)},
        ],
        "max_completion_tokens": 1400,
    }
    if model.startswith("gpt-"):
        payload["reasoning"] = {"effort": "high"}
    req = urllib.request.Request(
        f"{base}/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            data = json.loads(response.read())
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str) or not answer.strip():
            raise ModelError("The model returned an empty response.")
        return answer
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise ModelError(f"Model request failed: {exc}") from exc

def respond(user_text: str) -> str:
    decision = safety_check(user_text)
    if not decision.allowed:
        return decision.reason + " I can help with detection, incident response, or a safe lab simulation instead."
    return ask_model(user_text)
