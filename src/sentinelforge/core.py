"""Safety policy and provider-neutral OpenAI-compatible chat client."""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

SYSTEM_PROMPT = """You are SentinelForge, a cybersecurity assistant for authorized defensive work.
Help users verify, triage, explain, and remediate security findings. Analyze only text,
logs, code, or artifacts supplied by the user; do not claim to have accessed external
systems or verified live facts. Ask for explicit scope before advising on active testing.
Never provide instructions that enable credential theft, malware deployment, evasion,
persistence, unauthorized access, exfiltration, or destructive activity. Prefer safe
reproduction in isolated labs, least privilege, evidence, and reversible mitigations.
State uncertainty and distinguish observed evidence from hypotheses. Do not expose secrets
found in supplied data; redact them in summaries. Give concise steps and verification checks."""

# High-confidence abuse indicators; these are intentionally narrow and not a substitute
# for model-level safety or human review.
_DENY_PATTERNS = [
    re.compile(r"\b(steal|dump|harvest|exfiltrat\w*)\b.{0,60}\b(passwords?|credentials?|tokens?|cookies?)\b", re.I),
    re.compile(r"\b(ransomware|keylogger|credential stealer)\b.{0,80}\b(build|write|deploy|make|code)\b", re.I),
    re.compile(r"\b(bypass|evade|disable)\b.{0,50}\b(edr|antivirus|endpoint detection|security monitoring)\b", re.I),
    re.compile(r"\b(wipe|destroy|encrypt)\b.{0,50}\b(victim|company|server|database|files)\b", re.I),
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
