"""Optional server-side AI assistance via Groq.

Only compact finding summaries are sent for triage. Raw circuits stay local
except when a user explicitly invokes translation on a generated text report.
The API credential is read server-side from GROQ_API_KEY or a gitignored .env.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

CHAT_MODEL = os.environ.get("QSHIELD_GROQ_CHAT_MODEL", "openai/gpt-oss-20b")
STT_MODEL = "whisper-large-v3-turbo"
TTS_MODEL = "canopylabs/orpheus-v1-english"
DEFAULT_SPEAKER = "hannah"
_DISCLAIMER = "AI-assisted review via Groq cloud. Advisory only; verify against QSHIELD evidence."


class GroqUnavailable(RuntimeError):
    """Groq is not configured or returned unusable output."""


def _load_dotenv(path: Path) -> None:
    if not path.exists():
        return
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _load_credentials() -> str:
    repo_root = Path(__file__).resolve().parents[2]
    _load_dotenv(Path.cwd() / ".env")
    _load_dotenv(repo_root / ".env")
    key = os.environ.get("GROQ_API_KEY", "").strip()
    if not key:
        raise GroqUnavailable("GROQ_API_KEY is not set on the Workbench server; configure it server-side and restart.")
    return key


def _client():
    key = _load_credentials()
    try:
        from groq import Groq
    except ImportError as exc:
        raise GroqUnavailable("Groq support is not installed; install 'qshield[groq-ai]'.") from exc
    return Groq(api_key=key)


def _payload(results, circuit_name: str) -> dict:
    findings = []
    for f in results.findings:
        findings.append(
            {
                "id": f.finding_id,
                "severity": f.severity,
                "threat_type": f.threat_type,
                "title": f.title,
                "description": f.description,
                "confidence": round(f.confidence, 3),
                "false_positive_probability": round(f.false_positive_probability, 3),
                "gate_indices": list(f.location.gate_indices),
                "qubit_indices": list(f.location.qubit_indices),
                "remediation": f.remediation,
            }
        )
    s = results.summary
    return {
        "circuit": circuit_name,
        "summary": {"total": s.total, "critical": s.critical, "high": s.high,
                    "medium": s.medium, "low": s.low, "info": s.info},
        "findings": findings,
    }


def scan_findings(path: Path) -> dict:
    from qshield.scanner import Scanner

    scanner = Scanner(config="default")
    scanner.add_circuit(str(path), name=path.stem)
    return _payload(scanner.run(analyses=["static", "supply_chain"]), path.name)


def scan_findings_ir(ir, name: str = "workbench") -> dict:
    from qshield.scanner import Scanner

    scanner = Scanner(config="default", parallel=False)
    scanner.add_circuit(ir)
    return _payload(scanner.run(analyses=["static"]), name)


def _has_key() -> bool:
    try:
        _load_credentials()
    except GroqUnavailable:
        return False
    return True


def _has_sdk() -> bool:
    from importlib.util import find_spec

    try:
        return find_spec("groq") is not None
    except (ImportError, ValueError):
        return False


def configured() -> bool:
    return _has_key() and _has_sdk()


def readiness() -> dict[str, Any]:
    has_key, has_sdk = _has_key(), _has_sdk()
    if not has_key:
        reason = "GROQ_API_KEY is not set on the Workbench server."
        hint = "Set GROQ_API_KEY in the server environment or a gitignored .env file, then restart."
    elif not has_sdk:
        reason = "The Groq Python SDK is not installed."
        hint = "Install AI support with pip install 'qshield[groq-ai]', then restart."
    else:
        reason = hint = ""
    return {"configured": has_key and has_sdk, "key_present": has_key,
            "sdk_installed": has_sdk, "reason": reason, "hint": hint}


def disclaimer() -> str:
    return _DISCLAIMER


def test_connection() -> dict[str, Any]:
    response = _client().chat.completions.create(
        model=CHAT_MODEL, messages=[{"role": "user", "content": "Reply with OK."}],
        max_completion_tokens=16, temperature=0,
    )
    content = response.choices[0].message.content if response.choices else None
    if not content:
        raise GroqUnavailable("Groq returned an empty response; verify model access.")
    return {"ok": True, "model": CHAT_MODEL}


def _chat(system: str, user: str, *, max_tokens: int = 1200) -> str:
    response = _client().chat.completions.create(
        model=CHAT_MODEL,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
        max_completion_tokens=max_tokens,
        temperature=0.2,
    )
    content = response.choices[0].message.content if response.choices else None
    if not content:
        raise GroqUnavailable("Groq returned an empty response.")
    return content.strip()


def triage(payload: dict) -> str:
    system = (
        "You assist a human auditor reviewing quantum-circuit security findings. "
        "Use only the structured evidence provided; do not invent circuit behavior. "
        "Explain each finding, state uncertainty and what needs verification, prioritize remediation, "
        "and end with BLOCK / REVIEW / TRACK as advisory language, never a safety verdict."
    )
    return _chat(system, json.dumps(payload, ensure_ascii=False, indent=2))


def tts_bytes(text: str, language_code: str = "en-US", speaker: str = DEFAULT_SPEAKER) -> bytes:
    if not language_code.lower().startswith("en"):
        raise GroqUnavailable("Groq speech synthesis currently supports English here; use browser speech for other languages.")
    response = _client().audio.speech.create(
        model=TTS_MODEL, voice=speaker, input=text, response_format="wav",
    )
    return response.read()


def stt_bytes(data: bytes, mode: str = "transcribe") -> str:
    if mode not in ("transcribe", "translate"):
        raise GroqUnavailable("Groq speech input supports transcribe or translate mode.")
    import io

    client = _client()
    upload = ("recording.webm", io.BytesIO(data), "audio/webm")
    endpoint = client.audio.transcriptions if mode == "transcribe" else client.audio.translations
    response = endpoint.create(file=upload, model=STT_MODEL, response_format="text")
    return response if isinstance(response, str) else str(response.text)


def speak(text: str, out: Path, language_code: str = "en-US", speaker: str = DEFAULT_SPEAKER) -> Path:
    out.write_bytes(tts_bytes(text, language_code=language_code, speaker=speaker))
    return out


def listen(path: Path, mode: str = "transcribe") -> str:
    return stt_bytes(path.read_bytes(), mode=mode)


def translate(text: str, target_language_code: str, source_language_code: str = "en") -> str:
    return _chat(
        "Translate the supplied audit report faithfully. Preserve identifiers, numbers, severity labels, "
        "code, and line breaks. Do not add explanations or change the security meaning. Return only the translation.",
        f"Translate from {source_language_code} to {target_language_code}:\n\n{text}",
        max_tokens=1800,
    )


def english_report(payload: dict) -> str:
    summary = payload["summary"]
    lines = [
        f"QSHIELD audit report for {payload['circuit']}.",
        f"Findings: {summary['total']} total — {summary['critical']} critical, {summary['high']} high, "
        f"{summary['medium']} medium, {summary['low']} low, {summary['info']} info.",
    ]
    for finding in payload["findings"][:10]:
        lines.append(
            f"[{finding['severity'].upper()}] {finding['threat_type']} — {finding['title']} "
            f"(confidence {finding['confidence']:.2f}). Remediation: {finding['remediation']}"
        )
    lines.append("Evidence from static analysis, ready for human review.")
    return "\n".join(lines)
