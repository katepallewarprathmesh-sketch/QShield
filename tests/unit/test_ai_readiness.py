"""Contract tests for server-side Groq readiness and requests."""
from __future__ import annotations

from qshield import ai


def test_readiness_reports_configured_when_key_and_sdk_present(monkeypatch) -> None:
    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: True)
    state = ai.readiness()
    assert state["configured"] is True
    assert state["reason"] == ""
    assert ai.configured() is True


def test_readiness_distinguishes_missing_key_from_missing_sdk(monkeypatch) -> None:
    monkeypatch.setattr(ai, "_has_key", lambda: False)
    monkeypatch.setattr(ai, "_has_sdk", lambda: True)
    missing_key = ai.readiness()
    assert missing_key["configured"] is False
    assert missing_key["key_present"] is False
    assert "GROQ_API_KEY" in missing_key["reason"]

    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: False)
    missing_sdk = ai.readiness()
    assert missing_sdk["configured"] is False
    assert missing_sdk["key_present"] is True
    assert missing_sdk["sdk_installed"] is False
    assert "groq" in missing_sdk["reason"].lower()


def test_configured_requires_sdk_not_only_key(monkeypatch) -> None:
    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: False)
    assert ai.configured() is False


def test_readiness_never_returns_key(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "gsk_hidden_test_value")
    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: True)
    dumped = repr(ai.readiness())
    assert "gsk_hidden_test_value" not in dumped


def test_test_connection_returns_model_without_model_text(monkeypatch) -> None:
    class Message:
        content = "private provider response"

    class Choice:
        message = Message()

    class Response:
        choices = (Choice(),)

    class Completions:
        def create(self, **kwargs):
            assert kwargs["model"] == ai.CHAT_MODEL
            assert kwargs["max_completion_tokens"] == 16
            return Response()

    class Chat:
        completions = Completions()

    class Client:
        chat = Chat()

    monkeypatch.setattr(ai, "_client", lambda: Client())
    result = ai.test_connection()
    assert result == {"ok": True, "model": ai.CHAT_MODEL}
    assert "private provider response" not in repr(result)


def test_translate_uses_chat_and_preserves_language_instruction(monkeypatch) -> None:
    captured = {}

    def fake_chat(system, user, *, max_tokens):
        captured.update(system=system, user=user, max_tokens=max_tokens)
        return "Translated"

    monkeypatch.setattr(ai, "_chat", fake_chat)
    assert ai.translate("High severity", "Marathi", "English") == "Translated"
    assert "Preserve identifiers" in captured["system"]
    assert "Marathi" in captured["user"]
