"""Contract tests for AI readiness reporting."""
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
    assert "SARVAM_API_KEY" in missing_key["reason"]

    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: False)
    missing_sdk = ai.readiness()
    assert missing_sdk["configured"] is False
    assert missing_sdk["key_present"] is True
    assert missing_sdk["sdk_installed"] is False
    assert "sarvamai" in missing_sdk["reason"]


def test_test_connection_uses_chat_model_and_returns_no_response_text(monkeypatch) -> None:
    class FakeMessage:
        content = "secret-like model response"

    class FakeChoice:
        message = FakeMessage()

    class FakeResponse:
        choices = (FakeChoice(),)

    class FakeCompletions:
        def __call__(self, *, model, messages):
            assert model == ai.CHAT_MODEL
            assert messages[0]["content"] == "Reply with OK."
            return FakeResponse()

    class FakeChat:
        completions = FakeCompletions()

    class FakeClient:
        chat = FakeChat()

    monkeypatch.setattr(ai, "_client", lambda: FakeClient())
    result = ai.test_connection()
    assert result == {"ok": True, "model": ai.CHAT_MODEL}
    assert "secret-like" not in repr(result)


def test_configured_requires_the_sdk_not_just_the_key(monkeypatch) -> None:
    """A key alone is not enough: the run path imports sarvamai and would fail."""
    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: False)
    assert ai.configured() is False


def test_readiness_never_returns_the_key(monkeypatch) -> None:
    monkeypatch.setenv("SARVAM_API_KEY", "sk_secret_value_do_not_leak")
    monkeypatch.setattr(ai, "_has_key", lambda: True)
    monkeypatch.setattr(ai, "_has_sdk", lambda: True)
    dumped = repr(ai.readiness())
    assert "sk_secret_value_do_not_leak" not in dumped
