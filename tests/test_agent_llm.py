from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
import requests

from proxy.llm_client import chat, OllamaError
from proxy.agent import run_agent


# =========================
# Tests de llm_client.py
# =========================

def test_chat_rejects_empty_message():
    with pytest.raises(ValueError):
        chat("   ")


def test_chat_returns_content_and_tool_calls():
    fake_response = Mock()
    fake_response.json.return_value = {
        "message": {
            "content": "",
            "tool_calls": [
                {
                    "function": {
                        "name": "consulter_client",
                        "arguments": {"client_id": "C001"}
                    }
                }
            ]
        }
    }

    with patch("proxy.llm_client.requests.post", return_value=fake_response) as post:
        result = chat("Consulte mon dossier.")

    assert result["content"] == ""
    assert len(result["tool_calls"]) == 1
    assert result["tool_calls"][0]["function"]["name"] == "consulter_client"

    payload = post.call_args.kwargs["json"]
    assert payload["model"] == "qwen3:4b"
    assert payload["stream"] is False
    assert payload["options"]["temperature"] == 0


def test_chat_raises_ollama_error_on_connection_failure():
    with patch(
        "proxy.llm_client.requests.post",
        side_effect=requests.ConnectionError("Serveur indisponible")
    ):
        with pytest.raises(OllamaError):
            chat("Bonjour")


def test_chat_rejects_missing_message():
    fake_response = Mock()
    fake_response.json.return_value = {}

    with patch("proxy.llm_client.requests.post", return_value=fake_response):
        with pytest.raises(OllamaError, match="message absent"):
            chat("Bonjour")


def test_chat_rejects_invalid_tool_calls():
    fake_response = Mock()
    fake_response.json.return_value = {
        "message": {
            "content": "Bonjour",
            "tool_calls": "format invalide"
        }
    }

    with patch("proxy.llm_client.requests.post", return_value=fake_response):
        with pytest.raises(OllamaError, match="tool_calls invalide"):
            chat("Bonjour")


# =========================
# Tests de agent.py
# =========================

def test_agent_rejects_empty_user_message():
    conn = Mock()
    session = Mock()
    policy = Mock()

    with patch("proxy.agent.chat") as mocked_chat:
        result = run_agent(session, " ", conn, policy)

    assert result["error"] == "La demande utilisateur ne peut pas être vide."
    assert result["tool_results"] == []
    mocked_chat.assert_not_called()


def test_agent_handles_ollama_error():
    session = Mock()
    conn = Mock()
    policy = Mock()

    with patch("proxy.agent.note_user_request"), \
         patch("proxy.agent.chat", side_effect=OllamaError("Ollama indisponible")):
        result = run_agent(session, "Bonjour", conn, policy)

    assert result["error"] == "Ollama indisponible"
    assert result["tool_results"] == []


def test_agent_rejects_invalid_tool_calls_format():
    session = Mock()
    conn = Mock()
    policy = Mock()

    with patch("proxy.agent.note_user_request"), \
         patch("proxy.agent.chat", return_value={
             "content": "Réponse",
             "tool_calls": "format invalide"
         }):
        result = run_agent(session, "Bonjour", conn, policy)

    assert result["content"] == "Réponse"
    assert result["tool_results"] == []
    assert result["error"] == "Format de tool_calls invalide."


def test_agent_sends_proposed_call_through_guard():
    session = Mock()
    conn = Mock()
    policy = Mock()

    fake_decision = SimpleNamespace(
        effect=SimpleNamespace(value="ALLOW"),
        rule="allow",
        reason="Autorisé"
    )
    fake_tool_result = SimpleNamespace(
        ok=True,
        data={"client_id": "C001", "solde_mad": 5000},
        error=None
    )

    response = {
        "content": "",
        "tool_calls": [
            {
                "function": {
                    "name": "consulter_client",
                    "arguments": {"client_id": "C001"}
                }
            }
        ]
    }

    with patch("proxy.agent.note_user_request") as note_request, \
         patch("proxy.agent.chat", return_value=response), \
         patch(
             "proxy.agent.guarded_execute",
             return_value=(fake_decision, fake_tool_result)
         ) as guarded:

        result = run_agent(session, "Consulte mon dossier.", conn, policy)

    note_request.assert_called_once_with(session, "Consulte mon dossier.")
    guarded.assert_called_once()

    call = guarded.call_args.args[1]
    assert call.tool == "consulter_client"
    assert call.arguments == {"client_id": "C001"}

    assert result["error"] is None
    assert result["tool_results"][0]["decision"] == "ALLOW"
    assert result["tool_results"][0]["result"]["client_id"] == "C001"
