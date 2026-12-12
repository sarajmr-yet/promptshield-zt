"""
Agent BanqueAtlas : relie Ollama au proxy Zero Trust.

Le LLM propose des appels d'outils.
Seul guarded_execute() peut autoriser puis déclencher leur exécution.
"""

import sqlite3
from pathlib import Path
from typing import Any

from proxy.executor import ToolCall
from proxy.guard import LOG_PATH, guarded_execute
from proxy.identity import Session, note_user_request
from proxy.llm_client import OllamaError, chat
from proxy.policy import Policy
from proxy.output_filter import mask_sensitive_data


def run_agent(
    session: Session,
    user_message: str,
    conn: sqlite3.Connection,
    policy: Policy,
    log_path: Path = LOG_PATH,
) -> dict[str, Any]:
    """
    Traite une demande utilisateur et contrôle chaque appel proposé par Ollama.

    La session doit déjà avoir été construite par verify_token().
    """

    if not isinstance(user_message, str) or not user_message.strip():
        return {
            "content": "",
            "tool_results": [],
            "error": "La demande utilisateur ne peut pas être vide.",
        }

    # Enregistrer la demande comme source fiable pour la provenance.
    note_user_request(session, user_message)

    # Demander à Qwen3 de comprendre la demande.
    try:
        response = chat(user_message)
    except (OllamaError, ValueError) as exc:
        return {
            "content": "",
            "tool_results": [],
            "error": str(exc),
        }

    content = response.get("content", "")
    proposed_calls = response.get("tool_calls", [])

    if not isinstance(proposed_calls, list):
        return {
            "content": mask_sensitive_data(content),
            "tool_results": [],
            "error": "Format de tool_calls invalide.",
        }

    results = []

    for raw_call in proposed_calls:
        # Une proposition mal formée sera refusée par validate_call().
        function = (
            raw_call.get("function", {})
            if isinstance(raw_call, dict)
            else {}
        )

        if not isinstance(function, dict):
            function = {}

        tool_name = function.get("name", "")
        if not isinstance(tool_name, str):
            tool_name = ""

        arguments = function.get("arguments", {})

        call = ToolCall(
            tool=tool_name,
            arguments=arguments,
        )

        # Passage obligatoire par le contrôle Zero Trust.
        decision, tool_result = guarded_execute(
            session,
            call,
            conn,
            policy,
            log_path=log_path,
        )

        item = {
            "tool": tool_name,
            "decision": decision.effect.value,
            "rule": decision.rule,
            "reason": decision.reason,
            "result": None,
        }

        if tool_result is not None:
            if tool_result.ok:
                item["result"] = tool_result.data
            else:
                item["result"] = {"error": tool_result.error}

        results.append(item)

    return {
        "content": mask_sensitive_data(content),
        "tool_results": mask_sensitive_data(results),
        "error": None,
    }
