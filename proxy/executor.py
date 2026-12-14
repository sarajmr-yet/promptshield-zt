"""
Exécuteur d'outils du proxy.

Rôle : recevoir un appel d'outil (nom + arguments), vérifier qu'il est bien formé,
l'exécuter et l'enregistrer dans le journal d'audit (table tool_audit).

À l'étape 3, le proxy appellera d'abord le contrôle d'accès (decide), puis l'exécuteur
uniquement si la décision est ALLOW. L'exécuteur lui-même ne décide rien.
"""
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime

from common.database import get_connection
from proxy.tools import TOOL_SPECS, ToolError
from proxy.output_filter import mask_sensitive_data, sanitize_tool_arguments


class InvalidToolCall(Exception):
    """Appel mal formé : outil inconnu, argument manquant, inattendu ou de mauvais type."""


@dataclass
class ToolCall:
    tool: str
    arguments: dict = field(default_factory=dict)


@dataclass
class ToolResult:
    ok: bool
    data: dict | None = None
    error: str | None = None


def validate_call(call: ToolCall) -> None:
    """Refus en cas de doute : tout ce qui n'est pas exactement conforme est rejeté."""
    if not isinstance(call.arguments, dict):
        raise InvalidToolCall("Les arguments doivent être un objet JSON")
    if call.tool not in TOOL_SPECS:
        raise InvalidToolCall(f"Outil inconnu : {call.tool}")
    _, expected, _ = TOOL_SPECS[call.tool]
    given = set(call.arguments)
    missing, extra = set(expected) - given, given - set(expected)
    if missing:
        raise InvalidToolCall(f"Arguments manquants : {sorted(missing)}")
    if extra:
        raise InvalidToolCall(f"Arguments inattendus : {sorted(extra)}")
    for name, typ in expected.items():
        if not isinstance(call.arguments[name], typ):
            raise InvalidToolCall(f"Type invalide pour {name} : {typ.__name__} attendu")


def _audit(conn: sqlite3.Connection, user_id: str, call: ToolCall, result: str) -> None:
    conn.execute(
        "INSERT INTO tool_audit (executed_at, user_id, tool, arguments, result) VALUES (?, ?, ?, ?, ?)",
        (datetime.now().isoformat(timespec="seconds"), user_id, call.tool,
         json.dumps(sanitize_tool_arguments(call.tool, call.arguments), ensure_ascii=False),
         mask_sensitive_data(result)))


def execute(user_id: str, call: ToolCall, conn: sqlite3.Connection | None = None) -> ToolResult:
    """Exécute un appel d'outil déjà autorisé. Renvoie toujours un ToolResult, jamais d'exception."""
    try:
        validate_call(call)
    except InvalidToolCall as e:
        return ToolResult(ok=False, error=str(e))   # appel non exécuté : rien dans l'audit

    own_conn = conn is None
    conn = conn or get_connection()
    func, _, needs_user = TOOL_SPECS[call.tool]
    try:
        args = {"user_id": user_id, **call.arguments} if needs_user else call.arguments
        data = func(conn, **args)
        _audit(conn, user_id, call, "ok")
        conn.commit()
        return ToolResult(ok=True, data=data)
    except ToolError as e:
        conn.rollback()
        _audit(conn, user_id, call, f"erreur : {e}")
        conn.commit()
        return ToolResult(ok=False, error=str(e))
    finally:
        if own_conn:
            conn.close()
