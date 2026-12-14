"""
Point d'entrée unique pour toute action : decide() puis, seulement si ALLOW, execute().

C'est ici que s'applique la garantie centrale du projet : aucun outil ne s'exécute
sans une décision ALLOW du contrôle d'accès. Chaque décision est journalisée en JSON.
"""
import json
import sqlite3
from datetime import datetime
from pathlib import Path

from proxy.access_control import Decision, Effect, decide
from proxy.executor import ToolCall, ToolResult, execute
from proxy.identity import Session, note_external_content
from proxy.policy import Policy
from proxy.approvals import create_pending_approval
from proxy.output_filter import mask_sensitive_data, sanitize_tool_arguments

LOG_PATH = Path(__file__).resolve().parent.parent / "logs" / "decisions.jsonl"


def log_decision(session: Session | None, call: ToolCall, decision: Decision, path: Path = LOG_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "session": session.session_id if session else None,
        "user": session.user_id if session else None,
        "role": session.role if session else None,
        "task": session.task if session else None,
        "tool": call.tool,
        "arguments": sanitize_tool_arguments(call.tool, call.arguments),
        "decision": decision.effect.value,
        "rule": decision.rule,
        "reason": mask_sensitive_data(decision.reason),
    }
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")



def guarded_execute(
    session: Session | None,
    call: ToolCall,
    conn: sqlite3.Connection,
    policy: Policy,
    log_path: Path = LOG_PATH,
) -> tuple[Decision, ToolResult | None]:

    decision = decide(session, call, conn, policy)
    log_decision(session, call, decision, log_path)

    # DENY : aucune exécution et aucune demande d'approbation.
    if decision.effect is Effect.DENY:
        return decision, None

    # PENDING : enregistrer la demande sans exécuter l'outil.
    if decision.effect is Effect.PENDING:
        if session is not None:
            approval_id = create_pending_approval(
                conn=conn,
                session=session,
                call=call,
                pending_rule=decision.rule,
                reason=decision.reason,
            )
            decision = Decision(
                effect=decision.effect,
                rule=decision.rule,
                reason=decision.reason,
                approval_id=approval_id,
            )
        return decision, None

    # ALLOW : seule cette branche peut exécuter l'outil.
    result = execute(session.user_id, call, conn)

    if result.ok:
        session.call_counts[call.tool] = (
            session.call_counts.get(call.tool, 0) + 1
        )

        if call.tool == "lire_email":
            note_external_content(
                session,
                result.data["body"],
                sender=result.data["sender"],
            )

    return decision, result
