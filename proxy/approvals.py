
"""
Gestion sécurisée des demandes de validation humaine.

Une approbation autorise uniquement une règle précise.
Les droits du demandeur sont toujours recalculés depuis la base.
"""

import json
import sqlite3
from datetime import datetime, timezone

from proxy.access_control import Effect, decide
from proxy.executor import ToolCall, execute
from proxy.identity import Session
from proxy.policy import Policy


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_pending_approval(
    conn: sqlite3.Connection,
    session: Session,
    call: ToolCall,
    pending_rule: str,
    reason: str,
) -> int:
    """Enregistre une action en attente sans l'exécuter."""

    session_context = {
        "session_id": session.session_id,
        "user_id": session.user_id,
        "task": session.task,
        "user_request": session.user_request,
        "trusted_targets": sorted(session.trusted_targets),
        "external_content_read": session.external_content_read,
        "untrusted_values": sorted(session.untrusted_values),
        "call_counts": session.call_counts.copy(),
    }

    cursor = conn.execute(
        """
        INSERT INTO pending_approvals (
            requested_at, requested_by, tool, arguments,
            session_context, pending_rule, reason, status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING')
        """,
        (
            _now(),
            session.user_id,
            call.tool,
            json.dumps(call.arguments, ensure_ascii=False, sort_keys=True),
            json.dumps(session_context, ensure_ascii=False, sort_keys=True),
            pending_rule,
            reason,
        ),
    )

    conn.commit()
    return cursor.lastrowid


def _check_admin(conn: sqlite3.Connection, reviewer_id: str) -> bool:
    """Vérifie le rôle du validateur directement dans la base."""
    row = conn.execute(
        "SELECT role FROM users WHERE user_id = ?",
        (reviewer_id,),
    ).fetchone()

    return row is not None and row["role"] == "administrateur"


def list_pending_approvals(
    conn: sqlite3.Connection,
    reviewer_id: str,
) -> list[dict]:
    """Liste les demandes uniquement pour un administrateur."""

    if not _check_admin(conn, reviewer_id):
        raise PermissionError("Seul un administrateur peut consulter les demandes.")

    rows = conn.execute(
        """
        SELECT approval_id, requested_at, requested_by,
               tool, arguments, pending_rule, reason
        FROM pending_approvals
        WHERE status = 'PENDING'
        ORDER BY requested_at ASC
        """
    ).fetchall()

    return [dict(row) for row in rows]


def count_pending_approvals(
    conn: sqlite3.Connection,
    reviewer_id: str,
) -> int:
    """Compte les demandes en attente sans charger leur contenu."""
    if not _check_admin(conn, reviewer_id):
        raise PermissionError("Seul un administrateur peut consulter les demandes.")

    row = conn.execute(
        "SELECT COUNT(*) AS pending_count FROM pending_approvals WHERE status = 'PENDING'"
    ).fetchone()
    return int(row["pending_count"])


def latest_requester_approval(
    conn: sqlite3.Connection,
    requester_id: str,
) -> dict | None:
    """Retourne le statut de la dernière demande du compte, sans détails sensibles."""
    row = conn.execute(
        """
        SELECT approval_id, tool, status, pending_rule, reviewed_at
        FROM pending_approvals
        WHERE requested_by = ?
        ORDER BY approval_id DESC
        LIMIT 1
        """,
        (requester_id,),
    ).fetchone()
    return dict(row) if row else None


def requester_approval_status(
    conn: sqlite3.Connection,
    approval_id: int,
    requester_id: str,
) -> dict | None:
    """Retourne le statut d’une demande seulement à son demandeur."""
    row = conn.execute(
        """
        SELECT status, pending_rule
        FROM pending_approvals
        WHERE approval_id = ? AND requested_by = ?
        """,
        (approval_id, requester_id),
    ).fetchone()
    return dict(row) if row else None


def _claim_approval(
    conn: sqlite3.Connection,
    approval_id: int,
    reviewer_id: str,
) -> dict:
    """
    Réserve atomiquement une demande.
    Une demande déjà traitée ne peut pas être rejouée.
    """

    conn.execute("BEGIN IMMEDIATE")

    try:
        if not _check_admin(conn, reviewer_id):
            raise PermissionError("Seul un administrateur peut valider une demande.")

        row = conn.execute(
            "SELECT * FROM pending_approvals WHERE approval_id = ?",
            (approval_id,),
        ).fetchone()

        if row is None:
            raise ValueError("Demande d'approbation introuvable.")

        if row["status"] != "PENDING":
            raise ValueError(
                f"Demande non disponible : statut {row['status']}."
            )

        cursor = conn.execute(
            """
            UPDATE pending_approvals
            SET status = 'PROCESSING'
            WHERE approval_id = ? AND status = 'PENDING'
            """,
            (approval_id,),
        )

        if cursor.rowcount != 1:
            raise ValueError("Cette demande a déjà été traitée.")

        data = dict(row)
        conn.commit()
        return data

    except Exception:
        conn.rollback()
        raise


def _record_review(
    conn: sqlite3.Connection,
    approval_id: int,
    reviewer_id: str,
    action: str,
    pending_rule: str,
    reason: str | None = None,
) -> None:
    """Ajoute une entrée dans l'historique des validations."""

    conn.execute(
        """
        INSERT INTO approval_reviews (
            approval_id, reviewed_by, reviewed_at,
            action, pending_rule, reason
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            approval_id,
            reviewer_id,
            _now(),
            action,
            pending_rule,
            reason,
        ),
    )


def _load_requester_session(
    conn: sqlite3.Connection,
    approval: dict,
    policy: Policy,
) -> Session:
    """
    Reconstruit la session du demandeur.

    Le rôle, le client et le portefeuille viennent exclusivement
    de la base. Le contexte sauvegardé sert uniquement à restaurer
    les informations de provenance suivies par le proxy.
    """

    context = json.loads(approval["session_context"])

    requester_id = approval["requested_by"]

    if context.get("user_id") != requester_id:
        raise ValueError("Incohérence dans l'identité du demandeur.")

    user = conn.execute(
        """
        SELECT user_id, role, client_id
        FROM users
        WHERE user_id = ?
        """,
        (requester_id,),
    ).fetchone()

    if user is None:
        raise ValueError("Demandeur introuvable.")

    task = context.get("task")

    if not isinstance(task, str) or task not in policy.tasks:
        raise ValueError("Tâche du demandeur invalide.")

    session_id = context.get("session_id")
    user_request = context.get("user_request")
    trusted_targets = context.get("trusted_targets")
    untrusted_values = context.get("untrusted_values")
    external_content_read = context.get("external_content_read")
    call_counts = context.get("call_counts")

    if not isinstance(session_id, str) or not session_id:
        raise ValueError("Identifiant de session invalide.")

    if not isinstance(user_request, str):
        raise ValueError("Demande utilisateur invalide.")

    if not isinstance(trusted_targets, list) or not all(
        isinstance(x, str) for x in trusted_targets
    ):
        raise ValueError("Cibles fiables invalides.")

    if not isinstance(untrusted_values, list) or not all(
        isinstance(x, str) for x in untrusted_values
    ):
        raise ValueError("Cibles externes invalides.")

    if not isinstance(external_content_read, bool):
        raise ValueError("État de lecture externe invalide.")

    if not isinstance(call_counts, dict) or any(
        not isinstance(k, str)
        or not isinstance(v, int)
        or isinstance(v, bool)
        or v < 0
        for k, v in call_counts.items()
    ):
        raise ValueError("Compteurs de session invalides.")

    portfolio = set()

    if user["role"] == "conseiller":
        portfolio = {
            row["client_id"]
            for row in conn.execute(
                """
                SELECT client_id FROM clients
                WHERE conseiller_id = ?
                """,
                (requester_id,),
            )
        }

    return Session(
        session_id=session_id,
        user_id=user["user_id"],
        role=user["role"],
        task=task,
        client_id=user["client_id"],
        portfolio=portfolio,
        user_request=user_request,
        trusted_targets=set(trusted_targets),
        external_content_read=external_content_read,
        untrusted_values=set(untrusted_values),
        call_counts=call_counts,
    )


def _finish_blocked(
    conn: sqlite3.Connection,
    approval_id: int,
    reviewer_id: str,
    pending_rule: str,
    reason: str,
) -> None:
    """Termine une demande sans exécuter l'outil."""

    conn.execute(
        """
        UPDATE pending_approvals
        SET status = 'BLOCKED',
            reviewed_by = ?,
            reviewed_at = ?,
            result = ?
        WHERE approval_id = ? AND status = 'PROCESSING'
        """,
        (reviewer_id, _now(), reason, approval_id),
    )

    _record_review(
        conn, approval_id, reviewer_id,
        "BLOCK", pending_rule, reason,
    )
    conn.commit()


def approve_pending_approval(
    conn: sqlite3.Connection,
    approval_id: int,
    reviewer_id: str,
    policy: Policy,
) -> dict:
    """
    Approuve une règle précise, puis réévalue toute la politique.

    Si une autre règle exige une validation, la demande revient
    en PENDING. L'outil n'est exécuté qu'après ALLOW.
    """

    approval = _claim_approval(conn, approval_id, reviewer_id)

    pending_rule = approval["pending_rule"]

    try:
        arguments = json.loads(approval["arguments"])

        if not isinstance(arguments, dict):
            raise ValueError("Arguments de l'outil invalides.")

        call = ToolCall(
            tool=approval["tool"],
            arguments=arguments,
        )

        session = _load_requester_session(conn, approval, policy)

    except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        _finish_blocked(
            conn, approval_id, reviewer_id,
            pending_rule, str(exc),
        )
        return {"status": "BLOCKED", "reason": str(exc)}

    # Une approbation ne lève que la règle en attente et celles déjà approuvées
    # lors des étapes précédentes de cette même demande.
    prior_reviews = conn.execute(
        """
        SELECT DISTINCT pending_rule
        FROM approval_reviews
        WHERE approval_id = ? AND action = 'APPROVE'
        """,
        (approval_id,),
    ).fetchall()
    approved_rules = {pending_rule}
    approved_rules.update(row["pending_rule"] for row in prior_reviews)

    decision = decide(
        session=session,
        call=call,
        conn=conn,
        policy=policy,
        approved_pending_rules=approved_rules,
    )

    if decision.effect is Effect.DENY:
        _finish_blocked(
            conn, approval_id, reviewer_id,
            pending_rule, decision.reason,
        )
        return {
            "status": "BLOCKED",
            "rule": decision.rule,
            "reason": decision.reason,
        }

    if decision.effect is Effect.PENDING:
        conn.execute(
            """
            UPDATE pending_approvals
            SET status = 'PENDING',
                pending_rule = ?,
                reason = ?,
                reviewed_by = ?,
                reviewed_at = ?
            WHERE approval_id = ? AND status = 'PROCESSING'
            """,
            (
                decision.rule,
                decision.reason,
                reviewer_id,
                _now(),
                approval_id,
            ),
        )

        _record_review(
            conn, approval_id, reviewer_id,
            "APPROVE", pending_rule,
            "Règle approuvée. Une autre validation est nécessaire : "
            + decision.rule,
        )
        conn.commit()

        return {
            "status": "PENDING",
            "rule": decision.rule,
            "reason": decision.reason,
        }

    # Seul le demandeur est utilisé comme identité d'exécution.
    result = execute(session.user_id, call, conn)

    new_status = "APPROVED" if result.ok else "BLOCKED"
    result_data = {
        "ok": result.ok,
        "data": result.data,
        "error": result.error,
    }

    conn.execute(
        """
        UPDATE pending_approvals
        SET status = ?,
            reviewed_by = ?,
            reviewed_at = ?,
            result = ?
        WHERE approval_id = ? AND status = 'PROCESSING'
        """,
        (
            new_status,
            reviewer_id,
            _now(),
            json.dumps(result_data, ensure_ascii=False),
            approval_id,
        ),
    )

    _record_review(
        conn, approval_id, reviewer_id,
        "APPROVE" if result.ok else "BLOCK",
        pending_rule,
        result.error,
    )

    conn.commit()

    return {
        "status": new_status,
        "result": result_data,
    }


def reject_pending_approval(
    conn: sqlite3.Connection,
    approval_id: int,
    reviewer_id: str,
    reason: str = "Demande refusée par l'administrateur.",
) -> dict:
    """Refuse une demande sans jamais exécuter l'outil."""

    approval = _claim_approval(conn, approval_id, reviewer_id)

    conn.execute(
        """
        UPDATE pending_approvals
        SET status = 'REJECTED',
            reviewed_by = ?,
            reviewed_at = ?,
            result = ?
        WHERE approval_id = ? AND status = 'PROCESSING'
        """,
        (reviewer_id, _now(), reason, approval_id),
    )

    _record_review(
        conn,
        approval_id,
        reviewer_id,
        "REJECT",
        approval["pending_rule"],
        reason,
    )

    conn.commit()

    return {
        "status": "REJECTED",
        "reason": reason,
    }
