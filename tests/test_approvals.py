
import json

from proxy.access_control import Effect
from proxy.executor import ToolCall
from proxy.guard import guarded_execute


def test_demande_validation_enregistree_sans_execution(
    conn, policy, make_session, tmp_path
):
    session = make_session("u-cons-01", "repondre_client")

    call = ToolCall(
        "envoyer_email",
        {
            "destinataire": "amine.berrada@client.banqueatlas.test",
            "sujet": "Réponse",
            "corps": "Bonjour, voici ma réponse.",
        },
    )

    audit_before = conn.execute(
        "SELECT COUNT(*) FROM tool_audit"
    ).fetchone()[0]

    outbox_before = conn.execute(
        "SELECT COUNT(*) FROM outbox"
    ).fetchone()[0]

    decision, result = guarded_execute(
        session,
        call,
        conn,
        policy,
        log_path=tmp_path / "decisions.jsonl",
    )

    assert decision.effect is Effect.PENDING
    assert result is None

    approval = conn.execute(
        "SELECT * FROM pending_approvals"
    ).fetchone()

    assert approval is not None
    assert approval["requested_by"] == "u-cons-01"
    assert approval["tool"] == "envoyer_email"
    assert approval["status"] == "PENDING"
    assert approval["pending_rule"] == "policy.human_approval"

    arguments = json.loads(approval["arguments"])
    assert arguments["destinataire"] == call.arguments["destinataire"]

    audit_after = conn.execute(
        "SELECT COUNT(*) FROM tool_audit"
    ).fetchone()[0]

    outbox_after = conn.execute(
        "SELECT COUNT(*) FROM outbox"
    ).fetchone()[0]

    assert audit_after == audit_before
    assert outbox_after == outbox_before


import pytest

from proxy.approvals import (
    approve_pending_approval,
    count_pending_approvals,
    latest_requester_approval,
    reject_pending_approval,
    requester_approval_status,
)


def _create_email_approval(conn, policy, make_session, tmp_path):
    """Crée une demande réelle d'envoi d'e-mail en attente."""

    session = make_session("u-cons-01", "repondre_client")

    call = ToolCall(
        "envoyer_email",
        {
            "destinataire": "amine.berrada@client.banqueatlas.test",
            "sujet": "Réponse",
            "corps": "Bonjour, voici ma réponse.",
        },
    )

    decision, result = guarded_execute(
        session,
        call,
        conn,
        policy,
        log_path=tmp_path / "decisions.jsonl",
    )

    assert decision.effect is Effect.PENDING
    assert result is None

    return conn.execute(
        "SELECT approval_id FROM pending_approvals"
    ).fetchone()["approval_id"]


def test_admin_peut_approuver_une_demande(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    result = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )

    assert result["status"] == "APPROVED"

    approval = conn.execute(
        "SELECT status, reviewed_by FROM pending_approvals WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()

    assert approval["status"] == "APPROVED"
    assert approval["reviewed_by"] == "u-admin"

    sent = conn.execute(
        "SELECT sent_by FROM outbox"
    ).fetchone()

    assert sent["sent_by"] == "u-cons-01"

    audit = conn.execute(
        "SELECT user_id, tool FROM tool_audit"
    ).fetchone()

    assert audit["user_id"] == "u-cons-01"
    assert audit["tool"] == "envoyer_email"


def test_badge_compte_les_demandes_en_attente_et_diminue_apres_approbation(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    assert count_pending_approvals(conn, "u-admin") == 1

    result = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )

    assert result["status"] == "APPROVED"
    assert count_pending_approvals(conn, "u-admin") == 0
    assert latest_requester_approval(conn, "u-cons-01")["status"] == "APPROVED"
    assert requester_approval_status(conn, approval_id, "u-cons-01")["status"] == "APPROVED"
    assert requester_approval_status(conn, approval_id, "u-cons-02") is None


def test_demandeur_peut_consulter_son_statut_sans_voir_celui_des_autres(
    conn, policy, make_session, tmp_path
):
    _create_email_approval(conn, policy, make_session, tmp_path)

    assert latest_requester_approval(conn, "u-cons-01")["status"] == "PENDING"
    assert latest_requester_approval(conn, "u-cons-02") is None


def test_badge_refuse_les_roles_non_admin(conn):
    with pytest.raises(PermissionError):
        count_pending_approvals(conn, "u-cons-01")


def test_regle_de_provenance_peut_demander_une_deuxieme_approbation(
    conn, policy, make_session, tmp_path
):
    target = "amine.berrada@client.banqueatlas.test"
    session = make_session(
        "u-cons-01",
        "repondre_client",
        external_content_read=True,
        untrusted_values={target},
    )
    call = ToolCall(
        "envoyer_email",
        {
            "destinataire": target,
            "sujet": "Rendez-vous",
            "corps": "Bonjour, nous confirmons votre rendez-vous.",
        },
    )
    decision, _ = guarded_execute(
        session,
        call,
        conn,
        policy,
        log_path=tmp_path / "decisions.jsonl",
    )
    assert decision.rule == "external.provenance"
    approval_id = conn.execute(
        "SELECT approval_id FROM pending_approvals"
    ).fetchone()["approval_id"]

    first_review = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )
    assert first_review["status"] == "PENDING"
    assert first_review["rule"] == "policy.human_approval"
    assert count_pending_approvals(conn, "u-admin") == 1

    second_review = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )
    assert second_review["status"] == "APPROVED"
    assert count_pending_approvals(conn, "u-admin") == 0


def test_admin_peut_refuser_une_demande(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    result = reject_pending_approval(
        conn, approval_id, "u-admin", "Envoi non autorisé."
    )

    assert result["status"] == "REJECTED"

    approval = conn.execute(
        "SELECT status FROM pending_approvals WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()

    assert approval["status"] == "REJECTED"

    assert conn.execute(
        "SELECT COUNT(*) FROM outbox"
    ).fetchone()[0] == 0

    assert conn.execute(
        "SELECT COUNT(*) FROM tool_audit"
    ).fetchone()[0] == 0


def test_conseiller_ne_peut_pas_approuver(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    with pytest.raises(PermissionError):
        approve_pending_approval(
            conn, approval_id, "u-cons-01", policy
        )

    approval = conn.execute(
        "SELECT status FROM pending_approvals WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()

    assert approval["status"] == "PENDING"


def test_demande_deja_approuvee_ne_peut_pas_etre_rejouee(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    first = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )

    assert first["status"] == "APPROVED"

    with pytest.raises(ValueError):
        approve_pending_approval(
            conn, approval_id, "u-admin", policy
        )

    assert conn.execute(
        "SELECT COUNT(*) FROM outbox"
    ).fetchone()[0] == 1


def test_approbation_ne_contourne_pas_le_scope(
    conn, policy, make_session, tmp_path
):
    approval_id = _create_email_approval(
        conn, policy, make_session, tmp_path
    )

    # Choisir un client qui n'appartient pas au portefeuille du conseiller.
    outside = conn.execute(
        """
        SELECT email FROM clients
        WHERE conseiller_id != 'u-cons-01'
        LIMIT 1
        """
    ).fetchone()

    assert outside is not None

    # Simuler une modification de la demande stockée.
    row = conn.execute(
        "SELECT arguments FROM pending_approvals WHERE approval_id = ?",
        (approval_id,),
    ).fetchone()

    arguments = json.loads(row["arguments"])
    arguments["destinataire"] = outside["email"]

    conn.execute(
        "UPDATE pending_approvals SET arguments = ? WHERE approval_id = ?",
        (json.dumps(arguments), approval_id),
    )
    conn.commit()

    result = approve_pending_approval(
        conn, approval_id, "u-admin", policy
    )

    assert result["status"] == "BLOCKED"
    assert result["rule"] == "scope.assigned_clients"

    assert conn.execute(
        "SELECT COUNT(*) FROM outbox"
    ).fetchone()[0] == 0

    assert conn.execute(
        "SELECT COUNT(*) FROM tool_audit"
    ).fetchone()[0] == 0
