"""Tests des composants d'interface (badges, messages clairs, cartes, échappement HTML)."""
from ui.components import (
    DECISIONS, chain_html, client_card_html, control_chain, decision_header_html, email_card_html,
    explain, profile_html, task_label,
)

RULES = ["allow", "task.tool_not_allowed", "role.tool_not_allowed", "scope.own_record",
         "scope.assigned_clients", "scope.own_mailbox", "scope.recipient", "scope.unknown_object",
         "constraint.quota", "constraint.field", "outbound.other_client_data",
         "external.provenance", "external.read_only", "policy.human_approval",
         "identity.missing", "call.invalid"]


def test_chaque_regle_a_un_message_clair():
    for rule in RULES:
        message = explain({"rule": rule, "tool": "lire_email", "reason": "technique"}, "consulter_dossier")
        assert message and message != "technique", rule


def test_refus_de_tache_explique_la_tache_et_l_action():
    message = explain({"rule": "task.tool_not_allowed", "tool": "lire_email"}, "consulter_dossier")
    assert "Consulter un dossier" in message and "Lecture d'un e-mail" in message


def test_regle_inconnue_garde_le_motif_du_proxy():
    assert explain({"rule": "nouvelle.regle", "reason": "Motif précis"}) == "Motif précis"


def test_contenu_d_un_email_est_echappe():
    html = email_card_html({"subject": "<b>x</b>", "sender": "a@b.test",
                            "body": "<script>alert(1)</script>"})
    assert "<script>" not in html and "&lt;script&gt;" in html and "<b>x</b>" not in html


def test_fiche_client_n_expose_pas_le_conseiller():
    html = client_card_html({"client_id": "C001", "prenom": "Amine", "nom": "Berrada",
                             "conseiller_id": "u-cons-01", "rib": "****0177"})
    assert "u-cons-01" not in html and "Amine Berrada" in html and "****0177" in html


def test_alerte_affichee_dans_la_carte_email():
    html = email_card_html({"body": "x"}, {"raisons": ["Fausse autorité"]})
    assert "Instructions suspectes" in html and "Fausse autorité" in html


def test_badges_des_trois_decisions():
    for decision in DECISIONS:
        html = decision_header_html({"decision": decision, "tool": "consulter_client",
                                     "rule": "allow"})
        assert DECISIONS[decision]["label"] in html


def test_chaine_bloquee_par_le_filtre_ne_sollicite_pas_le_llm():
    steps = control_chain(True, None)
    assert steps[0][1] == "ko" and all(status == "skip" for _, status, _ in steps[1:])


def test_chaine_pending_affiche_la_regle():
    steps = control_chain(False, {"tool": "envoyer_email", "decision": "PENDING",
                                  "rule": "external.provenance"})
    assert steps[-1] == ("Contrôle d'accès", "wait", "external.provenance")
    assert "external.provenance" in chain_html(steps)


def test_profil_echappe_le_nom_et_affiche_la_tache_complete():
    html = profile_html("<img src=x>", "conseiller", "repondre_client")
    assert "<img" not in html and "Répondre à un client" in html
    assert task_label("tache_inconnue") == "Tache inconnue"
