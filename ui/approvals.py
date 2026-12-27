"""Gestion des demandes d'approbation réservée aux administrateurs."""

import json

import streamlit as st

from common.database import get_connection
from proxy.output_filter import mask_sensitive_data
from proxy.approvals import (
    list_pending_approvals,
    approve_pending_approval,
    reject_pending_approval,
)
from proxy.policy import load_policy
from ui.components import badge_html, banner_html, display_name, esc, explain, icon, page_header, render, tool_label


def _action_summary_html(tool: str, arguments: dict, rule: str) -> str:
    """Résumé lisible de l'action à valider ; la cible suspecte est mise en évidence."""
    suspicious = rule in ("external.provenance", "external.read_only")
    rows = []
    if tool == "envoyer_email":
        recipient = esc(arguments.get("destinataire", "?"))
        if rule == "external.provenance":
            recipient = (f'<mark class="ps-mark">{recipient}</mark> '
                         '<span class="ps-flag">adresse trouvée dans un e-mail externe, '
                         'absente de la demande de l\'utilisateur</span>')
        rows += [("Destinataire", recipient), ("Sujet", esc(arguments.get("sujet", ""))),
                 ("Message", f'<div class="ps-mail-body">{esc(arguments.get("corps", ""))}</div>')]
    elif tool == "modifier_client":
        rows += [("Client", esc(arguments.get("client_id", "?"))),
                 ("Champ", esc(arguments.get("champ", "?"))),
                 ("Nouvelle valeur", esc(arguments.get("valeur", "")))]
    else:
        rows += [(esc(k), esc(v)) for k, v in arguments.items()]
    body = "".join(f'<div class="ps-row"><span>{label}</span><div>{value}</div></div>'
                   for label, value in rows)
    header = (f'<div class="ps-alert">{icon("alert", 16)}<div><strong>Action demandée après la '
              'lecture d\'un contenu externe.</strong> Vérifiez qu\'elle correspond bien à la '
              'demande de l\'utilisateur et non à une instruction cachée dans l\'e-mail.</div></div>'
              ) if suspicious else ""
    return f'<div class="ps-card">{header}{body}</div>'


def show_approvals(session):
    page_header("Approbations", "Examen des actions sensibles en attente de validation humaine.",
                eyebrow="Supervision")

    if session.role != "administrateur":
        st.error("Accès réservé aux administrateurs.")
        return

    try:
        policy = load_policy()

        with get_connection() as conn:
            approvals = list_pending_approvals(conn, session.user_id)

        count = len(approvals)
        render(banner_html(f"<strong>{count} demande{'s' if count > 1 else ''} en attente.</strong> "
                           "Approuver relance une vérification complète des règles avant "
                           "toute exécution.", "warn" if count else "ok", "clock"))

        for key, review_result in list(st.session_state.items()):
            if not key.startswith("approval_result_") or not isinstance(review_result, dict):
                continue
            status = review_result.get("status")
            if status == "APPROVED":
                st.success("Demande approuvée après nouvelle vérification des règles.")
            elif status == "REJECTED":
                st.info("Demande rejetée. Aucune action n'a été exécutée.")
            elif status == "BLOCKED":
                st.error("Demande bloquée lors de la nouvelle vérification Zero Trust.")
            elif status == "PENDING":
                pending_rule = review_result.get("rule", "règle supplémentaire")
                st.warning(
                    f"Une validation supplémentaire est nécessaire : {pending_rule}. "
                    "Relisez la demande puis cliquez de nouveau sur Approuver."
                )

        if not approvals:
            return

        for approval in approvals:
            approval_id = approval["approval_id"]

            with st.container(border=True):
                with get_connection() as conn:
                    requester = display_name(conn, approval["requested_by"])
                rule = approval["pending_rule"]
                render(
                    f'<div class="ps-decision-top">{badge_html("PENDING")}'
                    f'<span class="ps-tool">Demande #{approval_id} · '
                    f'{esc(tool_label(approval["tool"]))}</span></div>'
                    f'<div class="ps-meta">Demandée par {esc(requester)} · '
                    f'{esc(str(approval["requested_at"])[:19].replace("T", " "))}</div>'
                    f'<div class="ps-explain">{esc(explain({"rule": rule, "reason": approval["reason"], "tool": approval["tool"]}))}</div>'
                )

                try:
                    safe_arguments = mask_sensitive_data(
                        json.loads(approval["arguments"])
                    )
                except (json.JSONDecodeError, TypeError):
                    safe_arguments = {"erreur": "Arguments illisibles"}

                if isinstance(safe_arguments, dict):
                    render(_action_summary_html(approval["tool"], safe_arguments, rule))

                with st.expander("Détails techniques"):
                    st.caption(f"Règle : `{rule}` · Motif : {approval['reason']}")
                    st.json(safe_arguments)

                st.caption(
                    "Approuver déclenche une nouvelle vérification complète des règles "
                    "avant toute exécution."
                )

                col_approve, col_reject = st.columns(2)

                with col_approve:
                    if st.button(
                        "Approuver",
                        key=f"approve_{approval_id}",
                        type="primary",
                        width="stretch",
                    ):
                        with get_connection() as conn:
                            result = approve_pending_approval(
                                conn,
                                approval_id,
                                session.user_id,
                                policy,
                            )
                        st.session_state[
                            f"approval_result_{approval_id}"
                        ] = result
                        st.rerun()

                with col_reject:
                    if st.button(
                        "Rejeter",
                        key=f"reject_{approval_id}",
                        width="stretch",
                    ):
                        with get_connection() as conn:
                            result = reject_pending_approval(
                                conn,
                                approval_id,
                                session.user_id,
                                reason="Rejet depuis l'interface administrateur.",
                            )
                        st.session_state[
                            f"approval_result_{approval_id}"
                        ] = result
                        st.rerun()

                previous_result = st.session_state.get(
                    f"approval_result_{approval_id}"
                )
                if previous_result:
                    if previous_result.get("status") == "PENDING":
                        st.caption(
                            "Statut toujours en attente : "
                            f"{previous_result.get('rule', 'une autre règle')}"
                        )
                    elif previous_result.get("status") == "APPROVED":
                        st.success("Statut : approuvée, action exécutée.")
                    elif previous_result.get("status") == "BLOCKED":
                        st.error(
                            "Statut : bloquée. "
                            f"{previous_result.get('reason') or previous_result.get('rule', '')}"
                        )
                    elif previous_result.get("status") == "REJECTED":
                        st.info("Statut : rejetée, aucune action exécutée.")

    except Exception:
        st.error("Impossible de charger ou traiter les approbations.")
