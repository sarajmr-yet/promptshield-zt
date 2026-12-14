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


def show_approvals(session):
    st.title("Approbations")
    st.caption("Examen des actions sensibles en attente de validation.")

    if session.role != "administrateur":
        st.error("Accès réservé aux administrateurs.")
        return

    try:
        policy = load_policy()

        with get_connection() as conn:
            approvals = list_pending_approvals(conn, session.user_id)

        st.metric("Demandes en attente", len(approvals))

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
            st.success("Aucune demande en attente.")
            return

        for approval in approvals:
            approval_id = approval["approval_id"]

            with st.container(border=True):
                st.markdown(f"**Demande #{approval_id}**")
                col1, col2 = st.columns(2)

                with col1:
                    st.write(f"**Demandeur :** {approval['requested_by']}")
                    st.write(f"**Outil :** {approval['tool']}")
                    st.write(f"**Date :** {approval['requested_at']}")

                with col2:
                    st.write(f"**Règle :** {approval['pending_rule']}")
                    st.write(f"**Motif :** {approval['reason']}")

                try:
                    safe_arguments = mask_sensitive_data(
                        json.loads(approval["arguments"])
                    )
                except (json.JSONDecodeError, TypeError):
                    safe_arguments = {"erreur": "Arguments illisibles"}

                with st.expander("Détails de l'action (données masquées)"):
                    st.json(safe_arguments)

                st.warning(
                    "L'approbation autorise une nouvelle évaluation "
                    "des règles avant toute exécution."
                )

                col_approve, col_reject = st.columns(2)

                with col_approve:
                    if st.button(
                        "Approuver",
                        key=f"approve_{approval_id}",
                        use_container_width=True,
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
                        use_container_width=True,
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
