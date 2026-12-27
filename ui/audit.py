"""Journal d'audit des actions exécutées."""

import json
import streamlit as st

from common.database import get_connection
from proxy.guard import LOG_PATH
from proxy.output_filter import mask_sensitive_data
from ui.components import decision_label, page_header, render, role_label, tool_label


def show_audit(session):
    page_header("Journal d'audit", "Historique des décisions de sécurité et des exécutions.",
                eyebrow="Traçabilité")

    is_admin = session.role == "administrateur"

    render('<div class="ps-section">Décisions du proxy</div>')

    decisions = []

    if LOG_PATH.exists():
        try:
            with LOG_PATH.open("r", encoding="utf-8") as file:
                for line in file:
                    try:
                        entry = json.loads(line)
                    except (json.JSONDecodeError, TypeError):
                        continue

                    if not is_admin and entry.get("user") != session.user_id:
                        continue

                    decisions.append({
                        "Date": str(entry.get("time", "Inconnue"))[:19].replace("T", " "),
                        "Utilisateur": entry.get("user", "Inconnu"),
                        "Rôle": role_label(entry.get("role", "")),
                        "Action": tool_label(entry.get("tool", "")),
                        "Décision": decision_label(entry.get("decision", "")),
                        "Règle": entry.get("rule") or "—",
                        "Motif": mask_sensitive_data(entry.get("reason") or "—"),
                    })
        except OSError:
            st.error("Impossible de lire le journal des décisions.")

    if decisions:
        st.dataframe(
            list(reversed(decisions)),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("Aucune décision disponible.")

    st.divider()
    render('<div class="ps-section">Outils exécutés</div>')

    try:
        with get_connection() as conn:
            if is_admin:
                rows = conn.execute(
                    """
                    SELECT audit_id, executed_at, user_id, tool, result
                    FROM tool_audit
                    ORDER BY audit_id DESC
                    LIMIT 200
                    """
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT audit_id, executed_at, user_id, tool, result
                    FROM tool_audit
                    WHERE user_id = ?
                    ORDER BY audit_id DESC
                    LIMIT 200
                    """,
                    (session.user_id,),
                ).fetchall()

        if rows:
            st.dataframe(
                [
                    {
                        "ID": row["audit_id"],
                        "Date": row["executed_at"],
                        "Utilisateur": row["user_id"],
                        "Outil": row["tool"],
                        "Résultat": mask_sensitive_data(row["result"]),
                    }
                    for row in rows
                ],
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("Aucune exécution enregistrée.")

    except Exception:
        st.error("Impossible de consulter les exécutions.")
