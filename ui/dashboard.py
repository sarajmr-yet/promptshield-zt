"""Tableau de bord PromptShield-ZT : statistiques réelles et activité de sécurité."""

import json

import streamlit as st

from common.database import get_connection
from proxy.guard import LOG_PATH
from ui.components import (
    activity_table_html, banner_html, display_name, kpi_html, page_header, profile_html, render,
    tool_label,
)


def _load_decisions(user_id: str, role: str) -> list[dict]:
    """Charge les décisions de sécurité sans exposer les arguments bruts."""
    if not LOG_PATH.exists():
        return []

    decisions = []
    try:
        with LOG_PATH.open("r", encoding="utf-8") as file:
            for line in file:
                try:
                    entry = json.loads(line)
                except (json.JSONDecodeError, TypeError):
                    continue
                # Un administrateur consulte toutes les décisions ; les autres, les leurs.
                if role != "administrateur" and entry.get("user") != user_id:
                    continue
                decisions.append({
                    "date": str(entry.get("time", ""))[:16].replace("T", " "),
                    "action": tool_label(entry.get("tool", "")),
                    "decision": entry.get("decision", ""),
                    "rule": entry.get("rule") or "—",
                })
    except OSError:
        return []
    return decisions


def show_dashboard(session):
    """Affiche le tableau de bord selon l'identité de la session."""
    is_admin = session.role == "administrateur"

    page_header("Tableau de bord", "Vue d'ensemble de la sécurité et de l'activité de votre session.",
                eyebrow="BanqueAtlas · PromptShield-ZT")

    try:
        with get_connection() as conn:
            name = display_name(conn, session.user_id)
            if is_admin:
                executed_count = conn.execute("SELECT COUNT(*) FROM tool_audit").fetchone()[0]
                pending_count = conn.execute(
                    "SELECT COUNT(*) FROM pending_approvals WHERE status = 'PENDING'"
                ).fetchone()[0]
            else:
                executed_count = conn.execute(
                    "SELECT COUNT(*) FROM tool_audit WHERE user_id = ?", (session.user_id,)
                ).fetchone()[0]
                pending_count = conn.execute(
                    "SELECT COUNT(*) FROM pending_approvals WHERE status = 'PENDING' "
                    "AND requested_by = ?", (session.user_id,)
                ).fetchone()[0]
    except Exception:
        st.error("Impossible de lire les statistiques.")
        return

    render(profile_html(name, session.role, session.task))

    decisions = _load_decisions(session.user_id, session.role)
    counts = {"ALLOW": 0, "DENY": 0, "PENDING": 0}
    for item in decisions:
        if item["decision"] in counts:
            counts[item["decision"]] += 1

    scope = "toutes les sessions" if is_admin else "vos demandes"
    render(f'<div class="ps-section">Indicateurs de sécurité <span style="color:#94A3B8;'
           f'font-weight:500;font-size:13px">· {scope}</span></div>')
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        render(kpi_html("Actions autorisées", counts["ALLOW"], "allow", "check",
                        "Décisions ALLOW du proxy"))
    with col2:
        render(kpi_html("Actions refusées", counts["DENY"], "deny", "x",
                        "Bloquées par le contrôle d'accès"))
    with col3:
        render(kpi_html("En attente", pending_count, "pending", "clock",
                        "Validation humaine requise"))
    with col4:
        render(kpi_html("Outils exécutés", executed_count, "brand", "activity",
                        "Exécutions enregistrées en base"))

    render('<div class="ps-section">Activité récente</div>')
    if decisions:
        render(activity_table_html(list(reversed(decisions[-10:]))))
    else:
        render(banner_html("Aucune décision enregistrée pour le moment. Les demandes envoyées "
                           "à l'assistant apparaîtront ici.", "info", "activity"))

    st.write("")
    if is_admin:
        render(banner_html("<strong>Profil administrateur.</strong> Vous supervisez les demandes "
                           "d'approbation depuis la page Approbations.", "info", "shield"))
    else:
        render(banner_html("<strong>Protection Zero Trust active.</strong> Chaque action reste "
                           "limitée aux droits de votre rôle et de votre tâche active.",
                           "ok", "shield-check"))
