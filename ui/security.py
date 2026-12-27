"""Paramètres de sécurité propres au compte connecté."""

import streamlit as st

from common.database import get_connection
from common.recovery import RecoveryError, generate_recovery_codes
from ui.components import banner_html, page_header, render


def show_account_security(session) -> None:
    page_header("Sécurité du compte", "Gérez les codes de récupération de votre propre compte.",
                eyebrow="Votre compte")
    render(banner_html(
        "Les codes ne sont affichés qu'après leur génération. Téléchargez-les ou copiez-les "
        "dans un endroit sûr : ils ne seront plus consultables après avoir quitté cet écran. "
        "Une nouvelle génération invalide tous les anciens codes.", "info", "key"))

    with st.form("generate_recovery_codes_form", clear_on_submit=True):
        current_password = st.text_input(
            "Mot de passe actuel (confirmation d’identité)",
            type="password",
            max_chars=1024,
        )
        generate = st.form_submit_button(
            "Générer / régénérer 10 codes", width="stretch"
        )

    if generate:
        try:
            with get_connection() as conn:
                codes = generate_recovery_codes(
                    conn, session.user_id, current_password
                )
            st.session_state["recovery_codes_once"] = codes
            st.session_state.pop("recovery_codes_saved", None)
            st.rerun()
        except RecoveryError as exc:
            st.error(str(exc))

    codes = st.session_state.get("recovery_codes_once")
    if codes:
        st.success("Voici vos nouveaux codes. Ils ne seront affichés qu’une fois.")
        st.code("\n".join(codes), language=None)
        st.download_button(
            "Télécharger les codes (.txt)",
            data="\n".join(codes) + "\n",
            file_name="promptshield-codes-recuperation.txt",
            mime="text/plain",
            key="download_recovery_codes",
        )
        st.checkbox(
            "J’ai sauvegardé ces codes dans un endroit sûr.",
            key="recovery_codes_saved",
        )
        if st.button(
            "Masquer les codes",
            disabled=not st.session_state.get("recovery_codes_saved", False),
            key="hide_recovery_codes",
        ):
            st.session_state.pop("recovery_codes_once", None)
            st.session_state.pop("recovery_codes_saved", None)
            st.rerun()
