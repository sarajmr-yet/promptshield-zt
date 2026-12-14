"""Point d'entrée principal de PromptShield-ZT."""

import streamlit as st

from common.database import get_connection
from common.recovery import RecoveryError, reset_password
from proxy.approvals import count_pending_approvals
from ui.auth import login, logout, require_authentication
from proxy.identity import AuthError


@st.fragment(run_every="10s")
def render_approval_badge(user_id: str) -> None:
    """Rafraîchit uniquement le badge admin, sans recharger toute l’application."""
    with get_connection() as conn:
        count = count_pending_approvals(conn, user_id)
    st.markdown(
        f"""<div style="
            background:#D92D45;color:white;font-weight:800;
            border-radius:999px;min-width:28px;height:28px;
            display:flex;align-items:center;justify-content:center;
            margin-top:5px;padding:0 7px;font-size:13px;
        ">{count}</div>""",
        unsafe_allow_html=True,
    )


# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="PromptShield | BanqueAtlas",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ============================================================
# DESIGN SYSTEM — ROYAL INDIGO
# ============================================================

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

    :root {
        --primary: #5145B8;
        --primary-hover: #40359F;
        --indigo-dark: #27234F;
        --violet: #8978E8;
        --lavender: #F0ECFF;
        --background: #F7F6FC;
        --surface: #FFFFFF;
        --text: #27234F;
        --muted: #68647D;
        --border: #E5E1F0;
    }

    html, body, [class*="css"] {
        font-family: 'Inter', Arial, sans-serif;
    }

    .stApp {
        background: var(--background);
        color: var(--text);
    }

    [data-testid="stAppViewContainer"] {
        background: var(--background);
    }

    [data-testid="stHeader"] {
        background: rgba(247, 246, 252, 0.96);
    }

    [data-testid="stMain"] {
        color: var(--text);
    }

    /* Textes principaux */
    .stApp h1, .stApp h2, .stApp h3,
    .stApp h4, .stApp p, .stApp label,
    .stApp li, .stApp [data-testid="stMarkdownContainer"] {
        color: var(--text);
    }

    .stApp [data-testid="stCaptionContainer"],
    .stApp small {
        color: var(--muted) !important;
    }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: var(--indigo-dark);
        border-right: 1px solid #3B356C;
    }

    section[data-testid="stSidebar"] > div {
        background: var(--indigo-dark);
    }

    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] {
        color: #FFFFFF !important;
    }

    section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] {
        color: #D0CBE8 !important;
    }

    .brand {
        font-size: 27px;
        font-weight: 800;
        color: #FFFFFF;
        letter-spacing: -1px;
    }

    .brand span {
        color: #B9A9FF;
    }

    .subtitle {
        color: #D0CBE8;
        font-size: 10px;
        letter-spacing: 2px;
        font-weight: 700;
        margin-top: 3px;
    }

    .sidebar-status {
        background: #383267;
        border: 1px solid #514A88;
        border-radius: 10px;
        padding: 13px;
        color: #FFFFFF;
        font-size: 13px;
        line-height: 1.7;
    }

    /* Cartes */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 16px;
        box-shadow: 0 3px 14px rgba(39, 35, 79, 0.045);
    }

    /* Boutons */
    .stButton > button {
        background: var(--primary);
        color: #FFFFFF !important;
        border: 1px solid var(--primary);
        border-radius: 10px;
        min-height: 44px;
        font-weight: 600;
        transition: background 0.2s ease, border-color 0.2s ease;
    }

    .stButton > button p {
        color: #FFFFFF !important;
    }

    .stButton > button:hover {
        background: var(--primary-hover);
        border-color: var(--primary-hover);
        color: #FFFFFF !important;
    }

    .stButton > button:focus-visible {
        outline: 3px solid #B9A9FF;
        outline-offset: 3px;
    }

    /* Champs de saisie */
    .stTextInput label,
    .stSelectbox label,
    .stTextArea label {
        color: var(--text) !important;
        font-weight: 600;
    }

    .stTextInput input,
    .stTextArea textarea {
        background: #FFFFFF !important;
        color: #27234F !important;
        border: 1px solid #CFC9E0 !important;
        border-radius: 9px;
        caret-color: #5145B8;
    }

    .stTextInput input::placeholder,
    .stTextArea textarea::placeholder {
        color: #77718D !important;
        opacity: 1;
    }

    .stTextInput input:focus,
    .stTextArea textarea:focus {
        border-color: #5145B8 !important;
        box-shadow: 0 0 0 2px rgba(81, 69, 184, 0.15);
    }

    /* Menus déroulants */
    [data-baseweb="select"] > div {
        background: #FFFFFF !important;
        border-color: #CFC9E0 !important;
        border-radius: 9px;
    }

    [data-baseweb="select"] input,
    [data-baseweb="select"] span,
    [data-baseweb="select"] div {
        color: #27234F;
    }

    [data-baseweb="popover"],
    [data-baseweb="menu"] {
        background: #FFFFFF !important;
    }

    [role="option"] {
        background: #FFFFFF !important;
        color: #27234F !important;
    }

    [role="option"]:hover {
        background: #F0ECFF !important;
    }

    /* Radio et cases à cocher */
    [data-testid="stRadio"] label,
    [data-testid="stCheckbox"] label {
        color: var(--text) !important;
    }

    /* Messages */
    [data-testid="stAlert"] {
        border-radius: 10px;
    }

    /* Métriques */
    [data-testid="stMetric"] {
        background: #FFFFFF;
        border: 1px solid var(--border);
        padding: 17px;
        border-radius: 13px;
    }

    [data-testid="stMetricLabel"] {
        color: #68647D !important;
    }

    [data-testid="stMetricValue"] {
        color: #27234F !important;
    }

    /* En-tête de connexion */
    .login-heading {
        text-align: center;
        padding: 12px 0 22px 0;
    }

    .login-heading .shield {
        font-size: 48px;
        margin-bottom: 8px;
    }

    .login-heading .title {
        font-size: clamp(23px, 3vw, 31px);
        font-weight: 800;
        line-height: 1.3;
        color: #27234F;
    }

    .login-heading .description {
        color: #68647D;
        font-size: 14px;
        line-height: 1.6;
        margin-top: 9px;
    }

    .security-note {
        background: #F0ECFF;
        border: 1px solid #D9D0FF;
        border-left: 4px solid #5145B8;
        border-radius: 10px;
        padding: 14px 16px;
        color: #383267;
        font-size: 13px;
        line-height: 1.7;
    }

    .footer {
        text-align: center;
        color: #77718D;
        font-size: 11px;
        margin-top: 24px;
    }

    .section-label {
        color: #81799F;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1.3px;
    }

    /* Adaptation mobile */
    @media (max-width: 768px) {
        .login-heading {
            padding: 8px 0 16px 0;
        }

        .login-heading .shield {
            font-size: 38px;
        }

        [data-testid="stMetric"] {
            padding: 12px;
        }
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ============================================================
# BARRE LATÉRALE
# ============================================================

with st.sidebar:
    st.markdown(
        '<div class="brand">Prompt<span>Shield</span></div>',
        unsafe_allow_html=True,
    )

    st.markdown(
        '<div class="subtitle">ZERO TRUST AI SECURITY</div>',
        unsafe_allow_html=True,
    )

    st.divider()

    st.markdown("### BanqueAtlas")
    st.caption("Environnement de démonstration")

    st.divider()

    st.markdown(
        """
        <div class="sidebar-status">
            <strong>🛡️ Protection active</strong><br>
            Contrôle Zero Trust activé<br>
            <span style="color:#D0CBE8;">
                Accès soumis aux politiques de sécurité.
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.session_state.get("authenticated", False):
        st.divider()
        st.markdown("**Session actuelle**")
        current_session = st.session_state.get("user_session")

        if current_session:
            st.caption(f"Utilisateur : {current_session.user_id}")
            st.caption(f"Rôle : {current_session.role}")

        if st.button("Se déconnecter", use_container_width=True):
            logout()
            st.rerun()


# ============================================================
# PAGE DE CONNEXION
# ============================================================

if not st.session_state.get("authenticated", False):

    left, center, right = st.columns([1, 1.35, 1])

    with center:
        st.write("")
        st.write("")

        st.markdown(
            """
            <div class="login-heading">
                <div class="shield">🛡️</div>
                <div class="title">Bienvenue sur BanqueAtlas</div>
                <div class="description">
                    Accédez à votre espace sécurisé PromptShield
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        with st.container(border=True):
            if st.session_state.pop("password_reset_complete", False):
                st.success("Mot de passe modifié. Connectez-vous avec le nouveau mot de passe.")

            if st.session_state.get("show_password_reset", False):
                st.markdown("### Mot de passe oublié ?")
                st.caption(
                    "Saisissez votre identifiant, un code de récupération inutilisé, "
                    "puis un nouveau mot de passe."
                )
                with st.form("password_reset_form", clear_on_submit=False):
                    reset_username = st.text_input("Nom d'utilisateur", max_chars=128)
                    recovery_code = st.text_input("Code de récupération", max_chars=64)
                    new_password = st.text_input(
                        "Nouveau mot de passe", type="password", max_chars=1024
                    )
                    confirm_password = st.text_input(
                        "Confirmer le nouveau mot de passe",
                        type="password",
                        max_chars=1024,
                    )
                    reset_submitted = st.form_submit_button(
                        "Réinitialiser le mot de passe",
                        use_container_width=True,
                    )

                if reset_submitted:
                    try:
                        with get_connection() as conn:
                            reset_ok = reset_password(
                                conn,
                                reset_username,
                                recovery_code,
                                new_password,
                                confirm_password,
                            )
                        if reset_ok:
                            st.session_state["show_password_reset"] = False
                            st.session_state["password_reset_complete"] = True
                            st.rerun()
                        else:
                            st.error(
                                "Identifiant ou code invalide, déjà utilisé, ou trop "
                                "de tentatives. Vérifiez vos informations et réessayez plus tard."
                            )
                    except RecoveryError as error:
                        st.error(str(error))

                if st.button("Retour à la connexion", key="return_to_login"):
                    st.session_state["show_password_reset"] = False
                    st.rerun()
            else:
                st.markdown("### Connexion")
                st.caption("Saisissez votre identifiant et votre mot de passe.")

                with st.form("login_form", clear_on_submit=True):
                    username = st.text_input(
                        "Nom d'utilisateur",
                        key="login_username",
                        max_chars=128,
                    )
                    password = st.text_input(
                        "Mot de passe",
                        type="password",
                        key="login_password",
                        max_chars=1024,
                    )
                    submitted = st.form_submit_button(
                        "Se connecter",
                        use_container_width=True,
                    )

                if submitted:
                    try:
                        token, session = login(username, password)
                        st.session_state["jwt_token"] = token
                        st.session_state["user_session"] = session
                        st.session_state["authenticated"] = True
                        st.rerun()
                    except AuthError as error:
                        st.error(str(error))
                    except Exception:
                        st.error("Connexion impossible. Vérifiez la base de démonstration.")

                if st.button("Mot de passe oublié ?", key="open_password_reset"):
                    st.session_state["show_password_reset"] = True
                    st.rerun()

        st.write("")

        st.markdown(
            """
            <div class="security-note">
                <strong>Comptes de démonstration</strong><br>
                Le mot de passe est vérifié côté serveur; le rôle vient de la base.
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
            <div class="footer">
                PromptShield-ZT · BanqueAtlas · Projet académique
            </div>
            """,
            unsafe_allow_html=True,
        )


# ============================================================
# ESPACE CONNECTÉ
# ============================================================

else:
    from ui.dashboard import show_dashboard

    session = require_authentication()

    with st.sidebar:
        st.divider()
        st.markdown("### Navigation")
        if "main_navigation" not in st.session_state:
            st.session_state["main_navigation"] = "Tableau de bord"

        pages = [
            "Tableau de bord",
            "Assistant IA",
            "Sécurité du compte",
            "Journal d'audit",
        ]
        if session.role == "administrateur":
            pages.insert(2, "Approbations")
        if st.session_state["main_navigation"] not in pages:
            st.session_state["main_navigation"] = "Tableau de bord"
        for nav_page in pages:
            if nav_page == "Approbations" and session.role == "administrateur":
                nav_col, badge_col = st.columns([5, 1])
                with nav_col:
                    if st.button(
                        nav_page,
                        key="nav_approvals",
                        type=(
                            "primary"
                            if st.session_state["main_navigation"] == nav_page
                            else "secondary"
                        ),
                        use_container_width=True,
                    ):
                        st.session_state["main_navigation"] = nav_page
                        st.rerun()
                with badge_col:
                    render_approval_badge(session.user_id)
            else:
                if st.button(
                    nav_page,
                    key=f"nav_{nav_page}",
                    type=(
                        "primary"
                        if st.session_state["main_navigation"] == nav_page
                        else "secondary"
                    ),
                    use_container_width=True,
                ):
                    st.session_state["main_navigation"] = nav_page
                    st.rerun()

        page = st.session_state["main_navigation"]

    if page != "Sécurité du compte":
        st.session_state.pop("recovery_codes_once", None)
        st.session_state.pop("recovery_codes_saved", None)

    if page == "Tableau de bord":
        show_dashboard(session)

    elif page == "Assistant IA":
        from ui.assistant import show_assistant
        show_assistant(session)

    elif page == "Sécurité du compte":
        from ui.security import show_account_security
        show_account_security(session)

    elif page == "Approbations":
        from ui.approvals import show_approvals
        show_approvals(session)

    elif page == "Journal d'audit":
        from ui.audit import show_audit
        show_audit(session)
