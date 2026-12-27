"""Point d'entrée principal de PromptShield-ZT."""

import os

import streamlit as st

from common.database import get_connection
from common.recovery import RecoveryError, reset_password
from proxy.approvals import count_pending_approvals
from ui.auth import login, logout, require_authentication
from proxy.identity import AuthError
from ui.components import display_name, esc, icon, initials, inject_css, render, role_label, task_label


@st.fragment(run_every="10s")
def render_approval_badge(user_id: str) -> None:
    """Rafraîchit uniquement le badge admin, sans recharger toute l'application."""
    with get_connection() as conn:
        count = count_pending_approvals(conn, user_id)
    css = "ps-nav-count" if count else "ps-nav-count ps-nav-count-zero"
    render(f'<div class="{css}">{count}</div>')


AUTHENTICATED = st.session_state.get("authenticated", False)

# ============================================================
# CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="PromptShield-ZT | BanqueAtlas",
    page_icon=":material/shield_lock:",
    layout="wide",
    initial_sidebar_state="expanded" if AUTHENTICATED else "collapsed",
)


# ============================================================
# DESIGN SYSTEM
# ============================================================

render(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

    :root {
        --ink: #0F172A; --ink-2: #334155; --muted: #64748B; --line: #E2E8F0;
        --bg: #F4F6FB; --surface: #FFFFFF;
        --brand: #4F46E5; --brand-dark: #4338CA; --brand-soft: #EEF2FF;
        --side-1: #0B1020; --side-2: #141B38; --side-text: #CBD5E1; --side-muted: #8B95B0;
    }
    html, body, [class*="css"], .stApp, button, input, textarea, select {
        font-family: 'Inter', 'Segoe UI', Arial, sans-serif;
    }
    .stApp, [data-testid="stAppViewContainer"] { background: var(--bg); color: var(--ink); }
    [data-testid="stHeader"] { background: transparent; }
    .stAppDeployButton, [data-testid="stAppDeployButton"], #MainMenu { display: none !important; }
    [data-testid="stMainBlockContainer"], .block-container { padding-top: 2.2rem; max-width: 1180px; }

    .stApp h1, .stApp h2, .stApp h3 { color: var(--ink); letter-spacing: -.4px; }
    .stApp p, .stApp li, .stApp label { color: var(--ink-2); }
    .stApp [data-testid="stCaptionContainer"], .stApp small { color: var(--muted) !important; }

    /* ---------- barre latérale ---------- */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, var(--side-1) 0%, var(--side-2) 100%);
        border-right: 1px solid #1E2748;
    }
    section[data-testid="stSidebar"] > div { background: transparent; }
    section[data-testid="stSidebar"] p, section[data-testid="stSidebar"] span,
    section[data-testid="stSidebar"] label { color: var(--side-text) !important; }
    section[data-testid="stSidebar"] hr { border-color: #26305A; margin: 14px 0; }
    section[data-testid="stSidebar"] .stButton > button {
        justify-content: flex-start; background: transparent; border: 1px solid transparent;
        color: var(--side-text) !important; border-radius: 10px; min-height: 42px;
        font-weight: 550; padding-left: 12px; box-shadow: none;
    }
    section[data-testid="stSidebar"] .stButton > button p { color: var(--side-text) !important; }
    section[data-testid="stSidebar"] .stButton > button:hover {
        background: rgba(255,255,255,.06); border-color: rgba(255,255,255,.06);
    }
    section[data-testid="stSidebar"] .stButton > button[kind="primary"],
    section[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] {
        background: rgba(99,102,241,.22) !important; border-color: rgba(129,140,248,.45) !important;
    }
    section[data-testid="stSidebar"] .stButton > button[kind="primary"] p,
    section[data-testid="stSidebar"] [data-testid="stBaseButton-primary"] p { color: #FFFFFF !important; font-weight: 700; }
    section[data-testid="stSidebar"] .stButton > button > div,
    section[data-testid="stSidebar"] .stButton > button [data-testid="stMarkdownContainer"] {
        justify-content: flex-start !important; text-align: left; width: 100%;
    }
    section[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap: 0.35rem; }
    section[data-testid="stSidebar"] [data-testid="stHorizontalBlock"] { align-items: flex-start; }
    .ps-brand { display: flex; align-items: center; gap: 11px; padding: 4px 2px 2px; }
    .ps-logo { width: 38px; height: 38px; border-radius: 11px; display: flex; align-items: center;
        justify-content: center; color: #fff; background: linear-gradient(135deg, #6366F1, #8B5CF6);
        box-shadow: 0 6px 18px rgba(99,102,241,.35); flex: none; }
    .ps-brand-name { font-size: 18px; font-weight: 800; color: #FFFFFF; letter-spacing: -.4px; line-height: 1.1; }
    .ps-brand-name span { color: #A5B4FC; }
    .ps-brand-sub { font-size: 9.5px; font-weight: 700; letter-spacing: 1.8px; color: var(--side-muted); margin-top: 3px; }
    .ps-side-user { display: flex; align-items: center; gap: 11px; background: rgba(255,255,255,.05);
        border: 1px solid rgba(255,255,255,.08); border-radius: 12px; padding: 11px 12px; }
    .ps-side-avatar { width: 36px; height: 36px; border-radius: 10px; flex: none; display: flex; align-items: center;
        justify-content: center; font-weight: 800; font-size: 13px; color: #fff;
        background: linear-gradient(135deg, #4F46E5, #7C3AED); }
    .ps-side-name { color: #FFFFFF; font-weight: 700; font-size: 13.5px; line-height: 1.25; }
    .ps-side-meta { color: var(--side-muted); font-size: 11.5px; margin-top: 2px; }
    .ps-side-label { font-size: 10.5px; font-weight: 700; letter-spacing: 1.5px; color: var(--side-muted);
        margin: 18px 0 4px 4px; }
    [data-testid="stChatMessageAvatarCustom"], [data-testid^="stChatMessageAvatar"] {
        border-radius: 10px !important; }
    .ps-side-status { display: flex; align-items: center; gap: 8px; font-size: 12px; color: #A7F3D0;
        background: rgba(16,185,129,.10); border: 1px solid rgba(16,185,129,.25); border-radius: 10px; padding: 9px 11px; }
    .ps-nav-count { background: #EF4444; color: #fff; font-weight: 800; border-radius: 999px; min-width: 24px;
        height: 24px; display: flex; align-items: center; justify-content: center; font-size: 12px;
        margin-top: 9px; padding: 0 6px; }
    .ps-nav-count-zero { background: #26305A; color: var(--side-muted); }

    /* ---------- boutons et champs (zone principale) ---------- */
    [data-testid="stMain"] .stButton > button, [data-testid="stFormSubmitButton"] > button,
    [data-testid="stDownloadButton"] > button {
        border-radius: 10px; min-height: 42px; font-weight: 650; border: 1px solid var(--line);
        background: #FFFFFF; color: var(--ink) !important; box-shadow: 0 1px 2px rgba(15,23,42,.05);
    }
    [data-testid="stMain"] .stButton > button:hover { border-color: #C7D2FE; color: var(--brand) !important; }
    [data-testid="stFormSubmitButton"] > button, [data-testid="stMain"] .stButton > button[kind="primary"],
    [data-testid="stMain"] [data-testid="stBaseButton-primary"] {
        background: var(--brand) !important; border-color: var(--brand) !important; color: #FFFFFF !important;
    }
    [data-testid="stFormSubmitButton"] > button p { color: #FFFFFF !important; }
    [data-testid="stFormSubmitButton"] > button:hover { background: var(--brand-dark) !important; }
    .stTextInput label, .stSelectbox label, .stTextArea label { color: var(--ink) !important; font-weight: 600; }
    .stTextInput input, .stTextArea textarea {
        background: #FFFFFF !important; color: var(--ink) !important; border-radius: 10px;
        border: 1px solid #CBD5E1 !important; caret-color: var(--brand);
    }
    .stTextInput input:focus, .stTextArea textarea:focus {
        border-color: var(--brand) !important; box-shadow: 0 0 0 3px rgba(79,70,229,.15) !important;
    }
    [data-baseweb="select"] > div { background: #FFFFFF !important; border-color: #CBD5E1 !important; border-radius: 10px; }
    [data-baseweb="select"] span, [data-baseweb="select"] div { color: var(--ink); }
    [data-baseweb="popover"], [data-baseweb="menu"], [role="option"] { background: #FFFFFF !important; color: var(--ink) !important; }
    [role="option"]:hover { background: var(--brand-soft) !important; }

    [data-testid="stForm"] { border: none !important; padding: 0 !important; }
    [data-testid="stMain"] [data-testid="stBaseButton-tertiary"], [data-testid="stMain"] .stButton > button[kind="tertiary"] {
        background: transparent !important; border: none !important; box-shadow: none !important;
        color: var(--brand) !important; min-height: 30px; padding: 0; font-weight: 600;
    }
    [data-testid="stMain"] [data-testid="stBaseButton-tertiary"] p { color: var(--brand) !important; }
    [data-testid="stMain"] [data-testid="stBaseButton-tertiary"]:hover p { text-decoration: underline; }

    /* ---------- cartes, alertes, chat ---------- */
    [data-testid="stVerticalBlockBorderWrapper"] { background: var(--surface); border-color: var(--line) !important;
        border-radius: 16px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }
    [data-testid="stAlert"] { border-radius: 12px; }
    [data-testid="stMetric"] { background: #FFFFFF; border: 1px solid var(--line); padding: 16px; border-radius: 14px; }
    [data-testid="stExpander"] details { background: #FFFFFF; border: 1px solid var(--line); border-radius: 12px; }
    [data-testid="stExpander"] summary p { font-weight: 600; color: var(--ink-2); font-size: 13px; }
    [data-testid="stChatMessage"] { background: #FFFFFF; border: 1px solid var(--line); border-radius: 14px;
        padding: 14px 16px; margin-bottom: 10px; box-shadow: 0 1px 2px rgba(15,23,42,.03); }
    [data-testid="stChatInput"] textarea { color: var(--ink) !important; }
    [data-testid="stChatInput"] > div { border-radius: 14px !important; border-color: #CBD5E1 !important; background: #fff; }
    [data-testid="stDataFrame"] { border: 1px solid var(--line); border-radius: 12px; overflow: hidden; }

    /* ---------- page de connexion ---------- */
    .ps-hero { position: relative; overflow: hidden; border-radius: 24px; padding: 44px 44px 36px;
        min-height: 640px; display: flex; flex-direction: column; color: #E2E8F0;
        background: radial-gradient(120% 90% at 0% 0%, #312E81 0%, #1E1B4B 38%, #0B1020 100%); }
    .ps-hero::after { content: ""; position: absolute; right: -120px; bottom: -120px; width: 380px; height: 380px;
        border-radius: 50%; background: radial-gradient(circle, rgba(139,92,246,.35), transparent 65%); }
    .ps-hero-brand { display: flex; align-items: center; gap: 12px; font-weight: 800; font-size: 19px; color: #fff; }
    .ps-hero-brand span { color: #A5B4FC; }
    .ps-hero h2 { color: #FFFFFF !important; font-size: 34px !important; line-height: 1.18 !important;
        font-weight: 800 !important; letter-spacing: -1px; margin: 48px 0 12px !important; padding: 0 !important; }
    .ps-hero-lead { color: #C7D2FE; font-size: 15.5px; line-height: 1.6; max-width: 460px; }
    .ps-hero-quote { margin-top: 18px; display: inline-flex; align-items: center; gap: 8px; font-weight: 700;
        color: #FFFFFF; background: rgba(255,255,255,.08); border: 1px solid rgba(255,255,255,.14);
        border-radius: 999px; padding: 7px 14px; font-size: 13.5px; width: fit-content; }
    .ps-feature { display: flex; gap: 13px; margin-top: 18px; position: relative; z-index: 1; }
    .ps-feature-icon { width: 36px; height: 36px; border-radius: 10px; flex: none; display: flex; align-items: center;
        justify-content: center; background: rgba(165,180,252,.14); color: #C7D2FE; border: 1px solid rgba(165,180,252,.25); }
    .ps-feature strong { color: #FFFFFF; font-size: 14.5px; display: block; }
    .ps-feature div div { color: #A5B4FC; font-size: 13px; line-height: 1.5; }
    .ps-hero-foot { margin-top: auto; padding-top: 28px; font-size: 12px; color: #8B95B0; position: relative; z-index: 1; }
    .ps-login-head { margin: 64px 0 18px; }
    .ps-login-head h3 { font-size: 26px !important; font-weight: 800 !important; color: var(--ink) !important;
        margin: 0 !important; padding: 0 !important; letter-spacing: -.6px; }
    .ps-login-head p { color: var(--muted) !important; font-size: 14.5px; margin-top: 6px; }
    .ps-demo { background: #FFFFFF; border: 1px solid var(--line); border-radius: 14px; padding: 14px 16px;
        font-size: 13px; color: var(--ink-2); margin-top: 14px; }
    .ps-demo-title { display: flex; align-items: center; gap: 7px; font-weight: 700; color: var(--ink); margin-bottom: 8px; }
    .ps-demo-row { display: flex; justify-content: space-between; padding: 5px 0; border-top: 1px solid #F1F5F9; }
    .ps-demo-row:first-of-type { border-top: none; }
    .ps-demo-row code { background: #F1F5F9; color: #3730A3; border-radius: 6px; padding: 1px 7px; font-size: 12.5px; }
    .ps-demo-row span { color: var(--muted); }

    @media (max-width: 900px) {
        .ps-hero { min-height: auto; padding: 30px; }
        .ps-hero h2 { font-size: 26px !important; margin-top: 26px !important; }
        .ps-login-head { margin-top: 24px; }
    }
    </style>
    """
)
inject_css()

if not AUTHENTICATED:
    # Page de connexion plein écran : pas de barre latérale.
    render(
        "<style>section[data-testid='stSidebar'],[data-testid='stSidebarCollapsedControl'],"
        "[data-testid='collapsedControl']{display:none !important}</style>"
    )


# ============================================================
# PAGE DE CONNEXION
# ============================================================

if not AUTHENTICATED:

    hero_col, form_col = st.columns([1.15, 1], gap="large")

    with hero_col:
        render(
            '<div class="ps-hero">'
            f'<div class="ps-hero-brand"><div class="ps-logo">{icon("shield-check", 20)}</div>'
            '<div>Prompt<span>Shield</span>-ZT</div></div>'
            "<h2>Sécurité Zero Trust pour les assistants IA bancaires</h2>"
            '<div class="ps-hero-lead">Chaque action proposée par le modèle de langage est '
            "vérifiée par un proxy indépendant avant d'être exécutée.</div>"
            f'<div class="ps-hero-quote">{icon("key", 15)}Le LLM propose, le proxy décide.</div>'
            f'<div class="ps-feature"><div class="ps-feature-icon">{icon("globe", 18)}</div>'
            "<div><strong>Détection multilingue</strong><div>Français, anglais, arabe, darija, "
            "arabizi et mélanges.</div></div></div>"
            f'<div class="ps-feature"><div class="ps-feature-icon">{icon("lock", 18)}</div>'
            "<div><strong>Contrôle d'accès rôle × tâche</strong><div>Le modèle ne peut jamais "
            "dépasser les droits de l'utilisateur.</div></div></div>"
            f'<div class="ps-feature"><div class="ps-feature-icon">{icon("shield", 18)}</div>'
            "<div><strong>Provenance et validation humaine</strong><div>Les actions sensibles "
            "issues d'un contenu externe sont suspendues.</div></div></div>"
            '<div class="ps-hero-foot">BanqueAtlas est une banque fictive · '
            "données entièrement synthétiques · projet académique</div>"
            "</div>"
        )

    with form_col:
        reset_mode = st.session_state.get("show_password_reset", False)
        title = "Réinitialiser le mot de passe" if reset_mode else "Connexion"
        lead = ("Utilisez un code de récupération inutilisé." if reset_mode
                else "Accédez à votre espace sécurisé BanqueAtlas.")
        render(f'<div class="ps-login-head"><h3>{title}</h3><p>{lead}</p></div>')

        with st.container(border=True):
            if st.session_state.pop("password_reset_complete", False):
                st.success("Mot de passe modifié. Connectez-vous avec le nouveau mot de passe.")

            if st.session_state.get("show_password_reset", False):
                st.markdown("#### Mot de passe oublié")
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
                        width="stretch",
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

                if st.button("Retour à la connexion", key="return_to_login", type="tertiary"):
                    st.session_state["show_password_reset"] = False
                    st.rerun()
            else:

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
                        width="stretch",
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

                if st.button("Mot de passe oublié ?", key="open_password_reset", type="tertiary"):
                    st.session_state["show_password_reset"] = True
                    st.rerun()


        # Les identifiants de démonstration ne sont affichés qu'en mode démo explicite :
        # les montrer en permanence faciliterait l'énumération des comptes.
        if os.environ.get("PROMPTSHIELD_DEMO") == "1":
            render(
                '<div class="ps-demo">'
                f'<div class="ps-demo-title">{icon("user", 15)}Comptes de démonstration</div>'
                '<div class="ps-demo-row"><code>nadia.elamrani</code><span>Conseillère</span></div>'
                '<div class="ps-demo-row"><code>amine.berrada</code><span>Client</span></div>'
                '<div class="ps-demo-row"><code>admin.ouazzani</code><span>Administrateur</span></div>'
                "</div>"
            )


# ============================================================
# ESPACE CONNECTÉ
# ============================================================

else:
    from ui.dashboard import show_dashboard

    session = require_authentication()

    with get_connection() as conn:
        current_name = display_name(conn, session.user_id)

    with st.sidebar:
        render(
            '<div class="ps-brand">'
            f'<div class="ps-logo">{icon("shield-check", 20)}</div>'
            '<div><div class="ps-brand-name">Prompt<span>Shield</span></div>'
            '<div class="ps-brand-sub">ZERO TRUST AI SECURITY</div></div></div>'
        )
        st.divider()
        render(
            '<div class="ps-side-user">'
            f'<div class="ps-side-avatar">{esc(initials(current_name))}</div>'
            f'<div><div class="ps-side-name">{esc(current_name)}</div>'
            f'<div class="ps-side-meta">{esc(role_label(session.role))} · '
            f'{esc(task_label(session.task))}</div></div></div>'
        )
        st.write("")
        render('<div class="ps-side-label">NAVIGATION</div>')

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
        nav_icons = {
            "Tableau de bord": ":material/space_dashboard:",
            "Assistant IA": ":material/forum:",
            "Approbations": ":material/fact_check:",
            "Sécurité du compte": ":material/key:",
            "Journal d'audit": ":material/receipt_long:",
        }
        if st.session_state["main_navigation"] not in pages:
            st.session_state["main_navigation"] = "Tableau de bord"
        for nav_page in pages:
            button_type = (
                "primary" if st.session_state["main_navigation"] == nav_page else "secondary"
            )
            if nav_page == "Approbations":
                nav_col, badge_col = st.columns([5, 1])
                with nav_col:
                    clicked = st.button(nav_page, key="nav_approvals", type=button_type,
                                        icon=nav_icons[nav_page], width="stretch")
                with badge_col:
                    render_approval_badge(session.user_id)
            else:
                clicked = st.button(nav_page, key=f"nav_{nav_page}", type=button_type,
                                    icon=nav_icons[nav_page], width="stretch")
            if clicked:
                st.session_state["main_navigation"] = nav_page
                st.rerun()

        st.divider()
        render(f'<div class="ps-side-status">{icon("shield-check", 15)}'
               "Contrôle Zero Trust actif</div>")
        st.write("")
        if st.button("Se déconnecter", key="logout", icon=":material/logout:", width="stretch"):
            logout()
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
