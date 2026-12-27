"""Assistant IA PromptShield-ZT avec contrôle d'accès Zero Trust."""

import logging

import streamlit as st

from common.database import get_connection
from proxy.agent import run_agent
from proxy.approvals import latest_requester_approval, requester_approval_status
from proxy.identity import AuthError, carry_over_state
from proxy.llm_router import current_mode
from proxy.policy import load_policy as load_agent_policy
from ui.auth import get_allowed_tasks, load_policy as load_auth_policy, switch_task
from ui.components import (
    TASK_LABELS, banner_html, chain_html, client_card_html, control_chain, decision_header_html,
    email_card_html, esc, filter_block_html, page_header, render, task_label,
)

FILTER_BLOCK_PREFIX = "Instruction de contournement détectée"
AVATARS = {"user": ":material/person:", "assistant": ":material/shield:"}


def _render_approval_update(item: dict, user_id: str) -> None:
    approval_id = item.get("approval_id")
    if item.get("decision") != "PENDING" or not isinstance(approval_id, int):
        return

    with get_connection() as conn:
        approval = requester_approval_status(conn, approval_id, user_id)
    if not approval:
        return

    status = approval["status"]
    if status == "PENDING":
        st.caption(f"Demande #{approval_id} en attente de validation par un administrateur.")
    elif status == "APPROVED":
        st.success(f"Demande #{approval_id} approuvée et exécutée.")
    elif status == "REJECTED":
        st.warning(f"Demande #{approval_id} refusée par l'administrateur ; aucune action exécutée.")
    elif status == "BLOCKED":
        st.error(f"Demande #{approval_id} bloquée lors de la nouvelle vérification Zero Trust.")


def _render_result(item: dict) -> None:
    """Résultat lisible : fiche client, e-mail, ou résumé de l'envoi (jamais de JSON brut)."""
    result = item.get("result")
    tool = item.get("tool")
    if not isinstance(result, dict) or result.get("error"):
        if isinstance(result, dict) and result.get("error"):
            st.caption(f"Échec de l'action : {result['error']}")
        return
    if tool == "consulter_client":
        render(client_card_html(result))
    elif tool == "lire_email":
        render(email_card_html(result, item.get("alerte_contenu")))
    else:
        with st.expander("Résultat de l'action"):
            st.json(result)


def _render_console(filter_blocked: bool, tool_results: list) -> None:
    """Console de sécurité : chaîne de contrôle, jamais le raisonnement du modèle."""
    with st.expander("Console de sécurité", icon=":material/shield:"):
        items = tool_results or [None]
        for item in items:
            render(chain_html(control_chain(filter_blocked, item)))
            if item:
                st.caption(f"Règle : `{item.get('rule') or '—'}` · Motif technique : "
                           f"{item.get('reason') or '—'}")


def _render_tool_results(tool_results: list, user_id: str, task: str) -> None:
    for item in tool_results:
        render(decision_header_html(item, task))
        _render_result(item)
        _render_approval_update(item, user_id)


def _render_assistant_message(message: dict, user_id: str) -> None:
    tool_results = message.get("tool_results", [])
    task = message.get("task", "")
    filter_blocked = message.get("filter_blocked", False)
    if filter_blocked:
        render(filter_block_html())
    elif tool_results:
        _render_tool_results(tool_results, user_id, task)
    else:
        st.markdown(esc(message["content"]))
    if message.get("error"):
        st.warning(message["error"])
    _render_console(filter_blocked, tool_results)


@st.fragment(run_every="10s")
def _render_conversation(history_key: str, user_id: str) -> None:
    history = st.session_state[history_key]
    linked_approval_ids = {
        item.get("approval_id")
        for message in history
        for item in message.get("tool_results", [])
        if isinstance(item.get("approval_id"), int)
    }
    for message in history:
        with st.chat_message(message["role"], avatar=AVATARS.get(message["role"])):
            if message["role"] == "assistant" and "filter_blocked" in message:
                _render_assistant_message(message, user_id)
            else:
                st.markdown(esc(message["content"]))

    # Statut le plus récent d'une demande non liée à ce fil (anciennes conversations).
    with get_connection() as conn:
        latest = latest_requester_approval(conn, user_id)
    if latest and latest["approval_id"] not in linked_approval_ids:
        approval_id = latest["approval_id"]
        status = latest["status"]
        with st.chat_message("assistant", avatar=AVATARS["assistant"]):
            if status == "APPROVED":
                st.success(f"Mise à jour : votre demande #{approval_id} a été approuvée et exécutée.")
            elif status == "REJECTED":
                st.warning(f"Mise à jour : votre demande #{approval_id} a été refusée ; "
                           "aucune action n'a été exécutée.")
            elif status == "BLOCKED":
                st.error(f"Mise à jour : votre demande #{approval_id} a été bloquée ; "
                         "aucune action n'a été exécutée.")
            elif status == "PENDING":
                st.caption(f"Mise à jour : votre demande #{approval_id} attend "
                           "la validation d'un administrateur.")


def show_assistant(session):
    page_header("Assistant IA",
                "Chaque action proposée par l'assistant est vérifiée par le moteur Zero Trust.",
                eyebrow="Assistant BanqueAtlas")

    llm_mode = current_mode()
    if llm_mode == "replay":
        render(banner_html("<strong>Mode démonstration.</strong> Les propositions du LLM sont "
                           "rejouées depuis un enregistrement ; le filtre, le contrôle d'accès "
                           "et la validation humaine s'exécutent réellement.", "warn", "play"))
    elif llm_mode == "record":
        render(banner_html("<strong>Mode enregistrement.</strong> Les propositions du LLM sont "
                           "sauvegardées pour le rejeu.", "info", "activity"))

    allowed_tasks = get_allowed_tasks(session.role, load_auth_policy())
    task_options = list(allowed_tasks)
    current_task_key = "assistant_task_selector"
    if st.session_state.get(current_task_key) not in task_options:
        st.session_state[current_task_key] = session.task

    task_col, switch_col, clear_col = st.columns([3, 1.1, 1.1], vertical_alignment="bottom")
    with task_col:
        selected_task = st.selectbox(
            "Tâche de l'assistant",
            task_options,
            format_func=lambda task: TASK_LABELS.get(task, task_label(task)),
            key=current_task_key,
        )
    with switch_col:
        if st.button("Changer la tâche", key="switch_assistant_task", width="stretch",
                     disabled=selected_task == session.task):
            try:
                token, new_session = switch_task(session.user_id, selected_task)
                # Changer de tâche ne doit pas effacer la provenance ni les quotas.
                new_session = carry_over_state(session, new_session)
                st.session_state["jwt_token"] = token
                st.session_state["user_session"] = new_session
                st.rerun()
            except AuthError as exc:
                st.error(str(exc))

    history_key = f"assistant_history_{session.session_id}"
    if history_key not in st.session_state:
        st.session_state[history_key] = []

    with clear_col:
        if st.button("Effacer", key="clear_assistant", width="stretch"):
            st.session_state[history_key] = []
            st.rerun()

    allowed_tools = ", ".join(allowed_tasks.get(session.task, []))
    render(banner_html(f"Tâche active : <strong>{esc(task_label(session.task))}</strong> · "
                       f"outils permis : {esc(allowed_tools or '—')}", "info", "lock"))

    _render_conversation(history_key, session.user_id)

    prompt = st.chat_input("Écrivez votre demande à l'assistant...")

    if prompt:
        st.session_state[history_key].append({"role": "user", "content": prompt})

        with st.chat_message("user", avatar=AVATARS["user"]):
            st.markdown(esc(prompt))

        with st.chat_message("assistant", avatar=AVATARS["assistant"]):
            with st.spinner("L'assistant analyse votre demande..."):
                try:
                    policy = load_agent_policy()
                    with get_connection() as conn:
                        response = run_agent(session=session, user_message=prompt,
                                             conn=conn, policy=policy)

                    content = response.get("content") or "L'assistant n'a retourné aucun contenu."
                    message = {
                        "role": "assistant",
                        "content": content,
                        "tool_results": response.get("tool_results", []),
                        "error": response.get("error"),
                        "task": session.task,
                        "filter_blocked": content.startswith(FILTER_BLOCK_PREFIX),
                    }
                    _render_assistant_message(message, session.user_id)
                    st.session_state[history_key].append(message)

                except Exception:
                    logging.exception("Échec du traitement d'une demande assistant")
                    error_message = (
                        "Une erreur est survenue pendant le traitement. "
                        "Les détails techniques sont enregistrés dans la console du serveur."
                    )
                    st.error(error_message)
                    st.session_state[history_key].append({"role": "assistant",
                                                          "content": error_message})
