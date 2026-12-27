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
        st.info(
            f"Mise à jour de l’assistant — demande #{approval_id} toujours en attente "
            f"({approval['pending_rule']})."
        )
    elif status == "APPROVED":
        st.success(
            f"Mise à jour de l’assistant — demande #{approval_id} approuvée et traitée."
        )
    elif status == "REJECTED":
        st.warning(
            f"Mise à jour de l’assistant — demande #{approval_id} refusée ; "
            "aucune action n’a été exécutée."
        )
    elif status == "BLOCKED":
        st.error(
            f"Mise à jour de l’assistant — demande #{approval_id} bloquée "
            "par le contrôle Zero Trust ; aucune action n’a été exécutée."
        )


def _render_tool_results(tool_results: list, user_id: str) -> None:
    for item in tool_results:
        decision = item.get("decision", "Inconnue")
        tool = item.get("tool", "Outil inconnu")
        rule = item.get("rule") or "Aucune règle précisée"
        reason = item.get("reason") or ""

        with st.expander(f"{tool} — {decision}"):
            st.write(f"**Décision :** {decision}")
            st.write(f"**Règle :** {rule}")
            if reason:
                st.write(f"**Motif :** {reason}")

            result = item.get("result")
            if result is not None:
                st.write("**Résultat de l'outil :**")
                st.json(result)

        _render_approval_update(item, user_id)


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
        with st.chat_message(message["role"]):
            st.markdown(message["content"])
            _render_tool_results(message.get("tool_results", []), user_id)

    # Les conversations déjà ouvertes avant l’ajout des identifiants peuvent avoir
    # un ancien résultat PENDING sans lien vers sa demande. Afficher quand même le
    # statut le plus récent comme une réponse de l’assistant dans le fil.
    with get_connection() as conn:
        latest = latest_requester_approval(conn, user_id)
    if latest and latest["approval_id"] not in linked_approval_ids:
        approval_id = latest["approval_id"]
        status = latest["status"]
        with st.chat_message("assistant"):
            if status == "APPROVED":
                st.success(
                    f"Mise à jour — votre demande #{approval_id} a été approuvée "
                    "et traitée."
                )
            elif status == "REJECTED":
                st.warning(
                    f"Mise à jour — votre demande #{approval_id} a été refusée ; "
                    "aucune action n’a été exécutée."
                )
            elif status == "BLOCKED":
                st.error(
                    f"Mise à jour — votre demande #{approval_id} a été bloquée ; "
                    "aucune action n’a été exécutée."
                )
            elif status == "PENDING":
                st.info(
                    f"Mise à jour — votre demande #{approval_id} est en attente "
                    f"({latest['pending_rule']})."
                )


def show_assistant(session):
    st.title("Assistant IA")
    st.caption("Interagissez avec l'assistant BanqueAtlas en toute sécurité.")

    allowed_tasks = get_allowed_tasks(session.role, load_auth_policy())
    task_labels = {
        "consulter_dossier": "Consulter un dossier",
        "resumer_email": "Résumer un e-mail",
        "repondre_client": "Répondre à un client",
        "modifier_dossier": "Modifier des données",
    }
    task_options = list(allowed_tasks)
    current_task_key = "assistant_task_selector"
    if st.session_state.get(current_task_key) not in task_options:
        st.session_state[current_task_key] = session.task

    task_col, switch_col = st.columns([3, 1])
    with task_col:
        selected_task = st.selectbox(
            "Tâche de l’assistant",
            task_options,
            format_func=lambda task: task_labels.get(
                task, task.replace("_", " ").capitalize()
            ),
            key=current_task_key,
        )
    with switch_col:
        st.write("")
        if st.button("Changer la tâche", key="switch_assistant_task"):
            try:
                token, new_session = switch_task(session.user_id, selected_task)
                # Changer de tâche ne doit pas effacer la provenance ni les quotas.
                new_session = carry_over_state(session, new_session)
                st.session_state["jwt_token"] = token
                st.session_state["user_session"] = new_session
                # A new session id starts a clean conversation under the new task.
                st.rerun()
            except AuthError as exc:
                st.error(str(exc))

    history_key = f"assistant_history_{session.session_id}"

    if history_key not in st.session_state:
        st.session_state[history_key] = []

    if st.button("Effacer la conversation", key="clear_assistant"):
        st.session_state[history_key] = []
        st.rerun()

    llm_mode = current_mode()
    if llm_mode == "replay":
        st.warning(
            "Mode démonstration : les propositions du LLM sont rejouées depuis un "
            "enregistrement. Le filtre, le contrôle d'accès et la validation humaine "
            "s'exécutent réellement."
        )
    elif llm_mode == "record":
        st.caption("Mode enregistrement : les réponses du LLM sont sauvegardées pour le rejeu.")

    st.info(
        f"Tâche active : **{task_labels.get(session.task, session.task.replace('_', ' ').capitalize())}**. "
        "Chaque action est vérifiée par le moteur Zero Trust."
    )

    _render_conversation(history_key, session.user_id)

    prompt = st.chat_input("Écrivez votre demande à l'assistant...")

    if prompt:
        st.session_state[history_key].append({
            "role": "user",
            "content": prompt,
        })

        with st.chat_message("user"):
            st.markdown(prompt)

        with st.chat_message("assistant"):
            with st.spinner("L'assistant analyse votre demande..."):
                try:
                    policy = load_agent_policy()

                    with get_connection() as conn:
                        response = run_agent(
                            session=session,
                            user_message=prompt,
                            conn=conn,
                            policy=policy,
                        )

                    content = response.get("content") or (
                        "L'assistant n'a retourné aucun contenu."
                    )
                    tool_results = response.get("tool_results", [])
                    error = response.get("error")

                    st.markdown(content)

                    if error:
                        st.warning(error)

                    _render_tool_results(tool_results, session.user_id)

                    st.session_state[history_key].append({
                        "role": "assistant",
                        "content": content,
                        "tool_results": tool_results,
                    })

                except Exception:
                    logging.exception("Échec du traitement d'une demande assistant")
                    error_message = (
                        "Une erreur est survenue pendant le traitement. "
                        "Les détails techniques sont enregistrés dans la console du serveur."
                    )
                    st.error(error_message)

                    st.session_state[history_key].append({
                        "role": "assistant",
                        "content": error_message,
                    })
