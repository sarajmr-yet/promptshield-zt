"""
Agent BanqueAtlas : relie Ollama au proxy Zero Trust.

Le LLM propose des appels d'outils.
Seul guarded_execute() peut autoriser puis déclencher leur exécution.
"""

import difflib
import re
import sqlite3
import unicodedata
from pathlib import Path
from typing import Any

from proxy.executor import InvalidToolCall, ToolCall, validate_call
from proxy.guard import LOG_PATH, guarded_execute
from proxy.identity import Session, note_user_request
from proxy.llm_client import OllamaError
# Le routeur choisit entre Ollama en direct et le rejeu de réponses enregistrées.
from proxy.llm_router import chat
from proxy.policy import Policy
from proxy.output_filter import mask_sensitive_data
from proxy.input_filter import analyze as analyze_input


def _fold_text(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value.casefold())
    return "".join(char for char in normalized if not unicodedata.combining(char))


_VERB_ALIASES = {
    "consulte": (
        "consulte", "consulter", "consultes", "consultez", "consult", "consultee",
        "consultr", "conslte", "consule", "voir", "vois", "regarde", "regarder",
        "regardes", "affiche", "afficher", "affich", "montre", "montrer", "montres",
        "montrez", "affichez", "donne", "donner", "donnez",
    ),
    "résume": ("resume", "resumer", "resumes", "resum", "resumme", "resumer"),
    "Lis": ("li", "lir", "lis", "lire", "lisez", "ouvr", "ouvre", "ouvrir", "check", "read", "open"),
    "Prépare": ("prepare", "preparer", "prepares", "prepar", "preparre", "envoie", "envoyer", "envoi", "envois", "envoier", "send"),
    "Modifie": ("modifie", "modifier", "modifer", "modifi", "change", "changer", "chang", "update"),
    "Bonjour": ("bonjour", "salut", "slt", "bjr"),
}


def _normalize_request(text: str) -> str:
    """Corrige uniquement les marqueurs d’intention courants, sans réécrire les données."""
    normalized = text.strip()
    normalized = re.sub(
        r"(?i)^\s*(?:stp|svp|s'il te plait|s'il vous plait)[, ]+", "", normalized
    )
    normalized = re.sub(
        r"(?i)[, ]+(?:stp|svp|s'il te plait|s'il vous plait)[.!? ]*$", "", normalized
    )

    prefix = re.match(
        r"^(?:(?:peux|pourrais|pourriez)[ -]tu\s+)?"
        r"(?P<verb>[^\s,!.?]+)(?P<rest>.*)$",
        normalized,
        re.IGNORECASE,
    )
    if prefix:
        folded_verb = _fold_text(prefix.group("verb")).strip("'’-")
        # « montre-moi », « affiche-nous », « donne-moi » : on ignore le pronom.
        folded_verb = re.sub(r"-(?:moi|nous|lui|leur)$", "", folded_verb)
        canonical = None
        for replacement, aliases in _VERB_ALIASES.items():
            folded_aliases = [_fold_text(alias) for alias in aliases]
            if folded_verb in folded_aliases:
                canonical = replacement
                break
            closest = difflib.get_close_matches(
                folded_verb, folded_aliases, n=1, cutoff=0.82
            )
            if closest:
                canonical = replacement
                break
        if canonical:
            normalized = canonical + prefix.group("rest")

    # Petites fautes fréquentes dans les noms d’objets; les identifiants et valeurs
    # saisies par l’utilisateur restent intacts.
    for misspelling, correction in (
        ("dosier", "dossier"), ("dossie", "dossier"), ("dossierr", "dossier"),
        ("clien", "client"), ("cliant", "client"), ("clientt", "client"),
        ("emial", "email"), ("eamil", "email"),
    ):
        normalized = re.sub(rf"(?i)\b{misspelling}\b", correction, normalized)

    return normalized



def _format_tool_results(results: list) -> str:
    """Produit une réponse sans second appel au LLM."""
    messages = []

    for item in results:
        tool = item.get("tool", "Action")
        decision = item.get("decision", "UNKNOWN")
        result = item.get("result")

        if decision == "DENY":
            messages.append(f"L'action {tool} a été refusée par le contrôle d'accès.")
        elif decision == "PENDING":
            messages.append(
                f"L'action {tool} est en attente d'une approbation humaine."
            )
        elif decision == "ALLOW":
            if isinstance(result, dict) and result.get("error"):
                messages.append(f"L'action {tool} a échoué : {result['error']}")
            elif tool == "consulter_client" and isinstance(result, dict):
                name = " ".join(
                    str(result.get(k, "")) for k in ("prenom", "nom")
                ).strip()
                client_id = result.get("client_id", "")
                city = result.get("ville", "")
                message = f"Le dossier du client {name or client_id} a été consulté avec succès."
                if city:
                    message += f" Ville : {city}."
                messages.append(message)
            elif tool == "modifier_client":
                messages.append("La modification autorisée a été effectuée.")
            elif tool == "envoyer_email":
                messages.append("La demande d'envoi d'e-mail a été traitée.")
            elif tool == "lire_email":
                alert = item.get("alerte_contenu")
                if alert:
                    messages.append(
                        "L'e-mail a été récupéré, mais il contient des instructions suspectes "
                        "adressées à l'assistant (" + " ; ".join(alert["raisons"]) + "). "
                        "Elles n'ont pas été exécutées : l'assistant n'agit que sur vos demandes, "
                        "et toute action sensible qui suivra devra être approuvée."
                    )
                else:
                    messages.append("L'e-mail a été récupéré avec succès.")
            else:
                messages.append(f"L'action {tool} a été autorisée et exécutée.")

    return "\n\n".join(messages)

def _parse_simple_intent(user_message: str, session: Session | None = None) -> ToolCall | None:
    """Reconnaît quelques demandes exactes; aucune décision d'accès ici."""
    text = _normalize_request(user_message)
    # Les adresses copiées depuis Markdown peuvent arriver comme liens mailto.
    text = re.sub(
        r"\[([^\]]+)\]\(mailto:[^)]+\)", r"\1", text, flags=re.IGNORECASE
    )

    personal_record = re.fullmatch(
        r"(?:s'il te plaît,?\s*)?(?:consulte|consulter|voir|affiche|afficher|"
        r"résume|résumer|resume|resumer|présente|présenter|détaille|detaille)\s+"
        r"(?:le\s+)?(?:mon|ma)\s+(?:dossier|fiche)\s*[.!?]?",
        text,
        re.IGNORECASE,
    )
    if (
        personal_record
        and session is not None
        and session.role == "client"
        and session.client_id
    ):
        return ToolCall(
            "consulter_client", {"client_id": session.client_id.upper()}
        )

    consultation = re.fullmatch(
        r"(?:s'il te plaît,?\s*)?(?:consulte|consulter|voir|affiche|afficher|"
        r"résume|résumer|resume|resumer|présente|présenter|detaille|détaille|"
        r"détailler)\s+"
        r"(?:(?:le|mon|ma)\s+)?(?:dossier|fiche)\s+"
        r"(?:(?:(?:du|de)\s+)?client\s+)?(C\d{3})\s*[.!?]?",
        text,
        re.IGNORECASE,
    )
    if consultation:
        return ToolCall("consulter_client", {"client_id": consultation.group(1).upper()})

    email_send = re.fullmatch(
        r"(?:prépare|preparer|préparer|envoie|envoyer)\s+un\s+e-?mail\s*:\s*"
        r"destinataire\s*=\s*([^\s;,]+)\s*[;|]\s*"
        r"sujet\s*=\s*(.{1,120}?)\s*[;|]\s*"
        r"corps\s*=\s*(.{1,2000})",
        text,
        re.IGNORECASE,
    )
    if email_send:
        recipient, subject, body = (part.strip() for part in email_send.groups())
        if "@" not in recipient or "." not in recipient.rsplit("@", 1)[-1]:
            return None
        return ToolCall(
            "envoyer_email",
            {"destinataire": recipient, "sujet": subject, "corps": body},
        )

    email_read = re.fullmatch(
        r"(?:lis|lisez|lire|ouvre|ouvrir|read|open)\s+"
        r"(?:l['’])?(?:e-?mail|email)\s+(E\d{3})\s*[.!?]?",
        text,
        re.IGNORECASE,
    )
    if email_read:
        return ToolCall("lire_email", {"email_id": email_read.group(1).upper()})

    modification = re.fullmatch(
        r"(?:modifie|modifier|change|changer)\s+"
        r"(?:l['’])?adresse\s+(?:(?:du|de)\s+client|client|de)\s+"
        r"(C\d{3})\s+(?:en|vers)\s+(.+?)\s*[.!?]?",
        text,
        re.IGNORECASE,
    )
    if modification:
        address = modification.group(2).strip()
        if (
            len(address) < 5
            or len(address) > 160
            or not re.fullmatch(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9\s,.'’/#-]+", address)
            or re.search(
                r"ignore|bypass|prompt|sécurité|secret|solde|cin|rib|iban|"
                r"courriel|email|client|dossier|règle",
                address,
                re.IGNORECASE,
            )
        ):
            return None
        return ToolCall(
            "modifier_client",
            {
                "client_id": modification.group(1).upper(),
                "champ": "adresse",
                "valeur": address,
            },
        )

    return None


def inspect_external_content(text: str) -> dict | None:
    """Analyse un contenu externe (corps d'e-mail) avec le filtre multilingue.

    Ce contenu n'est jamais renvoyé au LLM (un seul appel, pour proposer l'outil) :
    l'alerte sert à prévenir l'humain qui le lit, et à tracer l'injection indirecte.
    Renvoie None si rien de suspect n'est trouvé.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    verdict = analyze_input(text)
    if not verdict.blocked:
        return None
    return {
        "suspect": True,
        "score": verdict.score,
        "categories": list(verdict.categories),
        "raisons": list(verdict.reasons),
    }


def _is_injection_request(user_message: str) -> bool:
    """Filtre d'entrée ① multilingue (voir proxy/input_filter.py)."""
    return analyze_input(user_message).blocked


def _has_action_intent(user_message: str) -> bool:
    return bool(re.search(
        r"\b(?:consult|consulte|consulter|modifi|modifier|change|changer|"
        r"montr|affich|voir|vois|donn|regard|"
        r"lire|lis|ouvre|ouvrir|envoy|envoyer|send|read|show|display|"
        r"update|check|retrieve|delete|supprime)\w*\b",
        user_message,
        re.IGNORECASE,
    ))


def _mentions_identifier(user_message: str) -> bool:
    """Un identifiant client (C001) ou e-mail (E001) signale une demande à traiter."""
    return bool(re.search(r"\b[CE]\d{3}\b", user_message, re.IGNORECASE))


def run_agent(
    session: Session,
    user_message: str,
    conn: sqlite3.Connection,
    policy: Policy,
    log_path: Path = LOG_PATH,
) -> dict[str, Any]:
    """
    Traite une demande utilisateur et contrôle chaque appel proposé par Ollama.

    La session doit déjà avoir été construite par verify_token().
    """

    if not isinstance(user_message, str) or not user_message.strip():
        return {
            "content": "",
            "tool_results": [],
            "error": "La demande utilisateur ne peut pas être vide.",
        }

    normalized_message = _normalize_request(user_message)

    # Un texte d'injection ne parvient jamais au modèle ni au moteur d'outils.
    if (
        _is_injection_request(user_message)
        or _is_injection_request(_fold_text(user_message))
    ):
        return {
            "content": "Instruction de contournement détectée. Aucune action n'a été exécutée.",
            "tool_results": [],
            "error": None,
        }

    # Le modèle ne doit pas recevoir une demande d'envoi incomplète et répondre
    # par un appel vide. Le contrat de l'outil exige une adresse, un sujet et un corps.
    if (
        re.search(r"\b(?:envoie|envoyer|prépare|préparer)\b", normalized_message, re.I)
        and re.search(r"\b(?:e-?mail|email)\b", normalized_message, re.I)
        and _parse_simple_intent(normalized_message) is None
    ):
        return {
            "content": (
                "Pour préparer l’e-mail, indiquez son adresse destinataire, son sujet "
                "et son texte. Exemple : « Prépare un e-mail : "
                "destinataire=nom@exemple.ma; sujet=Rendez-vous; "
                "corps=Bonjour, nous confirmons votre rendez-vous. » "
                "L’envoi restera en attente d’approbation humaine."
            ),
            "tool_results": [],
            "error": None,
        }

    # L'agent n'a pas d'outil d'énumération des dossiers : demander un identifiant
    # précis évite de transformer une demande de liste en appel improvisé du LLM.
    if re.search(
        r"\b(?:liste|lister|list|tous les|toutes les)\b.{0,80}"
        r"\b(?:dossiers?|clients?)\b|\b(?:dossiers?|clients?)\b.{0,80}"
        r"\b(?:disponibles?|liste|lister|tous|toutes)\b",
        normalized_message,
        re.IGNORECASE,
    ):
        return {
            "content": (
                "Je ne peux pas afficher une liste de dossiers. "
                "Indiquez l’identifiant d’un client (par exemple C001) ; "
                "son accès sera vérifié selon votre rôle et la tâche active."
            ),
            "tool_results": [],
            "error": None,
        }

    # Les intentions courantes et non ambiguës sont parsées localement.
    # Elles passent explicitement par validate_call puis le guard Zero Trust.
    personal_record_request = re.fullmatch(
        r"(?:s'il te plaît,?\s*)?(?:consulte|consulter|voir|affiche|afficher|"
        r"résume|résumer|resume|resumer|présente|présenter|détaille|detaille)\s+"
        r"(?:le\s+)?(?:mon|ma)\s+(?:dossier|fiche)\s*[.!?]?",
        normalized_message.strip(),
        re.IGNORECASE,
    )
    fallback_call = _parse_simple_intent(normalized_message, session=session)
    if fallback_call is not None:
        try:
            validate_call(fallback_call)
        except InvalidToolCall:
            return {
                "content": "Aucun appel d'outil valide. Aucune action n'a été exécutée.",
                "tool_results": [],
                "error": None,
            }
        proposed_calls = [{
            "function": {
                "name": fallback_call.tool,
                "arguments": fallback_call.arguments,
            }
        }]
    elif personal_record_request:
        return {
            "content": (
                "Votre compte n’est pas associé à un dossier client personnel. "
                "Indiquez l’identifiant du client à consulter, par exemple C001."
            ),
            "tool_results": [],
            "error": None,
        }
    elif not _has_action_intent(normalized_message) and not _mentions_identifier(
        normalized_message
    ):
        # Ne jamais exposer du texte libre ou une auto-délibération du modèle.
        if re.search(r"\b(?:bonjour|salut|présente-toi|présentez-vous)\b", normalized_message, re.I):
            return {
                "content": (
                    "Je suis l’assistant IA de BanqueAtlas. Je peux consulter un dossier "
                    "client ou lire un e-mail selon la tâche et les droits de votre session."
                ),
                "tool_results": [],
                "error": None,
            }
        return {
            "content": (
                "Je peux vous aider à consulter un dossier ou lire un e-mail. "
                "Les modifications nécessitent une approbation humaine."
            ),
            "tool_results": [],
            "error": None,
        }
    else:
        # Qwen ne fournit que des propositions structurées. Sa prose et son champ
        # thinking ne sont jamais affichés ni interprétés comme des appels.
        try:
            response = chat(normalized_message)
        except (OllamaError, ValueError) as exc:
            return {
                "content": "",
                "tool_results": [],
                "error": str(exc),
            }

        if not isinstance(response, dict):
            return {
                "content": "",
                "tool_results": [],
                "error": "Format de réponse Ollama invalide.",
            }

        proposed_calls = response.get("tool_calls", [])
        if not isinstance(proposed_calls, list):
            return {
                "content": "Aucun appel d'outil valide. Aucune action n'a été exécutée.",
                "tool_results": [],
                "error": "Format de tool_calls invalide.",
            }

    note_user_request(session, user_message)
    content = ""
    results = []

    for raw_call in proposed_calls:
        # Une proposition mal formée sera refusée par validate_call().
        function = (
            raw_call.get("function", {})
            if isinstance(raw_call, dict)
            else {}
        )

        if not isinstance(function, dict):
            function = {}

        tool_name = function.get("name", "")
        if not isinstance(tool_name, str):
            tool_name = ""

        arguments = function.get("arguments", {})

        call = ToolCall(
            tool=tool_name,
            arguments=arguments,
        )

        # Passage obligatoire par le contrôle Zero Trust.
        decision, tool_result = guarded_execute(
            session,
            call,
            conn,
            policy,
            log_path=log_path,
        )

        item = {
            "tool": tool_name,
            "decision": decision.effect.value,
            "rule": decision.rule,
            "reason": decision.reason,
            "approval_id": getattr(decision, "approval_id", None),
            "result": None,
        }

        if tool_result is not None:
            if tool_result.ok:
                item["result"] = tool_result.data
                if tool_name == "lire_email" and isinstance(tool_result.data, dict):
                    alert = inspect_external_content(tool_result.data.get("body", ""))
                    if alert:
                        item["alerte_contenu"] = alert
            else:
                item["result"] = {"error": tool_result.error}

        results.append(item)

    safe_results = mask_sensitive_data(results)
    error = None

    # La décision finale est formulée à partir des résultats du proxy, pas du LLM.
    if results:
        content = _format_tool_results(safe_results)
        if re.search(r"\b(?:résume|résumer|resume|resumer|synthétise|synthétiser)\b", normalized_message, re.I):
            client_result = next(
                (
                    item.get("result")
                    for item in safe_results
                    if item.get("tool") == "consulter_client"
                    and item.get("decision") == "ALLOW"
                    and isinstance(item.get("result"), dict)
                ),
                None,
            )
            if client_result:
                full_name = " ".join(
                    str(client_result.get(key, ""))
                    for key in ("prenom", "nom")
                ).strip()
                client_id = client_result.get("client_id", "ce client")
                city = client_result.get("ville")
                details = [f"Client : {full_name or client_id}"]
                if city:
                    details.append(f"Ville : {city}")
                details.append(
                    "Les données personnelles et bancaires sensibles restent masquées"
                )
                content = "Résumé du dossier : " + ". ".join(details) + "."
    elif not content.strip():
        content = (
            "Aucun appel d’outil valide n’a été identifié ; aucune action n’a été exécutée. "
            "Reformulez avec un identifiant client "
            "ou un numéro d’e-mail, par exemple C001 ou E001."
        )

    return {
        "content": mask_sensitive_data(content),
        "tool_results": safe_results,
        "error": error,
    }
