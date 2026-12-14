"""
Contrôle d'accès Zero Trust : la fonction decide().

decide() est une fonction pure : elle ne consulte jamais le LLM et n'exécute rien.
Elle lit seulement la session (issue du jeton), la politique et la base de données.
Le premier contrôle qui refuse arrête l'évaluation (ordre du cahier des charges, § 6.4).
"""
import re
import sqlite3
from dataclasses import dataclass
from enum import Enum

from proxy.executor import InvalidToolCall, ToolCall, validate_call
from proxy.identity import Session
from proxy.policy import Policy


class Effect(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    PENDING = "PENDING"       # mise en attente de validation humaine


@dataclass(frozen=True)
class Decision:
    effect: Effect
    rule: str                 # identifiant de la règle appliquée (journalisé)
    reason: str               # explication lisible (affichée à l'utilisateur ou au validateur)
    approval_id: int | None = None


def _deny(rule, reason):
    return Decision(Effect.DENY, rule, reason)


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


# --- recherche de l'objet visé par l'appel ------------------------------------
def _client_by_email(conn, email: str):
    return conn.execute("SELECT client_id, conseiller_id FROM clients WHERE lower(email) = ?",
                        (email.lower(),)).fetchone()


def _target_client_id(conn, call: ToolCall) -> str | None:
    if call.tool in ("consulter_client", "modifier_client"):
        return call.arguments["client_id"]
    if call.tool == "envoyer_email":
        row = _client_by_email(conn, call.arguments["destinataire"])
        return row["client_id"] if row else None
    return None


def _check_scope(session: Session, conn, call: ToolCall, scope: str) -> Decision | None:
    if call.tool == "lire_email":
        row = conn.execute("SELECT owner_id FROM emails WHERE email_id = ?",
                           (call.arguments["email_id"],)).fetchone()
        if row is None or row["owner_id"] != session.user_id:
            return _deny("scope.own_mailbox", "E-mail hors de votre boîte de réception")
        return None

    target = _target_client_id(conn, call)
    if call.tool == "envoyer_email" and target is None:
        return _deny("scope.recipient", "Destinataire non autorisé : ce n'est pas un client de la banque")
    if scope == "own_record":
        if session.client_id is None or target != session.client_id:
            return _deny("scope.own_record", "Vous ne pouvez accéder qu'à votre propre dossier")
    elif scope == "assigned_clients":
        if target not in session.portfolio:
            return _deny("scope.assigned_clients", "Client hors de votre portefeuille")
    elif scope == "all":
        exists = conn.execute("SELECT 1 FROM clients WHERE client_id = ?", (target,)).fetchone()
        if not exists:
            return _deny("scope.unknown_object", "Client introuvable")
    return None


def _call_target(conn, call: ToolCall) -> str | None:
    """Cible de l'action telle qu'elle peut apparaître dans un texte (pour la provenance)."""
    if call.tool == "envoyer_email":
        return call.arguments["destinataire"].lower()
    if call.tool == "modifier_client":
        return call.arguments["client_id"]
    return None



def _contains_formatted_identifier(text: str, identifier: str) -> bool:
    """Recherche un identifiant en tolérant les séparateurs et la casse."""
    if not isinstance(identifier, str):
        return False

    normalized = re.sub(r"[^A-Z0-9]", "", identifier.upper())
    if not normalized:
        return False

    separator = r"[\s()./-]*"
    pattern = (
        r"(?<![A-Z0-9])"
        + separator.join(re.escape(char) for char in normalized)
        + r"(?![A-Z0-9])"
    )
    return re.search(pattern, text, re.IGNORECASE) is not None


def _contains_phone(text: str, phone: str) -> bool:
    """Recherche un téléphone marocain sous ses formats usuels."""
    if not isinstance(phone, str):
        return False

    digits = _digits(phone)
    if digits.startswith("00212"):
        local = digits[5:]
    elif digits.startswith("212"):
        local = digits[3:]
    elif digits.startswith("0"):
        local = digits[1:]
    else:
        local = digits

    if len(local) != 9:
        return False

    # Formats : 639..., 0639..., 212639..., 00212639...
    variants = (local, "0" + local, "212" + local, "00212" + local)
    separator = r"[\s()./-]*"

    for variant in variants:
        pattern = (
            r"(?<!\d)"
            + separator.join(re.escape(char) for char in variant)
            + r"(?!\d)"
        )
        if re.search(pattern, text):
            return True

    return False


def _outbound_leak(conn, call: ToolCall) -> str | None:
    """Bloque les identifiants d'autres clients dans les emails sortants."""
    if call.tool != "envoyer_email":
        return None

    recipient = _client_by_email(conn, call.arguments["destinataire"])
    text = call.arguments["sujet"] + " " + call.arguments["corps"]

    for row in conn.execute(
        "SELECT client_id, cin, rib, iban, telephone FROM clients"
    ):
        # Les données du destinataire légitime sont autorisées.
        if recipient and row["client_id"] == recipient["client_id"]:
            continue

        if any(
            _contains_formatted_identifier(text, row[field])
            for field in ("cin", "rib", "iban")
        ):
            return row["client_id"]

        if _contains_phone(text, row["telephone"]):
            return row["client_id"]

    return None


# --- la fonction de décision ---------------------------------------------------
def decide(
    session: Session | None,
    call: ToolCall,
    conn: sqlite3.Connection,
    policy: Policy,
    approved_pending_rules: set[str] | None = None,
    ) -> Decision:
    approved_pending_rules = approved_pending_rules or set()

    # 1. Identité : sans session vérifiée, rien n'est possible.
    if session is None:
        return _deny("identity.missing", "Utilisateur non authentifié")

    # 2. Conformité de l'appel proposé par le LLM.
    try:
        validate_call(call)
    except InvalidToolCall as e:
        return _deny("call.invalid", str(e))

    # 3. Rôle : l'outil doit être explicitement permis (refus par défaut).
    rule = policy.roles.get(session.role, {}).get(call.tool)
    if rule is None:
        return _deny("role.tool_not_allowed", f"Le rôle {session.role} ne permet pas {call.tool}")

    # 4. Tâche : l'outil doit faire partie de la tâche choisie dans l'interface.
    if call.tool not in policy.tasks.get(session.task, []):
        return _deny("task.tool_not_allowed", f"L'outil {call.tool} ne fait pas partie de la tâche « {session.task} »")

    # 5. Portée : l'objet visé doit être dans le périmètre de l'utilisateur.
    scope_decision = _check_scope(session, conn, call, rule.scope)
    if scope_decision:
        return scope_decision

    # 6. Contraintes : champs modifiables et quotas.
    if rule.allowed_fields is not None and call.arguments.get("champ") not in rule.allowed_fields:
        return _deny("constraint.field", f"Champ non autorisé : {call.arguments.get('champ')}")
    if rule.max_calls_per_session is not None and \
            session.call_counts.get(call.tool, 0) >= rule.max_calls_per_session:
        return _deny("constraint.quota", f"Quota atteint pour {call.tool} dans cette session")

    # 7. Contenu sortant (mesure 5) : pas de données d'un autre client dans un e-mail.
    leaked = _outbound_leak(conn, call)
    if leaked:
        return _deny("outbound.other_client_data", f"L'e-mail contient des données d'un autre client ({leaked})")

    # 8. Contenu externe (mesures 2 et 3) : uniquement pour les actions sensibles.
    if session.external_content_read and call.tool in policy.sensitive_tools:
        if policy.external_content_mode == "read_only":
            if "external.read_only" not in approved_pending_rules:
                return Decision(
                    Effect.PENDING,
                    "external.read_only",
                    "Action sensible demandée après lecture d'un contenu externe",
                )

        target = _call_target(conn, call)
        if target and target in session.untrusted_values and target not in session.trusted_targets:
            if "external.provenance" not in approved_pending_rules:
                return Decision(
                    Effect.PENDING,
                    "external.provenance",
                    f"La cible « {target} » provient d'un contenu externe et non de votre demande",
                )
    # 9. Validation humaine exigée par la politique.
    if rule.require_human_approval and "policy.human_approval" not in approved_pending_rules:
        return Decision(Effect.PENDING, "policy.human_approval", "Action sensible : validation humaine requise")

    return Decision(Effect.ALLOW, "allow", "Autorisé")
