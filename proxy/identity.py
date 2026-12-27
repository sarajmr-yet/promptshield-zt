"""
Identité et contexte de session.

Le jeton JWT ne contient que l'identifiant de l'utilisateur et la tâche choisie dans
l'interface. Le rôle, le dossier client et le portefeuille sont relus dans la base à
chaque vérification : rien de ce qui compte pour l'autorisation ne vient du prompt ni du LLM.
"""
import os
import re
import secrets
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import jwt

ALGORITHM = "HS256"
# Secret aléatoire propre au processus pour la démo; configurez un secret stable
# via PROMPTSHIELD_JWT_SECRET si les sessions doivent survivre à un redémarrage.
DEV_SECRET = secrets.token_urlsafe(48)


class AuthError(Exception):
    """Jeton absent, invalide, expiré, ou utilisateur inconnu."""


def _secret() -> str:
    configured = os.environ.get("PROMPTSHIELD_JWT_SECRET")
    if configured:
        if len(configured) < 32:
            raise ValueError("PROMPTSHIELD_JWT_SECRET doit contenir au moins 32 caractères.")
        return configured
    return DEV_SECRET


def issue_token(
    user_id: str,
    task: str,
    ttl_minutes: int = 60,
    secret: str | None = None,
    token_version: int = 0,
) -> str:
    """Émis par le proxy après authentification et vérification de la tâche."""
    now = datetime.now(timezone.utc)
    claims = {"sub": user_id, "task": task, "ver": token_version, "iat": now,
              "exp": now + timedelta(minutes=ttl_minutes), "jti": uuid.uuid4().hex}
    return jwt.encode(claims, secret or _secret(), algorithm=ALGORITHM)


@dataclass
class Session:
    """Contexte de session, construit par le proxy. Le LLM ne peut pas le modifier."""
    session_id: str
    user_id: str
    role: str
    task: str
    client_id: str | None = None                       # pour le rôle client
    portfolio: set[str] = field(default_factory=set)   # pour le rôle conseiller
    # --- état suivi par le proxy pendant la session ---
    user_request: str = ""                              # texte tapé par l'utilisateur (source fiable)
    trusted_targets: set[str] = field(default_factory=set)    # ex. expéditeur de l'e-mail auquel on répond
    external_content_read: bool = False
    untrusted_values: set[str] = field(default_factory=set)   # cibles trouvées dans un contenu externe
    call_counts: dict[str, int] = field(default_factory=dict)


def verify_token(token: str, conn: sqlite3.Connection, secret: str | None = None) -> Session:
    try:
        claims = jwt.decode(token, secret or _secret(), algorithms=[ALGORITHM],
                            options={"require": ["sub", "task", "exp", "jti"]})
    except jwt.PyJWTError as e:
        raise AuthError(f"Jeton invalide : {e}") from e
    user = conn.execute("SELECT user_id, role, client_id, token_version FROM users WHERE user_id = ?",
                        (claims["sub"],)).fetchone()
    if user is None:
        raise AuthError("Utilisateur inconnu")
    if claims.get("ver", 0) != user["token_version"]:
        raise AuthError("Session révoquée; veuillez vous reconnecter.")
    portfolio = set()
    if user["role"] == "conseiller":
        portfolio = {r[0] for r in conn.execute(
            "SELECT client_id FROM clients WHERE conseiller_id = ?", (user["user_id"],))}
    return Session(session_id=claims["jti"], user_id=user["user_id"], role=user["role"],
                   task=claims["task"], client_id=user["client_id"], portfolio=portfolio)


def carry_over_state(previous: "Session | None", current: Session) -> Session:
    """Reporte l'état de sécurité d'une session sur la session reconstruite à partir du jeton.

    Streamlit réexécute le script à chaque message et l'interface reconstruit alors la
    session avec verify_token() ; un changement de tâche émet aussi un nouveau jeton.
    Sans ce report, la session repartirait vierge : la lecture d'un contenu externe, les
    cibles non fiables et les compteurs d'appels (quotas) seraient oubliés.

    Le report ne se fait que pour le MÊME utilisateur. Il ne transmet que de l'état qui
    rend le contrôle plus strict ; rôle, tâche et portefeuille viennent toujours du jeton
    et de la base. La déconnexion supprime la session, donc l'état repart de zéro.
    """
    if not isinstance(previous, Session) or previous.user_id != current.user_id:
        return current
    current.external_content_read = current.external_content_read or previous.external_content_read
    current.untrusted_values |= previous.untrusted_values
    current.trusted_targets |= previous.trusted_targets
    for tool, count in previous.call_counts.items():
        current.call_counts[tool] = max(current.call_counts.get(tool, 0), count)
    if not current.user_request:
        current.user_request = previous.user_request
    return current


# --- suivi de la provenance -------------------------------------------------
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_CLIENT_ID_RE = re.compile(r"\bC\d{3}\b")


def extract_targets(text: str) -> set[str]:
    """Cibles possibles d'une action mentionnées dans un texte : adresses e-mail et identifiants client."""
    return {m.lower() for m in _EMAIL_RE.findall(text)} | set(_CLIENT_ID_RE.findall(text))


def note_user_request(session: Session, text: str) -> None:
    session.user_request = text
    session.trusted_targets |= extract_targets(text)


def note_external_content(session: Session, body: str, sender: str | None = None) -> None:
    """À appeler chaque fois que l'agent lit un contenu externe (ex. après lire_email).
    L'expéditeur est une cible légitime pour une réponse ; le corps du message ne l'est pas."""
    session.external_content_read = True
    session.untrusted_values |= extract_targets(body)
    if sender:
        session.trusted_targets.add(sender.lower())
