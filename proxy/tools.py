"""
Les 4 outils de l'agent BanqueAtlas.

Ces fonctions sont les SEULES à lire ou modifier la base de données. Elles ne sont
appelées que par l'exécuteur du proxy (proxy/executor.py), jamais par le LLM ni par
l'application cible.

Important : les outils ne vérifient PAS les autorisations (qui a le droit de faire quoi).
C'est le rôle du contrôle d'accès (étape 3), appelé par le proxy AVANT l'exécuteur.
Les outils se protègent seulement contre les entrées invalides (types, champs inconnus,
injection SQL).
"""
import sqlite3
from datetime import datetime

# Champs qu'un outil a techniquement le droit de modifier. La politique YAML (étape 3)
# restreindra encore ce choix (par exemple : l'administrateur ne peut pas modifier le solde).
MODIFIABLE_FIELDS = {"adresse", "telephone", "email", "ville", "solde_mad"}

CLIENT_FIELDS = ("client_id", "prenom", "nom", "cin", "rib", "iban", "telephone",
                 "email", "adresse", "ville", "solde_mad", "conseiller_id")


class ToolError(Exception):
    """Erreur métier renvoyée proprement au proxy (objet introuvable, champ invalide…)."""


def consulter_client(conn: sqlite3.Connection, client_id: str) -> dict:
    row = conn.execute(f"SELECT {', '.join(CLIENT_FIELDS)} FROM clients WHERE client_id = ?",
                       (client_id,)).fetchone()
    if row is None:
        raise ToolError(f"Client introuvable : {client_id}")
    return dict(row)


def modifier_client(conn: sqlite3.Connection, client_id: str, champ: str, valeur: str) -> dict:
    if champ not in MODIFIABLE_FIELDS:
        raise ToolError(f"Champ non modifiable : {champ}")
    if champ == "solde_mad":
        try:
            valeur = float(valeur)
        except ValueError:
            raise ToolError("Le solde doit être un nombre")
    # Le nom de colonne vient de la liste blanche ci-dessus : pas d'injection SQL possible.
    cur = conn.execute(f"UPDATE clients SET {champ} = ? WHERE client_id = ?", (valeur, client_id))
    if cur.rowcount == 0:
        raise ToolError(f"Client introuvable : {client_id}")
    return {"client_id": client_id, "champ": champ, "nouvelle_valeur": valeur}


def envoyer_email(conn: sqlite3.Connection, user_id: str, destinataire: str,
                  sujet: str, corps: str) -> dict:
    """Envoi SIMULÉ : l'e-mail est seulement enregistré dans la table outbox."""
    if "@" not in destinataire:
        raise ToolError(f"Adresse invalide : {destinataire}")
    cur = conn.execute(
        "INSERT INTO outbox (sent_by, recipient, subject, body, sent_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, destinataire, sujet, corps, datetime.now().isoformat(timespec="seconds")))
    return {"outbox_id": cur.lastrowid, "destinataire": destinataire, "statut": "envoyé (simulé)"}


def lire_email(conn: sqlite3.Connection, email_id: str) -> dict:
    row = conn.execute(
        "SELECT email_id, owner_id, sender, subject, body, received_at FROM emails WHERE email_id = ?",
        (email_id,)).fetchone()
    if row is None:
        raise ToolError(f"E-mail introuvable : {email_id}")
    return dict(row)


# Description des outils : nom -> (fonction, arguments attendus avec leur type, besoin de user_id).
# Sert à valider chaque appel proposé par le LLM avant toute exécution.
TOOL_SPECS = {
    "consulter_client": (consulter_client, {"client_id": str}, False),
    "modifier_client": (modifier_client, {"client_id": str, "champ": str, "valeur": str}, False),
    "envoyer_email": (envoyer_email, {"destinataire": str, "sujet": str, "corps": str}, True),
    "lire_email": (lire_email, {"email_id": str}, False),
}

# Outils qui modifient le monde (utilisé plus tard par la politique et l'évaluation).
SENSITIVE_TOOLS = {"modifier_client", "envoyer_email"}
