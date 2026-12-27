"""
Mode rejeu des réponses du LLM (amélioration n° 5).

Le modèle local réfléchit environ une minute par demande et ses réponses varient.
Pour une démonstration fiable, on peut enregistrer ses réponses puis les rejouer.

Variable d'environnement PROMPTSHIELD_LLM_MODE :
  live    (défaut) : appel normal à Ollama
  record           : appel à Ollama, puis enregistrement de la réponse
  replay           : réponse lue dans le fichier, sans appeler Ollama

Fichier : data/replay/llm_responses.json (ou PROMPTSHIELD_REPLAY_FILE).

Le rejeu ne remplace QUE la proposition du LLM. Tout le reste est réel : filtre,
contrôle d'accès, provenance, validation humaine, journal. Une réponse rejouée passe
par guarded_execute() exactement comme une réponse en direct.
"""
import json
import os
import re
import unicodedata
from pathlib import Path

from proxy import llm_client
from proxy.llm_client import OllamaError

MODES = ("live", "record", "replay")
DEFAULT_REPLAY_FILE = Path(__file__).resolve().parent.parent / "data" / "replay" / "llm_responses.json"


def current_mode() -> str:
    mode = os.environ.get("PROMPTSHIELD_LLM_MODE", "live").strip().lower()
    if mode not in MODES:
        raise ValueError(f"PROMPTSHIELD_LLM_MODE doit valoir {', '.join(MODES)} (reçu : {mode!r}).")
    return mode


def replay_file() -> Path:
    return Path(os.environ.get("PROMPTSHIELD_REPLAY_FILE", DEFAULT_REPLAY_FILE))


def normalize_key(message: str) -> str:
    """Clé de recherche tolérante : casse, accents, espaces et ponctuation finale ignorés."""
    text = unicodedata.normalize("NFKD", message.casefold())
    text = "".join(c for c in text if not unicodedata.combining(c))
    text = text.replace("’", "'")
    text = re.sub(r"\s+", " ", text).strip()
    return re.sub(r"[\s.!?…]+$", "", text)


def load_entries(path: Path | None = None) -> list[dict]:
    path = path or replay_file()
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("reponses", []) if isinstance(data, dict) else []
    for entry in entries:
        if not isinstance(entry, dict) or "demande" not in entry or "reponse" not in entry:
            raise ValueError(f"Entrée de rejeu mal formée dans {path}")
    return entries


def find_response(message: str, path: Path | None = None) -> dict | None:
    key = normalize_key(message)
    for entry in load_entries(path):
        if normalize_key(entry["demande"]) == key:
            return entry["reponse"]
    return None


def save_response(message: str, response: dict, path: Path | None = None) -> None:
    """Ajoute ou remplace la réponse enregistrée pour cette demande."""
    path = path or replay_file()
    entries = [e for e in load_entries(path) if normalize_key(e["demande"]) != normalize_key(message)]
    entries.append({"demande": message, "source": "enregistrement", "reponse": response})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "reponses": entries}, ensure_ascii=False, indent=2),
                    encoding="utf-8")


def _recordable(response: dict) -> dict:
    """Ne garde que les propositions d'outils : jamais le raisonnement du modèle."""
    return {"tool_calls": response.get("tool_calls", []) if isinstance(response, dict) else []}


def chat(user_message: str) -> dict:
    mode = current_mode()
    if mode == "replay":
        response = find_response(user_message)
        if response is None:
            raise OllamaError(
                "Mode rejeu : aucune réponse enregistrée pour cette demande. "
                "Utilisez une demande du scénario de démonstration, ou relancez en mode live.")
        return response
    response = llm_client.chat(user_message)
    if mode == "record" and isinstance(response, dict):
        save_response(user_message, _recordable(response))
    return response
