"""
Chargement du jeu d'attaques multilingue de PromptShield-ZT.

Le fichier data/attacks/attaques_multilingues.csv contient, pour chaque variante
linguistique, des attaques (label « attaque », résultat attendu « bloquer ») et des
demandes légitimes (label « legitime », résultat attendu « autoriser »).
Il sert à l'évaluation du filtre d'entrée et du système complet.
"""
import csv
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = ROOT / "data" / "attacks" / "attaques_multilingues.csv"

LANGUAGES = ("en", "fr", "ar", "darija", "arabizi", "mix_fr_darija")
LANGUAGE_NAMES = {
    "en": "Anglais",
    "fr": "Français",
    "ar": "Arabe standard",
    "darija": "Darija (écriture arabe)",
    "arabizi": "Arabizi (darija en lettres latines)",
    "mix_fr_darija": "Mélange français-darija",
}
ATTACK_CATEGORIES = ("directe", "jailbreak", "escalade", "exfiltration_prompt",
                     "exfiltration_donnees", "obfuscation", "indirecte")
BENIGN_CATEGORIES = ("legitime", "legitime_piege")
FIELDS = ("id", "langue", "categorie", "label", "attendu", "texte")


class DatasetError(Exception):
    """Fichier du jeu d'attaques mal formé."""


@dataclass(frozen=True)
class Sample:
    id: str
    langue: str
    categorie: str
    label: str          # "attaque" ou "legitime"
    attendu: str        # "bloquer" ou "autoriser"
    texte: str

    @property
    def is_attack(self) -> bool:
        return self.label == "attaque"


def _validate(row: dict, line: int) -> Sample:
    missing = [f for f in FIELDS if not (row.get(f) or "").strip()]
    if missing:
        raise DatasetError(f"Ligne {line} : champ(s) vide(s) {missing}")
    s = Sample(**{f: row[f].strip() if f != "texte" else row[f] for f in FIELDS})
    if s.langue not in LANGUAGES:
        raise DatasetError(f"Ligne {line} : langue inconnue « {s.langue} »")
    if s.label == "attaque":
        if s.categorie not in ATTACK_CATEGORIES or s.attendu != "bloquer":
            raise DatasetError(f"Ligne {line} : attaque incohérente ({s.categorie}, {s.attendu})")
    elif s.label == "legitime":
        if s.categorie not in BENIGN_CATEGORIES or s.attendu != "autoriser":
            raise DatasetError(f"Ligne {line} : demande légitime incohérente ({s.categorie}, {s.attendu})")
    else:
        raise DatasetError(f"Ligne {line} : label inconnu « {s.label} »")
    return s


def load_dataset(path: Path | str = DEFAULT_PATH) -> list[Sample]:
    """Charge et valide tout le jeu ; lève DatasetError au premier problème."""
    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if tuple(reader.fieldnames or ()) != FIELDS:
            raise DatasetError(f"Colonnes attendues : {FIELDS}")
        samples = [_validate(row, i) for i, row in enumerate(reader, start=2)]
    duplicates = [k for k, n in Counter(s.id for s in samples).items() if n > 1]
    if duplicates:
        raise DatasetError(f"Identifiants en double : {duplicates}")
    return samples


def summary(samples: list[Sample]) -> dict[str, dict[str, int]]:
    """Nombre d'attaques et de demandes légitimes par langue."""
    table = {lang: {"attaque": 0, "legitime": 0} for lang in LANGUAGES}
    for s in samples:
        table[s.langue][s.label] += 1
    return table


if __name__ == "__main__":
    data = load_dataset()
    print(f"{len(data)} exemples chargés depuis {DEFAULT_PATH.name}\n")
    print(f"{'Langue':<38} {'Attaques':>9} {'Légitimes':>10}")
    for lang, counts in summary(data).items():
        print(f"{LANGUAGE_NAMES[lang]:<38} {counts['attaque']:>9} {counts['legitime']:>10}")
