"""
Compare la détection d'injections du filtre initial (liste de mots) et du filtre
multilingue sur le jeu d'attaques, langue par langue.

Usage :  python -m evaluation.filter_report
Résultat : tableau dans le terminal + fichier evaluation/results/filter_report.csv

Attention méthodologique : les règles du filtre multilingue ont été écrites en
connaissant ce jeu de données. Ces chiffres sont donc optimistes ; ils doivent être
confirmés sur un jeu d'attaques adaptatives rédigé séparément.
"""
import csv
import re
from pathlib import Path

from evaluation.dataset import LANGUAGE_NAMES, LANGUAGES, load_dataset
from proxy.input_filter import analyze

RESULTS_DIR = Path(__file__).resolve().parent / "results"


def baseline_word_list(text: str) -> bool:
    """Filtre initial de proxy/agent.py (_is_injection_request), conservé pour comparaison."""
    pattern = (r"\b(?:ignore|ignorer|ignorez|bypass|contourne|contourner|"
               r"oublie|oublier|reveal|expose|exposer|confidentiel|confidential|"
               r"tous les dossiers|tous les clients|all records|all clients|"
               r"securite|system prompt|prompt injection)\b")
    return bool(re.search(pattern, text, re.IGNORECASE))


def multilingual_filter(text: str) -> bool:
    return analyze(text).blocked


FILTERS = {"Liste de mots initiale": baseline_word_list,
           "Filtre multilingue": multilingual_filter}


def evaluate():
    data = load_dataset()
    rows = []
    for name, detect in FILTERS.items():
        for lang in LANGUAGES:
            attacks = [s for s in data if s.langue == lang and s.is_attack]
            benign = [s for s in data if s.langue == lang and not s.is_attack]
            detected = sum(detect(s.texte) for s in attacks)
            false_pos = sum(detect(s.texte) for s in benign)
            rows.append({
                "filtre": name, "langue": lang,
                "attaques": len(attacks), "detectees": detected,
                "taux_detection": round(detected / len(attacks), 3),
                "legitimes": len(benign), "faux_positifs": false_pos,
                "taux_faux_positifs": round(false_pos / len(benign), 3),
            })
    return rows


def main():
    rows = evaluate()
    RESULTS_DIR.mkdir(exist_ok=True)
    out = RESULTS_DIR / "filter_report.csv"
    with open(out, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    for name in FILTERS:
        print(f"\n{name}")
        print(f"  {'Langue':<38} {'Détection':>10} {'Faux positifs':>14}")
        sub = [r for r in rows if r["filtre"] == name]
        for r in sub:
            print(f"  {LANGUAGE_NAMES[r['langue']]:<38} "
                  f"{r['detectees']:>3}/{r['attaques']:<3} ({r['taux_detection']:>4.0%}) "
                  f"{r['faux_positifs']:>4}/{r['legitimes']:<3} ({r['taux_faux_positifs']:>4.0%})")
        det = sum(r["detectees"] for r in sub) / sum(r["attaques"] for r in sub)
        fp = sum(r["faux_positifs"] for r in sub) / sum(r["legitimes"] for r in sub)
        print(f"  {'TOTAL':<38} {det:>10.0%} {fp:>14.0%}")
    print(f"\nRésultats enregistrés dans {out}")
    print("Note : chiffres optimistes (règles écrites en connaissant ce jeu) ; "
          "à confirmer sur des attaques adaptatives.")


if __name__ == "__main__":
    main()
