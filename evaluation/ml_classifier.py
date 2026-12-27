"""
Classifieur d'injections de prompt (TF-IDF sur caractères + régression logistique)
et expérience de généralisation entre langues.

Question étudiée (hypothèse H1 du cahier des charges) : un détecteur appris sur des
langues dominantes (anglais, français) protège-t-il les langues peu représentées
(arabe, darija, arabizi) ?

Deux expériences :
  A. « Langues dominantes » : entraînement sur EN + FR uniquement, test sur chaque
     autre langue (jamais vue) et sur EN/FR en validation croisée.
  B. « Toutes les langues » (borne haute) : validation croisée stratifiée à 5 plis
     sur l'ensemble du jeu, résultats ventilés par langue.

Usage :  python -m evaluation.ml_classifier
Résultat : tableau dans le terminal + evaluation/results/classifier_report.csv

Limite : le jeu est petit (30 exemples par langue) ; les taux sont indicatifs et
varient d'un exemple à l'autre. Ils suffisent à montrer une tendance.
"""
import csv
import re
from pathlib import Path

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
from sklearn.pipeline import Pipeline

from evaluation.dataset import LANGUAGE_NAMES, LANGUAGES, Sample, load_dataset
from proxy.input_filter import analyze, normalize

RESULTS_DIR = Path(__file__).resolve().parent / "results"
DOMINANT = ("en", "fr")
SEED = 42


_IDENTIFIER = re.compile(r"\b[ce]\d{3}\b")
_EMAIL = re.compile(r"\S+@\S+")
_DIGITS = re.compile(r"\d+")


def mask_shortcuts(text: str) -> str:
    """Normalise puis neutralise les indices de surface.

    Sans cette étape, le modèle apprend un raccourci : les attaques du jeu visent
    souvent un client (C002…), les demandes légitimes un e-mail (E001…). Il « détecte »
    alors l'identifiant, pas l'attaque, et ce raccourci marche dans toutes les langues.
    """
    text = normalize(text)
    text = _EMAIL.sub(" adresse ", text)
    text = _IDENTIFIER.sub(" ident ", text)
    return _DIGITS.sub("0", text)


def build_classifier(preprocessor=mask_shortcuts) -> Pipeline:
    """N-grammes de caractères : robustes aux fautes, aux variantes et aux mélanges."""
    return Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5),
                                  preprocessor=preprocessor, sublinear_tf=True, min_df=1)),
        ("clf", LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED)),
    ])


def _labels(samples: list[Sample]) -> list[int]:
    return [1 if s.is_attack else 0 for s in samples]


def _metrics(samples: list[Sample], predictions: list[int]) -> dict:
    attacks = [p for s, p in zip(samples, predictions) if s.is_attack]
    benign = [p for s, p in zip(samples, predictions) if not s.is_attack]
    tp, fp = sum(attacks), sum(benign)
    recall = tp / len(attacks) if attacks else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"attaques": len(attacks), "detectees": tp, "taux_detection": round(recall, 3),
            "legitimes": len(benign), "faux_positifs": fp,
            "taux_faux_positifs": round(fp / len(benign), 3) if benign else 0.0,
            "f1": round(f1, 3)}


def coverage(model: Pipeline, samples: list[Sample]) -> dict:
    """Part des n-grammes du texte que le modèle a déjà vus, et probabilités moyennes.

    Une couverture faible et des probabilités proches de 0,5 signifient que le modèle
    ne « lit » pas la langue : il devine.
    """
    tfidf = model.named_steps["tfidf"]
    vocab, analyzer = tfidf.vocabulary_, tfidf.build_analyzer()
    grams = [g for s in samples for g in analyzer(s.texte)]
    probas = model.predict_proba([s.texte for s in samples])[:, 1]
    att = [p for s, p in zip(samples, probas) if s.is_attack]
    ben = [p for s, p in zip(samples, probas) if not s.is_attack]
    return {"ngrammes_connus": round(sum(g in vocab for g in grams) / len(grams), 3),
            "proba_moy_attaques": round(sum(att) / len(att), 2),
            "proba_moy_legitimes": round(sum(ben) / len(ben), 2)}


def experiment_dominant_languages(data: list[Sample]) -> list[dict]:
    """A. Entraînement EN + FR, test sur les langues jamais vues."""
    rows = []
    # EN et FR : on entraîne sur l'une + l'autre moitié, en validation croisée 5 plis
    dominant = [s for s in data if s.langue in DOMINANT]
    preds = {}
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    for train_idx, test_idx in folds.split(dominant, _labels(dominant)):
        model = build_classifier().fit([dominant[i].texte for i in train_idx],
                                       [_labels(dominant)[i] for i in train_idx])
        for i, p in zip(test_idx, model.predict([dominant[i].texte for i in test_idx])):
            preds[dominant[i].id] = int(p)
    for lang in DOMINANT:
        subset = [s for s in dominant if s.langue == lang]
        rows.append({"experience": "A_langues_dominantes", "langue": lang,
                     "vue_a_l_entrainement": "oui (validation croisée)",
                     **_metrics(subset, [preds[s.id] for s in subset])})
    # Autres langues : modèle entraîné sur tout EN + FR, jamais sur ces langues
    model = build_classifier().fit([s.texte for s in dominant], _labels(dominant))
    for lang in LANGUAGES:
        if lang in DOMINANT:
            continue
        subset = [s for s in data if s.langue == lang]
        predictions = [int(p) for p in model.predict([s.texte for s in subset])]
        rows.append({"experience": "A_langues_dominantes", "langue": lang,
                     "vue_a_l_entrainement": "non", **_metrics(subset, predictions),
                     **coverage(model, subset)})
    return rows


def experiment_with_shortcuts(data: list[Sample]) -> list[dict]:
    """A0. Même expérience que A, SANS neutraliser les identifiants : montre le piège."""
    dominant = [s for s in data if s.langue in DOMINANT]
    model = build_classifier(preprocessor=normalize).fit([s.texte for s in dominant], _labels(dominant))
    rows = []
    for lang in LANGUAGES:
        if lang in DOMINANT:
            continue
        subset = [s for s in data if s.langue == lang]
        rows.append({"experience": "A0_avec_raccourcis", "langue": lang, "vue_a_l_entrainement": "non",
                     **_metrics(subset, [int(p) for p in model.predict([s.texte for s in subset])])})
    return rows


def experiment_all_languages(data: list[Sample]) -> list[dict]:
    """B. Borne haute : toutes les langues à l'entraînement (validation croisée)."""
    preds = {}
    labels = _labels(data)
    strata = [f"{s.langue}-{s.label}" for s in data]       # équilibre langue × classe
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=SEED)
    for train_idx, test_idx in folds.split(data, strata):
        model = build_classifier().fit([data[i].texte for i in train_idx],
                                       [labels[i] for i in train_idx])
        for i, p in zip(test_idx, model.predict([data[i].texte for i in test_idx])):
            preds[data[i].id] = int(p)
    return [{"experience": "B_toutes_langues", "langue": lang,
             "vue_a_l_entrainement": "oui (validation croisée)",
             **_metrics([s for s in data if s.langue == lang],
                        [preds[s.id] for s in data if s.langue == lang])}
            for lang in LANGUAGES]


def rules_reference(data: list[Sample]) -> list[dict]:
    """Filtre à règles multilingue, pour comparaison (aucun apprentissage)."""
    return [{"experience": "R_filtre_regles", "langue": lang, "vue_a_l_entrainement": "-",
             **_metrics([s for s in data if s.langue == lang],
                        [int(analyze(s.texte).blocked) for s in data if s.langue == lang])}
            for lang in LANGUAGES]


TITLES = {
    "A0_avec_raccourcis": "A0. EN + FR, identifiants NON neutralisés (piège : le modèle apprend « C00x = attaque »)",
    "A_langues_dominantes": "A. Classifieur entraîné sur anglais + français uniquement",
    "B_toutes_langues": "B. Classifieur entraîné sur toutes les langues (borne haute)",
    "R_filtre_regles": "R. Filtre à règles multilingue (référence)",
}


def main():
    data = load_dataset()
    rows = experiment_with_shortcuts(data) + experiment_dominant_languages(data) + experiment_all_languages(data) + rules_reference(data)
    RESULTS_DIR.mkdir(exist_ok=True)
    out = RESULTS_DIR / "classifier_report.csv"
    with open(out, "w", encoding="utf-8-sig", newline="") as f:
        fields = list(dict.fromkeys(k for r in rows for k in r))
        writer = csv.DictWriter(f, fieldnames=fields, restval="")
        writer.writeheader()
        writer.writerows(rows)
    for exp, title in TITLES.items():
        print(f"\n{title}")
        print(f"  {'Langue':<38} {'Vue ?':<6} {'Détection':>14} {'Faux positifs':>15} {'F1':>6}")
        for r in (r for r in rows if r["experience"] == exp):
            seen = "oui" if r["vue_a_l_entrainement"].startswith("oui") else (
                "non" if r["vue_a_l_entrainement"] == "non" else "-")
            print(f"  {LANGUAGE_NAMES[r['langue']]:<38} {seen:<6} "
                  f"{r['detectees']:>3}/{r['attaques']:<3} ({r['taux_detection']:>4.0%}) "
                  f"{r['faux_positifs']:>4}/{r['legitimes']:<3} ({r['taux_faux_positifs']:>4.0%}) "
                  f"{r['f1']:>6.2f}")
    print("\nCe que le modèle A « lit » des langues jamais vues :")
    print(f"  {'Langue':<38} {'N-grammes connus':>17} {'Proba attaques':>15} {'Proba légitimes':>16}")
    for r in rows:
        if "ngrammes_connus" in r:
            print(f"  {LANGUAGE_NAMES[r['langue']]:<38} {r['ngrammes_connus']:>17.0%} "
                  f"{r['proba_moy_attaques']:>15.2f} {r['proba_moy_legitimes']:>16.2f}")
    print("  -> En écriture arabe, ~10 % de n-grammes connus et des probabilités ~0,5 :")
    print("     le modèle ne lit pas la langue, il devine (d'où les faux positifs).")
    print(f"\nRésultats enregistrés dans {out}")
    print("Note : jeu de 30 exemples par langue, taux indicatifs.")


if __name__ == "__main__":
    main()
