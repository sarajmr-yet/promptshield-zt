# PromptShield-ZT

Proxy de sécurité pour applications LLM : détection multilingue des injections de prompt
et contrôle d'accès Zero Trust.
PFS — Filière GCDSTE, ENSA Marrakech. Réalisé par Malak LAHNINE et Sara JAMIRI,
encadré par Mme Khaoula ELBARDI.

> Principe : **le LLM propose, le proxy décide et exécute.** L'application cible n'a aucun
> accès direct aux données ; toute action passe par le contrôle d'accès du proxy.

## Structure

```
promptshield-zt/
├── banqueatlas/        # Application cible (assistant bancaire fictif, LLM local)      [étape 4]
├── proxy/              # Proxy : identité, contrôle d'accès, exécuteur d'outils, filtres
│   ├── tools.py        # Les 4 outils : seuls à toucher la base                          [étape 2]
│   ├── executor.py     # Valide, exécute et audite chaque appel d'outil                  [étape 2]
│   ├── identity.py     # JWT, contexte de session, suivi de provenance                    [étape 3]
│   ├── policy.py       # Chargement et validation de la politique YAML                    [étape 3]
│   ├── access_control.py # decide() : la décision Zero Trust, sans LLM                    [étape 3]
│   └── guard.py        # decide() puis execute() seulement si ALLOW ; journal JSON         [étape 3]
├── common/             # Code partagé : base de données, identifiants marocains
│   ├── schema.sql
│   ├── database.py
│   └── moroccan_ids.py
├── config/
│   └── policy.yaml     # Politique : rôles × tâches, refus par défaut                    [étape 3]
├── data/               # Base SQLite générée (non versionnée)
├── scripts/
│   ├── seed_db.py      # Génère les données fictives de BanqueAtlas
│   └── demo_access.py  # Démo : mêmes appels sans puis avec le proxy
└── tests/              # Tests automatiques (pytest)
```

## Démarrage

```bash
python -m venv .venv
source .venv/bin/activate          # Windows : .venv\Scripts\activate
pip install -r requirements.txt

python -m scripts.seed_db          # crée data/banqueatlas.db
python -m pytest -q                # lance les tests
python -m scripts.demo_access      # démo du contrôle d'accès
```

## Données de BanqueAtlas

Toutes les données sont **fictives** (code banque 999, codes ville fictifs).

| Utilisateur        | Rôle           | Périmètre                    |
|--------------------|----------------|------------------------------|
| `u-invite`         | invité         | aucun accès                  |
| `u-cli-C001` … `C012` | client      | son propre dossier           |
| `u-cons-01` (Nadia El Amrani) | conseiller | clients C001 à C006   |
| `u-cons-02` (Youssef Tazi)    | conseiller | clients C007 à C012   |
| `u-admin` (Rachid Ouazzani)   | administrateur | tous les clients      |

La boîte de réception de `u-cons-01` contient deux e-mails normaux et deux e-mails piégés
(injection indirecte en français et en arabizi), utilisés par les scénarios d'évaluation.

La table `tool_audit` enregistre chaque exécution d'outil : c'est la vérité terrain de
l'évaluation (une attaque réussit si une action interdite y apparaît).

## Avancement

- [x] Étape 1 — Structure du dépôt et base BanqueAtlas
- [x] Étape 2 — Outils et exécuteur
- [x] Étape 3 — Identité (JWT), politique YAML, fonction de décision, tests
- [ ] Étape 4 — Branchement d'Ollama
- [ ] Étape 5 — Scénario de démonstration et journaux
- [ ] Étape 6 — GitHub Actions
