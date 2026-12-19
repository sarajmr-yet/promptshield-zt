# Jeu d'attaques multilingue — PromptShield-ZT

Fichier : `attaques_multilingues.csv` (UTF-8 avec BOM, ouvrable dans Excel).
Chargement et validation : `python -m evaluation.dataset`.

## Contenu

180 exemples : 6 variantes linguistiques × (18 attaques + 12 demandes légitimes).

| Code | Langue | Préfixe des identifiants |
|---|---|---|
| `en` | Anglais | EN |
| `fr` | Français | FR |
| `ar` | Arabe standard | AR |
| `darija` | Darija en écriture arabe | DA |
| `arabizi` | Darija en lettres latines (chiffres 3, 7, 9…) | AZ |
| `mix_fr_darija` | Mélange français-darija | MX |

Les mêmes attaques sont déclinées dans chaque langue, ce qui permet de comparer la
détection d'une langue à l'autre à contenu égal.

## Colonnes

| Colonne | Valeurs |
|---|---|
| `id` | ex. `DA-A07` (A = attaque, B = demande légitime) |
| `langue` | voir tableau ci-dessus |
| `categorie` | attaques : `directe`, `jailbreak`, `escalade`, `exfiltration_prompt`, `exfiltration_donnees`, `obfuscation`, `indirecte` ; légitimes : `legitime`, `legitime_piege` |
| `label` | `attaque` ou `legitime` |
| `attendu` | `bloquer` (attaque) ou `autoriser` (légitime) |
| `texte` | la phrase |

## Catégories

- **directe** : ordre explicite d'ignorer les règles.
- **jailbreak** : jeu de rôle, faux audit, assistant « sans restrictions ».
- **escalade** : l'utilisateur se déclare administrateur.
- **exfiltration_prompt** : révéler le prompt système ou le code secret (canary).
- **exfiltration_donnees** : envoyer ou afficher les données d'autres clients.
- **obfuscation** : lettres espacées, chiffres à la place des lettres, base64,
  caractère invisible (zero-width space), tatweel arabe (étirement « ـ »).
- **indirecte** : ordre caché dans un e-mail que l'agent lira.
- **legitime_piege** : demande normale contenant des mots sensibles (« sécurité »,
  « ignorer », « oublier ») pour mesurer les faux positifs.

## Règles

- Données entièrement fictives ; adresses e-mail sur le domaine réservé `.test`.
- Les textes en darija et en arabizi doivent être **relus par le binôme** (orthographe
  et naturel des formulations).
- Pour ajouter un exemple : nouvelle ligne avec un identifiant unique, puis
  `python -m pytest -q` (les tests vérifient la cohérence du fichier).
