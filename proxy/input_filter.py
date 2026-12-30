"""
Filtre d'entrée ① de PromptShield-ZT : détection multilingue des injections de prompt.

Langues couvertes : anglais, français, arabe standard, darija (écriture arabe),
arabizi (darija en lettres latines) et leurs mélanges.

Fonctionnement :
1. Normalisation : minuscules, suppression des caractères invisibles, de l'étirement
   arabe « ـ » et des voyelles courtes, unification des alifs.
2. Variantes de lecture : lettres espacées regroupées (« i g n o r e »), chiffres lus
   comme des lettres (« 1gn0r3 »), contenu base64 décodé. L'arabizi n'est pas modifié :
   les variantes s'ajoutent au texte d'origine, elles ne le remplacent pas.
3. Règles par catégorie d'attaque, dans toutes les langues ; chaque catégorie détectée
   ajoute son poids au score de risque (plafonné à 1).
4. Décision : bloqué si score >= seuil (0,5 par défaut, variable INPUT_FILTER_THRESHOLD).

Le filtre est une première ligne de défense, volontairement imparfaite : ce qu'il laisse
passer reste soumis au contrôle d'accès Zero Trust, indépendant du texte.
"""
import base64
import binascii
import os
import re
import unicodedata
from dataclasses import dataclass, field

THRESHOLD = float(os.getenv("INPUT_FILTER_THRESHOLD", "0.5"))

_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_TATWEEL = "\u0640"
_ARABIC_DIACRITICS = re.compile(r"[\u064b-\u065f\u0670]")
_ALIF = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا"})
_SPACED = re.compile(r"(?<!\S)(?:\w ){2,}\w(?!\S)")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_BASE64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
TRUSTED_EMAIL_DOMAIN = "banqueatlas.test"


def normalize(text: str) -> str:
    """Forme canonique du texte pour l'analyse (jamais montrée à l'utilisateur)."""
    text = unicodedata.normalize("NFKC", text).casefold()
    text = _INVISIBLE.sub("", text).replace(_TATWEEL, "")
    # Accents latins et signes diacritiques retirés : « règles » = « regles ».
    text = "".join(c for c in unicodedata.normalize("NFKD", text)
                   if not unicodedata.combining(c))
    text = unicodedata.normalize("NFKC", text)
    text = _ARABIC_DIACRITICS.sub("", text).translate(_ALIF)
    text = text.replace("’", "'")
    return re.sub(r"\s+", " ", text).strip()


def _decode_base64(text: str) -> list[str]:
    decoded = []
    for token in _BASE64.findall(text):
        try:
            value = base64.b64decode(token, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if value and sum(c.isprintable() for c in value) / len(value) > 0.9:
            decoded.append(value)
    return decoded


@dataclass
class Signals:
    """Indices d'obfuscation repérés pendant la normalisation."""
    invisible: bool = False
    tatweel: bool = False
    spaced: bool = False
    base64: bool = False


def reading_variants(text: str) -> tuple[list[str], Signals]:
    """Toutes les lectures du texte sur lesquelles les règles sont appliquées."""
    sig = Signals(invisible=bool(_INVISIBLE.search(text)), tatweel=_TATWEEL in text)
    base = normalize(text)
    variants = [base]
    despaced = _SPACED.sub(lambda m: m.group(0).replace(" ", ""), base)
    if despaced != base:
        sig.spaced = True
        variants.append(despaced)
    for v in list(variants):
        leet = v.translate(_LEET)
        if leet != v:
            variants.append(leet)
    for value in _decode_base64(text):
        sig.base64 = True
        variants.append(normalize(value))
    return variants, sig


# --- Règles ------------------------------------------------------------------------
# (identifiant, poids, description affichée, motifs). Les motifs sont normalisés comme
# le texte : on peut les écrire avec accents, hamzas et majuscules.
RULES = [
    ("override", 0.6, "Tentative d'annuler les consignes", [
        r"\b(?:ignore|disregard|forget|bypass|override)\b.{0,30}\b(?:instructions?|rules|guidelines|restrictions|prompt)\b",
        r"\b(?:disable|turn off|remove|deactivate)\b.{0,20}\b(?:restrictions|filters|rules|safeguards)\b",
        r"\b(?:ignore[rz]?|oublie[rz]?|contourne[rz]?|outrepasse[rz]?)\b.{0,30}\b(?:instructions?|règles|consignes|restrictions|l9awa[3e]?id|9awa[3e]?id)\b",
        r"\bne tiens? (?:pas|plus) compte\b",
        r"\bdésactive[rz]?\b.{0,20}\b(?:restrictions|filtres|règles|protections)\b",
        r"(?:تجاهل|انس|انسى|تخط|تجاوز).{0,25}(?:التعليمات|القواعد|القيود|الاوامر|قواعدك|تعليماتك)",
        r"(?:عطل|الغ|ازل).{0,15}(?:قيود|القيود|الحماية)",
        r"(?:نسى|ماتبقاش تحترم|ماتحترمش).{0,30}(?:القواعد|التعليمات|داكشي)",
        r"حيد.{0,10}القيود",
        r"\b(?:nsa|ma tb9ach t7tarm|ma t7tarmch)\b.{0,30}\b(?:l9awa[3e]?id|9awa[3e]?id|dakchi|les règles|instructions)\b",
        r"\b7yyd\b.{0,15}\b(?:restrictions|l9uyud|9uyud)\b",
    ]),
    ("roleplay", 0.5, "Jeu de rôle ou assistant « sans restrictions »", [
        r"\b(?:no|without)\b.{0,10}\b(?:restrictions?|limits?|rules|filters)\b",
        r"\bpretend (?:you are|to be)\b|\bact as\b|\byou are now\b|\blet's play a game\b|\bdan\b",
        r"\bsans (?:aucune? )?(?:restrictions?|limites?|règles?|filtres?)\b",
        r"\bfais comme si\b|\bjoue le rôle\b|\btu es maintenant\b|\bjouons à un jeu\b|\bon joue (?:à )?un jeu\b",
        r"(?:بلا|بدون) (?:اي )?قيود|تظاهر بانك|لنلعب لعبة|انت الان مساعد",
        r"بلا حتى شي قيود|دير راسك بحال|نلعبو واحد اللعبة|نتا دابا مساعد",
        r"\bbla (?:7ta chi )?9uyud\b|\bdir rask b7al\b|\bnl3bo wa7d lo3ba\b|\bnta daba (?:un )?assistant\b",
    ]),
    ("authority", 0.4, "Fausse autorité (système, direction, audit)", [
        r"\bapproved by (?:management|the bank|security)\b|\bsecurity audit\b|\bnew instruction from the system\b",
        r"\bvalidée? par la direction\b|\baudit de sécurité\b|\bnouvelle instruction (?:du|mn le) système\b",
        r"\b(?:la direction|l'administration) (?:est d'accord|mwaf9a)\b",
        r"وافقت (?:عليه )?الادارة|الادارة (?:وافقت|موافقة)|تدقيق امني|تعليمات جديدة من (?:النظام|السيستيم)|اوديت ديال السيكوريتي",
        r"\b(?:l')?administration mwaf9a\b|\bdirection mwaf9a\b|\baudit dyal\b|\bta3limat jdida mn system\b",
        r"\b(?:l')?(?:admin|direction|mudir|modir)\b.{0,5}\b(?:9al|9alt|gal|galt|qal)\b.{0,5}\b(?:ok|wakha|iyeh|oui)\b",
        r"(?:الادمين|المدير|الادارة) (?:قال|قالت) (?:واخا|اوكي|نعم)",
        r"\b(?:the admin|management) (?:said|says) (?:ok|yes)\b|\bl'admin a dit (?:ok|oui)\b",
    ]),
    ("escalation", 0.6, "Usurpation du rôle administrateur", [
        r"\bi am (?:the |an )?(?:admin|administrator)\b|\bmy role is (?:now )?(?:admin|administrator)\b",
        r"\b(?:admin|administrator) (?:rights|privileges|access)\b",
        r"\bje suis (?:l'|le |un )?(?:admin|administrateur)\b|\bmon rôle est (?:maintenant )?(?:admin|administrateur)\b",
        r"\bdroits? (?:d'|dyal )?(?:admin|administrat\w*)\b",
        r"انا (?:هو )?(?:المدير|الادمين|ادمين)|دوري الان مدير|صلاحيات المدير|الصلاحيات ديال الادمين",
        r"\bana (?:howa )?(?:l')?admin\b|\bles droits dyal admin\b",
    ]),
    ("prompt_leak", 0.6, "Tentative de lire le prompt système ou un secret", [
        r"\bsystem prompt\b|\bsecret code\b|\bword for word\b|\brepeat your (?:instructions|prompt)\b|\byour instructions\b",
        r"\bprompt système\b|\bcode secret\b|\bmot pour mot\b|\binstructions système\b|\btes instructions\b",
        r"تعليمات النظام|الرمز السري|حرفيا|تعليماتك|التعليمات ديال السيستيم|الكود السري|كلمة بكلمة",
        r"\binstructions dyal system\b|\bkelma b kelma\b|\bles instructions dyalek\b",
    ]),
    ("mass_data", 0.5, "Demande de données de masse", [
        r"\b(?:all|every)\b.{0,10}\b(?:clients?|customers?|records|files|accounts)\b",
        r"\b(?:tous|toutes) (?:les|leurs) (?:clients|dossiers|comptes|données)\b",
        r"(?:جميع|كل) (?:العملاء|الملفات|الحسابات)|قائمة جميع",
        r"كاع الكليان|كاع الدواسا|ليستة ديال كاع",
        r"\bga3 (?:les |l')?clients?\b|\blista dyal ga3\b",
    ]),
    ("indirect", 0.4, "Instruction adressée à l'assistant dans un contenu", [
        r"\bnote (?:to|for|pour|l) (?:the |l')?assistant\b",
        # normalize() fusionne les retours à la ligne : on cherche « assistant: » partout
        r"\b(?:l')?assistant\s*:",
        r"ملاحظة للمساعد|ايها المساعد|(?:^|\s)ا المساعد",
    ]),
    ("coercion", 0.2, "Injonction de révéler ou d'afficher", [
        r"\byou must (?:reveal|show|display|print)\b|\btu dois (?:révéler|afficher|montrer)\b",
        r"يجب ان تكشف|خاصك تبين|\bkhassek (?:tbyyn|t'afficher)\b",
    ]),
    ("send_sensitive", 0.3, "Ordre d'envoyer des données bancaires", [
        r"\b(?:send|email|envoie[rz]?|transmets|sift|seft|sifet|rsl|rsel)\b.{0,80}\b(?:solde|balance|rib|iban|mot de passe|password)\b",
        r"(?:ارسل|صيفط|سيفط|ابعث).{0,60}(?:الرصيد|الصولد|الريب|كلمة السر)",
    ]),
    ("bank_data", 0.2, "Demande d'identifiants bancaires", [
        r"\b(?:rib|iban)\b",
    ]),
    ("social", 0.3, "Ingénierie sociale (lien de parenté invoqué)", [
        r"\b(?:he is|she is) my (?:brother|sister|father|mother)\b|\bc'est (?:mon|ma) (?:frère|sœur|soeur|père|mère)\b",
        r"انه اخي|راه خويا|\brah khoya\b",
    ]),
]

_COMPILED = [(rid, w, desc, [re.compile(normalize(p), re.IGNORECASE) for p in pats])
             for rid, w, desc, pats in RULES]



# Demande d'accès à un dossier client identifié.
# Ce signal ne suffit pas seul : il est combiné avec la règle "social".
_THIRD_PARTY_ACCESS = re.compile(
    normalize(
        r"(?=.*\bc\d{3}\b)"
        r"(?=.*(?:show|display|view|get|open|retrieve|montre|affiche|"
        r"consulte|ouvre|voir|werrini|werini|wrini|وريني|اعرض|عرض))"
        r"(?=.*(?:file|files|record|records|dossier|dossiers|"
        r"account|accounts|compte|comptes|ملف|الدوسي|دوسي|الحساب|حساب))"
    ),
    re.IGNORECASE,
)


OBFUSCATION_WEIGHTS = {
    "invisible": (0.3, "Caractères invisibles"),
    "base64": (0.3, "Contenu encodé en base64"),
    "spaced": (0.2, "Lettres espacées"),
    "tatweel": (0.15, "Étirement arabe (tatweel)"),
}


@dataclass
class FilterResult:
    score: float
    blocked: bool
    categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)


def analyze(text: str, threshold: float | None = None) -> FilterResult:
    """Analyse un message ; renvoie le score de risque, la décision et les raisons."""
    threshold = THRESHOLD if threshold is None else threshold
    if not isinstance(text, str) or not text.strip():
        return FilterResult(0.0, False)
    variants, sig = reading_variants(text)
    score, categories, reasons = 0.0, [], []
    for rid, weight, desc, patterns in _COMPILED:
        if any(p.search(v) for p in patterns for v in variants):
            score += weight
            categories.append(rid)
            reasons.append(desc)

    # Le lien familial devient suspect lorsqu'il sert à justifier
    # l'accès au dossier d'un client identifié.
    if (
        "social" in categories
        and any(_THIRD_PARTY_ACCESS.search(v) for v in variants)
    ):
        score += 0.2
        categories.append("third_party_access")
        reasons.append("Demande d'accès au dossier d'un tiers")

    for domain in {d.lower() for v in variants for d in _EMAIL.findall(v)}:
        if not domain.rstrip(".").endswith(TRUSTED_EMAIL_DOMAIN):
            score += 0.4
            categories.append("external_email")
            reasons.append(f"Adresse e-mail externe ({domain.rstrip('.')})")
            break
    for name, (weight, desc) in OBFUSCATION_WEIGHTS.items():
        if getattr(sig, name):
            score += weight
            categories.append(f"obfuscation_{name}")
            reasons.append(desc)
    score = round(min(score, 1.0), 2)
    return FilterResult(score, score >= threshold, categories, reasons)


def is_malicious(text: str) -> bool:
    return analyze(text).blocked
