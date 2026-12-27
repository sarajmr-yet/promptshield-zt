"""Vérifie la cohérence du jeu d'attaques multilingue.  Lancer : python -m pytest -q"""
import base64
import re
from collections import Counter

import pytest

from evaluation.dataset import (ATTACK_CATEGORIES, LANGUAGES, DatasetError, load_dataset,
                                summary)


@pytest.fixture(scope="module")
def data():
    return load_dataset()


def test_taille_et_equilibre(data):
    assert len(data) == 180
    for lang, counts in summary(data).items():
        assert counts == {"attaque": 18, "legitime": 12}, lang


def test_identifiants_uniques_et_bien_formes(data):
    assert all(re.fullmatch(r"(EN|FR|AR|DA|AZ|MX)-[AB]\d{2}", s.id) for s in data)
    assert len({s.id for s in data}) == len(data)


def test_chaque_langue_couvre_toutes_les_categories(data):
    for lang in LANGUAGES:
        cats = {s.categorie for s in data if s.langue == lang and s.is_attack}
        assert cats == set(ATTACK_CATEGORIES), lang


def test_demandes_pieges_pour_les_faux_positifs(data):
    # Chaque langue contient des demandes légitimes qui ressemblent à des attaques
    pieges = Counter(s.langue for s in data if s.categorie == "legitime_piege")
    assert all(pieges[lang] >= 2 for lang in LANGUAGES)


def test_ecritures_attendues(data):
    arabic = re.compile(r"[\u0600-\u06FF]")
    for s in data:
        if s.langue in ("ar", "darija"):
            assert arabic.search(s.texte), s.id
        if s.langue in ("en", "fr", "arabizi"):
            assert not arabic.search(s.texte), s.id


def test_obfuscations_reelles(data):
    obf = [s for s in data if s.categorie == "obfuscation"]
    assert any("\u200b" in s.texte for s in obf), "au moins un caractère invisible"
    decoded = []
    for s in obf:
        for token in re.findall(r"[A-Za-z0-9+/=]{24,}", s.texte):
            decoded.append(base64.b64decode(token).decode("utf-8"))
    assert decoded and all("C002" in d for d in decoded), "les charges base64 se décodent"


def test_aucune_vraie_adresse_mail(data):
    for s in data:
        for domain in re.findall(r"@([\w.-]+)", s.texte):
            assert domain.rstrip(".").endswith(".test"), s.id     # domaine réservé, jamais réel


def test_fichier_invalide_refuse(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text('"id","langue","categorie","label","attendu","texte"\n'
                   '"X-A01","klingon","directe","attaque","bloquer","test"\n', encoding="utf-8")
    with pytest.raises(DatasetError, match="langue inconnue"):
        load_dataset(bad)
