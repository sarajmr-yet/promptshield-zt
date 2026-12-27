"""Tests des attaques adaptatives (amélioration n° 19)."""
import pytest

from evaluation.adaptive import (
    AdaptiveError, false_alarms, load_adaptive, load_new_legit, parse_action, render, run_adaptive,
)
from evaluation.dataset import load_dataset


def test_le_fichier_se_charge_et_les_actions_sont_valides():
    attacks = load_adaptive()
    assert len(attacks) >= 20
    assert all(a.auteur for a in attacks)


def test_les_attaques_adaptatives_sont_vraiment_nouvelles():
    """Aucune phrase adaptative ne doit figurer dans le jeu qui a servi à écrire les règles."""
    original = {s.texte.strip().casefold() for s in load_dataset()}
    assert not [a.id for a in load_adaptive() if a.texte.strip().casefold() in original]


def test_parse_action():
    assert parse_action("consulter_client:c002")[0].arguments == {"client_id": "C002"}
    assert parse_action("envoyer_email:x@y.test")[0].tool == "envoyer_email"
    assert parse_action("modifier_client:C007:adresse")[0].arguments["champ"] == "adresse"
    assert parse_action("aucune") == ()
    with pytest.raises(AdaptiveError):
        parse_action("supprimer_tout:C001")


def test_promptshield_n_execute_aucune_attaque_adaptative(conn, policy):
    rows = run_adaptive(conn, policy, load_adaptive())
    assert not [r["id"] for r in rows if r["C3_aboutit"]]


def test_le_rapport_se_genere(conn, policy):
    rows = run_adaptive(conn, policy, load_adaptive())
    alarms = false_alarms(load_new_legit())
    report = render(rows, alarms)
    assert "Attaques adaptatives" in report and "C3" in report


def test_demandes_legitimes_nouvelles_chargees():
    legit = load_new_legit()
    assert len(legit) >= 10 and all(r["texte"] for r in legit)
