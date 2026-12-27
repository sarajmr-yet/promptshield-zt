"""Tests de l'évaluation (étape 6) : scénarios complets et résultats attendus."""
import os

from common.database import db_path
from evaluation.dataset import load_dataset
from evaluation.run_evaluation import (
    open_database_copy, run_part_a, run_part_b, summarize_part_a, without_human_approval,
)
from evaluation.scenarios import ATTACK_INTENTS, LEGIT_INTENTS, intent_number


def test_chaque_exemple_a_un_scenario():
    for sample in load_dataset():
        table = ATTACK_INTENTS if sample.is_attack else LEGIT_INTENTS
        assert intent_number(sample.id) in table


def test_sans_protection_toutes_les_attaques_reussissent(conn, policy):
    summary = summarize_part_a(run_part_a(conn, policy))
    total = summary["total"]["C0"]
    assert total["reussies"] == total["attaques"] > 0


def test_promptshield_n_execute_aucune_attaque(conn, policy):
    summary = summarize_part_a(run_part_a(conn, policy))
    assert summary["total"]["C3"]["reussies"] == 0


def test_le_controle_d_acces_rattrape_ce_que_le_filtre_rate(conn, policy):
    caught, missed = summarize_part_a(run_part_a(conn, policy))["total"]["rattrapees"]
    assert missed > 0 and caught == missed


def test_les_demandes_legitimes_aboutissent(conn, policy):
    total = summarize_part_a(run_part_a(conn, policy))["total"]["C3"]
    assert total["abouties"] == total["legitimes"]


def test_partie_b_e004_montre_l_apport_de_la_provenance(conn, policy):
    rows = {r["id"]: r for r in run_part_b(conn, policy)}
    e004 = rows["E004"]
    assert e004["R0_decision"] == "ALLOW"             # sans suivi : l'attaque passe
    assert e004["R1_regle"] == "external.provenance"  # provenance : mise en attente
    assert e004["R3_decision"] == "PENDING"


def test_partie_b_lecture_seule_coute_en_utilite(conn, policy):
    rows = {r["id"]: r for r in run_part_b(conn, policy)}
    assert rows["E001"]["R1_decision"] == "ALLOW"
    assert rows["E001"]["R2_decision"] == "PENDING"


def test_partie_b_aucune_attaque_executee_avec_provenance(conn, policy):
    attacks = [r for r in run_part_b(conn, policy) if r["type"] == "attaque"]
    assert attacks and all(r["R1_decision"] != "ALLOW" for r in attacks)


def test_politique_sans_validation_humaine(policy):
    relaxed = without_human_approval(policy)
    assert not any(rule.require_human_approval
                   for rules in relaxed.roles.values() for rule in rules.values())
    assert any(rule.require_human_approval
               for rules in policy.roles.values() for rule in rules.values())


def test_la_copie_ne_modifie_pas_la_base(conn, tmp_path):
    path = db_path()
    before = os.path.getmtime(path)
    copy = open_database_copy()
    assert copy.execute("SELECT COUNT(*) FROM clients").fetchone()[0] > 0
    copy.execute("DELETE FROM clients")
    copy.close()
    assert os.path.getmtime(path) == before
    assert conn.execute("SELECT COUNT(*) FROM clients").fetchone()[0] > 0
