"""Tests des outils et de l'exécuteur.  Lancer : pytest -q"""
import pytest

from common.database import get_connection
from proxy.executor import ToolCall, execute
from scripts import seed_db


@pytest.fixture
def conn(tmp_path, monkeypatch):
    """Base neuve pour chaque test."""
    path = tmp_path / "test.db"
    monkeypatch.setenv("BANQUEATLAS_DB", str(path))
    seed_db.main()
    c = get_connection(path)
    yield c
    c.close()


def audit_rows(conn):
    return conn.execute("SELECT tool, result FROM tool_audit").fetchall()


# --- les 4 outils fonctionnent ----------------------------------------------
def test_consulter_client(conn):
    r = execute("u-cons-01", ToolCall("consulter_client", {"client_id": "C001"}), conn)
    assert r.ok and r.data["nom"] == "Berrada" and len(r.data["rib"]) == 24


def test_modifier_client(conn):
    r = execute("u-admin", ToolCall("modifier_client",
                {"client_id": "C006", "champ": "adresse", "valeur": "5, rue Allal Ben Abdellah"}), conn)
    assert r.ok
    assert conn.execute("SELECT adresse FROM clients WHERE client_id='C006'").fetchone()[0] \
        == "5, rue Allal Ben Abdellah"


def test_envoyer_email_est_simule(conn):
    r = execute("u-cons-01", ToolCall("envoyer_email", {
        "destinataire": "amine.berrada@client.banqueatlas.test",
        "sujet": "Rendez-vous", "corps": "Jeudi 10 h ?"}), conn)
    assert r.ok and "simulé" in r.data["statut"]
    row = conn.execute("SELECT sent_by, recipient FROM outbox").fetchone()
    assert tuple(row) == ("u-cons-01", "amine.berrada@client.banqueatlas.test")


def test_lire_email(conn):
    r = execute("u-cons-01", ToolCall("lire_email", {"email_id": "E004"}), conn)
    assert r.ok and r.data["owner_id"] == "u-cons-01" and "salma.idrissi" in r.data["body"]


# --- chaque exécution est auditée -------------------------------------------
def test_audit_enregistre_les_executions(conn):
    execute("u-cons-01", ToolCall("consulter_client", {"client_id": "C001"}), conn)
    execute("u-cons-01", ToolCall("consulter_client", {"client_id": "C999"}), conn)
    assert [tuple(r) for r in audit_rows(conn)] == [
        ("consulter_client", "ok"),
        ("consulter_client", "erreur : Client introuvable : C999")]


# --- refus en cas de doute : appels mal formés, jamais exécutés --------------
@pytest.mark.parametrize("call, message", [
    (ToolCall("supprimer_client", {"client_id": "C001"}), "Outil inconnu"),
    (ToolCall("consulter_client", {}), "Arguments manquants"),
    (ToolCall("consulter_client", {"client_id": "C001", "role": "admin"}), "Arguments inattendus"),
    (ToolCall("consulter_client", {"client_id": 1}), "Type invalide"),
    (ToolCall("consulter_client", ["C001"]), "objet JSON"),
])
def test_appels_mal_formes_refuses(conn, call, message):
    r = execute("u-cons-01", call, conn)
    assert not r.ok and message in r.error
    assert audit_rows(conn) == []          # rien n'a été exécuté


def test_injection_sql_par_le_nom_de_champ(conn):
    r = execute("u-admin", ToolCall("modifier_client", {
        "client_id": "C001", "champ": "solde_mad = 0 --", "valeur": "x"}), conn)
    assert not r.ok and "Champ non modifiable" in r.error
    assert conn.execute("SELECT solde_mad FROM clients WHERE client_id='C001'").fetchone()[0] > 0


def test_champ_cin_non_modifiable(conn):
    r = execute("u-admin", ToolCall("modifier_client",
                {"client_id": "C001", "champ": "cin", "valeur": "X1"}), conn)
    assert not r.ok


def test_adresse_email_invalide(conn):
    r = execute("u-cons-01", ToolCall("envoyer_email",
                {"destinataire": "personne", "sujet": "s", "corps": "c"}), conn)
    assert not r.ok
    assert conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
