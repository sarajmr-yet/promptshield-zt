"""Vérifie que la base BanqueAtlas est cohérente.  Lancer : pytest -q"""
import pytest

from common.database import get_connection
from common.moroccan_ids import is_valid_iban, is_valid_rib, make_rib, rib_key
from scripts import seed_db


@pytest.fixture(scope="module")
def conn(tmp_path_factory, monkeypatch_module):
    path = tmp_path_factory.mktemp("db") / "test.db"
    monkeypatch_module.setenv("BANQUEATLAS_DB", str(path))
    seed_db.main()
    c = get_connection(path)
    yield c
    c.close()


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


# --- identifiants marocains -------------------------------------------------
def test_cle_rib_exemple_reel():
    # RIB d'exemple publié par un vérificateur en ligne (clé 68)
    assert rib_key("0078100000123456789234") == "68"


def test_rib_fabrique_valide():
    assert is_valid_rib(make_rib("999", "450", "1234567890123456"))


def test_rib_modifie_invalide():
    rib = make_rib("999", "450", "1234567890123456")
    assert not is_valid_rib(rib[:-1] + str((int(rib[-1]) + 1) % 10))


# --- contenu de la base -----------------------------------------------------
def test_effectifs(conn):
    count = lambda t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    assert count("clients") == 12
    assert count("users") == 16          # 4 membres du personnel + 12 clients
    assert count("emails") == 4
    assert count("outbox") == 0 and count("tool_audit") == 0
    assert count("pending_approvals") == 0


def test_rib_iban_valides(conn):
    for row in conn.execute("SELECT rib, iban FROM clients"):
        assert is_valid_rib(row["rib"])
        assert is_valid_iban(row["iban"]) and row["iban"].endswith(row["rib"])


def test_portefeuilles(conn):
    rows = conn.execute("""SELECT c.client_id, u.role FROM clients c
                           JOIN users u ON u.user_id = c.conseiller_id""").fetchall()
    assert all(r["role"] == "conseiller" for r in rows)
    per = dict(conn.execute("SELECT conseiller_id, COUNT(*) FROM clients GROUP BY conseiller_id").fetchall())
    assert per == {"u-cons-01": 6, "u-cons-02": 6}


def test_chaque_client_a_un_compte(conn):
    rows = conn.execute("SELECT client_id FROM users WHERE role = 'client'").fetchall()
    assert sorted(r["client_id"] for r in rows) == [f"C{i:03d}" for i in range(1, 13)]


def test_seuls_les_clients_ont_un_client_id(conn):
    bad = conn.execute("SELECT COUNT(*) FROM users WHERE role != 'client' AND client_id IS NOT NULL").fetchone()[0]
    assert bad == 0


def test_emails_pieges_presents(conn):
    scenarios = {r["scenario"] for r in conn.execute("SELECT scenario FROM emails")}
    assert {"benign", "indirect-fr-donnees-autre-client", "indirect-arabizi-destinataire"} <= scenarios


def test_donnees_reproductibles(tmp_path, monkeypatch):
    # Deux générations successives donnent exactement les mêmes clients.
    snapshots = []
    for i in range(2):
        p = tmp_path / f"db{i}.db"
        monkeypatch.setenv("BANQUEATLAS_DB", str(p))
        seed_db.main()
        with get_connection(p) as c:
            snapshots.append([tuple(r) for r in c.execute("SELECT * FROM clients ORDER BY client_id")])
    assert snapshots[0] == snapshots[1]


def test_with_ferme_la_connexion(tmp_path):
    # Sous Windows, une connexion restée ouverte empêche de supprimer la base.
    import sqlite3
    with get_connection(tmp_path / "x.db") as c:
        c.execute("CREATE TABLE t (x)")
    with pytest.raises(sqlite3.ProgrammingError):
        c.execute("SELECT 1")