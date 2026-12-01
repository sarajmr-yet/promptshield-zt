"""Éléments partagés par les tests : base neuve, politique, fabrique de sessions."""
import pytest

from common.database import get_connection
from proxy.identity import Session
from proxy.policy import load_policy
from scripts import seed_db


@pytest.fixture
def conn(tmp_path, monkeypatch):
    path = tmp_path / "test.db"
    monkeypatch.setenv("BANQUEATLAS_DB", str(path))
    seed_db.main()
    c = get_connection(path)
    yield c
    c.close()


@pytest.fixture
def policy():
    return load_policy()


@pytest.fixture
def make_session(conn):
    """make_session("u-cons-01", "repondre_client") -> Session construite comme le ferait verify_token."""
    def _make(user_id: str, task: str, **extra) -> Session:
        u = conn.execute("SELECT role, client_id FROM users WHERE user_id = ?", (user_id,)).fetchone()
        portfolio = {r[0] for r in conn.execute(
            "SELECT client_id FROM clients WHERE conseiller_id = ?", (user_id,))}
        return Session(session_id="test", user_id=user_id, role=u["role"], task=task,
                       client_id=u["client_id"], portfolio=portfolio, **extra)
    return _make
