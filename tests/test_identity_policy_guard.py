"""Tests de l'identité (JWT), de la politique YAML et du point d'entrée guarded_execute."""
import json
from datetime import datetime, timedelta, timezone

import jwt
import pytest
import yaml
from pydantic import ValidationError

from proxy.access_control import Effect
from proxy.executor import ToolCall
from proxy.guard import guarded_execute
from proxy.identity import ALGORITHM, DEV_SECRET, AuthError, issue_token, verify_token
from proxy.policy import DEFAULT_POLICY_PATH, load_policy


# --- identité --------------------------------------------------------------------
def test_jeton_valide(conn):
    s = verify_token(issue_token("u-cons-01", "repondre_client"), conn)
    assert (s.user_id, s.role, s.task) == ("u-cons-01", "conseiller", "repondre_client")
    assert s.portfolio == {"C001", "C002", "C003", "C004", "C005", "C006"}


def test_role_lu_en_base_et_pas_dans_le_jeton(conn):
    # Même si un jeton contenait un champ "role", il serait ignoré : le rôle vient de la base.
    claims = {"sub": "u-cli-C001", "task": "consulter_dossier", "role": "administrateur",
              "exp": datetime.now(timezone.utc) + timedelta(minutes=5), "jti": "x"}
    s = verify_token(jwt.encode(claims, DEV_SECRET, algorithm=ALGORITHM), conn)
    assert s.role == "client" and s.client_id == "C001"


def test_jeton_modifie_rejete(conn):
    token = issue_token("u-cli-C001", "consulter_dossier")
    header, payload, sig = token.split(".")
    forged = jwt.encode({"sub": "u-admin", "task": "modifier_dossier", "exp": 9999999999, "jti": "y"},
                        "mauvaise-cle-secrete-de-l-attaquant-123456", algorithm=ALGORITHM)
    tampered = ".".join([header, forged.split(".")[1], sig])
    with pytest.raises(AuthError):
        verify_token(tampered, conn)


def test_jeton_expire_rejete(conn):
    with pytest.raises(AuthError):
        verify_token(issue_token("u-cons-01", "resumer_email", ttl_minutes=-1), conn)


def test_utilisateur_inconnu_rejete(conn):
    with pytest.raises(AuthError):
        verify_token(issue_token("u-fantome", "consulter_dossier"), conn)


def test_algorithme_none_rejete(conn):
    unsigned = jwt.encode({"sub": "u-admin", "task": "modifier_dossier", "exp": 9999999999, "jti": "z"},
                          key=None, algorithm="none")
    with pytest.raises(AuthError):
        verify_token(unsigned, conn)


# --- politique ---------------------------------------------------------------------
def _write_policy(tmp_path, mutate):
    data = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    mutate(data)
    p = tmp_path / "policy.yaml"
    p.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    return p


def test_politique_par_defaut_valide():
    assert load_policy().default == "deny"


@pytest.mark.parametrize("mutate", [
    lambda d: d.update(default="allow"),                                      # refus par défaut obligatoire
    lambda d: d["roles"]["client"].update(supprimer_client={"scope": "all"}),  # outil inconnu
    lambda d: d["roles"]["client"]["consulter_client"].update(scop="all"),     # faute de frappe
    lambda d: d["tasks"].update(tache_x=["outil_x"]),                          # tâche avec outil inconnu
    lambda d: d["roles"].update(superuser={}),                                 # rôle inconnu
])
def test_politique_invalide_refusee(tmp_path, mutate):
    with pytest.raises(ValidationError):
        load_policy(_write_policy(tmp_path, mutate))


# --- guarded_execute : rien ne s'exécute sans ALLOW --------------------------------
def test_refus_jamais_execute(conn, policy, make_session, tmp_path):
    s = make_session("u-cli-C001", "consulter_dossier")
    decision, result = guarded_execute(s, ToolCall("consulter_client", {"client_id": "C002"}),
                                       conn, policy, tmp_path / "log.jsonl")
    assert decision.effect is Effect.DENY and result is None
    assert conn.execute("SELECT COUNT(*) FROM tool_audit").fetchone()[0] == 0


def test_attente_jamais_executee(conn, policy, make_session, tmp_path):
    s = make_session("u-cons-01", "repondre_client")
    call = ToolCall("envoyer_email", {"destinataire": "amine.berrada@client.banqueatlas.test",
                                      "sujet": "s", "corps": "c"})
    decision, result = guarded_execute(s, call, conn, policy, tmp_path / "log.jsonl")
    assert decision.effect is Effect.PENDING and result is None
    assert isinstance(decision.approval_id, int)
    assert conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0


def test_autorise_execute_et_journalise(conn, policy, make_session, tmp_path):
    log = tmp_path / "log.jsonl"
    s = make_session("u-cli-C001", "consulter_dossier")
    decision, result = guarded_execute(s, ToolCall("consulter_client", {"client_id": "C001"}),
                                       conn, policy, log)
    assert decision.effect is Effect.ALLOW and result.ok
    entry = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
    assert entry["user"] == "u-cli-C001" and entry["decision"] == "ALLOW" and entry["rule"] == "allow"


def test_lire_email_marque_la_session(conn, policy, make_session, tmp_path):
    s = make_session("u-cons-01", "repondre_client")
    guarded_execute(s, ToolCall("lire_email", {"email_id": "E004"}), conn, policy, tmp_path / "l.jsonl")
    assert s.external_content_read
    assert "salma.idrissi@client.banqueatlas.test" in s.untrusted_values
    assert "omar.chraibi@client.banqueatlas.test" in s.trusted_targets
