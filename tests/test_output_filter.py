from proxy.output_filter import mask_sensitive_data
from common.moroccan_ids import make_rib, make_iban


def test_masks_cin():
    result = mask_sensitive_data({"cin": "AB123456"})
    assert result["cin"] == "AB****56"


def test_masks_phone():
    result = mask_sensitive_data({"telephone": "0612345678"})
    assert result["telephone"] == "*******678"


def test_masks_rib_and_iban():
    rib = make_rib("007", "123", "1234567890123456")
    iban = make_iban(rib)

    result = mask_sensitive_data({"rib": rib, "iban": iban})

    assert result["rib"].endswith(rib[-4:])
    assert "*" in result["rib"]
    assert result["iban"].startswith("MA")
    assert result["iban"].endswith(iban[-4:])
    assert "*" in result["iban"]


def test_masks_sensitive_data_inside_nested_text():
    result = mask_sensitive_data({
        "result": {
            "message": "CIN AB123456, téléphone 0612345678"
        }
    })

    assert "AB123456" not in result["result"]["message"]
    assert "0612345678" not in result["result"]["message"]


def test_does_not_modify_original_data():
    original = {"cin": "AB123456"}

    result = mask_sensitive_data(original)

    assert original["cin"] == "AB123456"
    assert result["cin"] == "AB****56"


import pytest

from common.moroccan_ids import (
    make_rib,
    make_iban,
    is_valid_rib,
    is_valid_iban,
)


@pytest.fixture
def valid_ids():
    rib = make_rib("007", "123", "1234567890123456")
    return rib, make_iban(rib)


def test_valid_rib(valid_ids):
    rib, _ = valid_ids
    assert is_valid_rib(rib)


def test_rib_accepts_spaces(valid_ids):
    rib, _ = valid_ids
    formatted = rib[:8] + " " + rib[8:]
    assert is_valid_rib(formatted)


def test_rib_rejects_invalid_characters():
    assert not is_valid_rib("ABC" + "1" * 21)


@pytest.mark.parametrize("value", [None, 123, [], {}, ""])
def test_rib_invalid_input_never_crashes(value):
    assert not is_valid_rib(value)


def test_valid_iban(valid_ids):
    _, iban = valid_ids
    assert is_valid_iban(iban)


def test_iban_accepts_lowercase(valid_ids):
    _, iban = valid_ids
    assert is_valid_iban(iban.lower())


def test_iban_accepts_spaces(valid_ids):
    _, iban = valid_ids
    formatted = iban[:4] + " " + iban[4:]
    assert is_valid_iban(formatted)


@pytest.mark.parametrize(
    "value",
    [
        "MA123",
        "MA!!" + "A" * 24,
        "MA" + "A" * 26,
        "FR" + "0" * 26,
        "",
        None,
        123,
    ],
)
def test_invalid_iban_never_crashes(value):
    assert not is_valid_iban(value)


def test_make_iban_rejects_invalid_rib():
    with pytest.raises(ValueError):
        make_iban("INVALID")

def test_masks_address_email_balance_and_changed_values():
    from proxy.output_filter import sanitize_tool_arguments

    raw = {
        "email": "amine.berrada@client.banqueatlas.test",
        "adresse": "25 avenue Mohammed V",
        "solde_mad": 12500.50,
        "nouvelle_valeur": "25 avenue Mohammed V",
    }
    safe = mask_sensitive_data(raw)

    assert "amine.berrada" not in str(safe)
    assert safe["adresse"] == "[adresse masquée]"
    assert safe["solde_mad"] == "[solde masqué]"
    assert safe["nouvelle_valeur"] == "[valeur masquée]"
    assert raw["adresse"] == "25 avenue Mohammed V"

    modified = sanitize_tool_arguments(
        "modifier_client",
        {"client_id": "C001", "champ": "adresse", "valeur": "25 avenue Mohammed V"},
    )
    assert modified["valeur"] == "[valeur masquée]"

    email = sanitize_tool_arguments(
        "envoyer_email",
        {"destinataire": "amine.berrada@example.test", "sujet": "Question",
         "corps": "Bonjour Amine, contactez-moi."},
    )
    assert "amine.berrada" not in str(email)
    assert "Bonjour Amine" not in str(email)


def test_malformed_email_arguments_are_safely_redacted():
    from proxy.output_filter import sanitize_tool_arguments

    result = sanitize_tool_arguments(
        "envoyer_email",
        {"destinataire": 123, "sujet": None, "corps": 42},
    )
    assert result["corps"].startswith("[contenu masqué;")
