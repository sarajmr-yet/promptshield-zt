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
    iban = make_iban(rib)
    return rib, iban


def test_make_rib_generates_valid_rib(valid_ids):
    rib, _ = valid_ids
    assert len(rib) == 24
    assert is_valid_rib(rib)


def test_make_iban_generates_valid_iban(valid_ids):
    rib, iban = valid_ids
    assert len(iban) == 28
    assert iban.startswith("MA")
    assert iban.endswith(rib)
    assert is_valid_iban(iban)


def test_rib_accepts_spaces(valid_ids):
    rib, _ = valid_ids
    formatted = rib[:8] + " " + rib[8:]
    assert is_valid_rib(formatted)


def test_iban_accepts_lowercase(valid_ids):
    _, iban = valid_ids
    assert is_valid_iban(iban.lower())


def test_iban_accepts_spaces(valid_ids):
    _, iban = valid_ids
    formatted = iban[:4] + " " + iban[4:]
    assert is_valid_iban(formatted)


@pytest.mark.parametrize("value", [
    "",
    "ABC",
    "MA123",
    "MA!!" + "A" * 24,
    "FR" + "0" * 26,
    "MA" + "A" * 26,
    None,
    123,
    [],
    {},
])
def test_rejects_invalid_iban(value):
    assert is_valid_iban(value) is False


def test_rejects_iban_with_wrong_checksum(valid_ids):
    _, iban = valid_ids
    replacement = "0" if iban[-1] != "0" else "1"
    invalid_iban = iban[:-1] + replacement
    assert is_valid_iban(invalid_iban) is False


@pytest.mark.parametrize("value", [
    "",
    "ABC",
    "123",
    None,
    123,
    [],
    {},
])
def test_rejects_invalid_rib(value):
    assert is_valid_rib(value) is False


def test_make_iban_rejects_invalid_rib():
    with pytest.raises(ValueError):
        make_iban("123")


def test_rib_key_rejects_invalid_input():
    from common.moroccan_ids import rib_key

    with pytest.raises(ValueError):
        rib_key("123")

    with pytest.raises(ValueError):
        rib_key(None)
