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
