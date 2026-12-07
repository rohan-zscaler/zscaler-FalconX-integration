"""Finding or creating the CrowdStrike URL category."""
import json

import responses

import zscaler.zscaler as zs
from conftest import ZIA

CATEGORIES = f"{ZIA}/api/v1/urlCategories"


@responses.activate
def test_missing_category_is_created_without_an_id():
    responses.add(responses.GET, f"{CATEGORIES}?customOnly=true", json=[])
    responses.add(responses.POST, CATEGORIES, json={"id": "CUSTOM_09", "urls": ["mine.ppxxmr.com"],
                                                    "dbCategorizedUrls": []})
    result = zs.validate_category("live")
    category = result[0] if isinstance(result, tuple) else result
    assert category["id"] == "CUSTOM_09"
    sent = json.loads(responses.calls[1].request.body)
    assert "id" not in sent
    assert sent["configuredName"] == "CrowdStrike"
