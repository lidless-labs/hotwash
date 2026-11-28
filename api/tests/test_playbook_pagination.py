"""Pagination behavior for the playbook library endpoint."""

from __future__ import annotations

import pytest


CONTENT = "# Triage\n\n## Review\n\nCheck the alert.\n"


def _headers(api_key):
    return {"X-API-Key": api_key}


def _create(client, api_key, title, category, tag):
    return client.post(
        "/api/playbooks",
        headers=_headers(api_key),
        json={
            "title": title,
            "category": category,
            "tags": [tag],
            "content_markdown": CONTENT,
        },
    )


def test_playbook_pages_cover_filtered_and_unfiltered_results(client, api_key, temp_db):
    for index in range(7):
        response = _create(client, api_key, f"Needle Library {index:02}", "Incident Response", "paged")
        assert response.status_code == 201, response.text
    for index in range(2):
        response = _create(client, api_key, f"Other Library {index:02}", "Vulnerability", "other")
        assert response.status_code == 201, response.text

    filters = [
        {},
        {"category": "Incident Response"},
        {"tag": "paged"},
        {"search": "Needle"},
    ]
    for filter_params in filters:
        base_params = {"sort": "title", "order": "asc", **filter_params}
        expected_response = client.get(
            "/api/playbooks", headers=_headers(api_key), params={**base_params, "limit": 500}
        )
        assert expected_response.status_code == 200
        expected = expected_response.json()
        assert len(expected) > 3

        found = []
        for offset in range(0, len(expected), 3):
            response = client.get(
                "/api/playbooks",
                headers=_headers(api_key),
                params={**base_params, "limit": 3, "offset": offset},
            )
            assert response.status_code == 200
            assert int(response.headers["X-Total-Count"]) == len(expected)
            found.extend(response.json())

        assert [item["id"] for item in found] == [item["id"] for item in expected]


@pytest.mark.parametrize("limit", [0, 501])
def test_playbook_limit_must_be_between_one_and_five_hundred(client, api_key, limit):
    response = client.get("/api/playbooks", headers=_headers(api_key), params={"limit": limit})
    assert response.status_code == 422


def test_playbook_total_header_is_exposed_to_the_web_origin(client, api_key):
    response = client.get(
        "/api/playbooks?limit=1",
        headers={**_headers(api_key), "Origin": "http://localhost:5177"},
    )
    assert response.status_code == 200
    assert response.headers["access-control-expose-headers"] == "X-Total-Count"
