from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import pytest

from app.modules.discovery import service as discovery


class FakeResponse:
    def __init__(self, value: object, link: str = ""):
        self.body = value if isinstance(value, bytes) else json.dumps(value).encode()
        self.headers = {"Link": link}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, size: int) -> bytes:
        return self.body[:size]


def test_sslmate_discovery_normalizes_scopes_and_follows_bounded_pages(monkeypatch):
    requests = []
    responses = iter(
        [
            FakeResponse(
                [
                    {
                        "id": "issuance-1",
                        "dns_names": [
                            "WWW.Example.com",
                            "*.api.example.com",
                            "notexample.com",
                            "bad name.example.com",
                        ],
                        "cert_sha256": "abc123",
                        "not_before": "2026-01-01T00:00:00Z",
                    }
                ],
                '<https://api.certspotter.com/v1/issuances?after=issuance-1>; rel="next"',
            ),
            FakeResponse(
                [
                    {
                        "id": "issuance-2",
                        "dns_names": ["example.com", "outside.test"],
                    }
                ]
            ),
        ]
    )

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        return next(responses)

    monkeypatch.setattr(discovery, "urlopen", fake_urlopen)
    batch = discovery.discover_from_sslmate("Example.COM.")

    assert batch.pages_fetched == 2
    assert batch.has_more is False
    assert set(batch.evidence_by_hostname) == {
        "www.example.com",
        "api.example.com",
        "example.com",
    }
    assert batch.evidence_by_hostname["www.example.com"][0] == {
        "provider": "sslmate",
        "issuance_id": "issuance-1",
        "cert_sha256": "abc123",
        "not_before": "2026-01-01T00:00:00Z",
    }
    first_params = parse_qs(urlparse(requests[0][0].full_url).query)
    second_params = parse_qs(urlparse(requests[1][0].full_url).query)
    assert first_params["domain"] == ["example.com"]
    assert first_params["include_subdomains"] == ["true"]
    assert first_params["expand"] == ["dns_names"]
    assert second_params["after"] == ["issuance-1"]
    assert all(timeout == discovery.TIMEOUT_SECONDS for _, timeout in requests)


def test_sslmate_discovery_stops_at_page_cap_and_reports_partial_results(monkeypatch):
    requests = []

    def fake_urlopen(request, timeout):
        requests.append(request)
        page = len(requests)
        return FakeResponse(
            [{"id": f"issuance-{page}", "dns_names": [f"host{page}.example.com"]}],
            '<https://api.certspotter.com/v1/issuances?after=next>; rel="next"',
        )

    monkeypatch.setattr(discovery, "urlopen", fake_urlopen)
    batch = discovery.discover_from_sslmate("example.com")

    assert len(requests) == discovery.SSLMATE_MAX_PAGES
    assert batch.pages_fetched == discovery.SSLMATE_MAX_PAGES
    assert batch.has_more is True
    assert len(batch.evidence_by_hostname) == discovery.SSLMATE_MAX_PAGES


def test_sslmate_discovery_rejects_malformed_responses(monkeypatch):
    monkeypatch.setattr(discovery, "urlopen", lambda *_args, **_kwargs: FakeResponse({"bad": "shape"}))

    with pytest.raises(discovery.DiscoveryError, match="unexpected format"):
        discovery.discover_from_sslmate("example.com")


def test_crtsh_discovery_returns_only_names_with_source_record_provenance(monkeypatch):
    rows = [
        {"id": 101, "name_value": "*.www.example.com\nexample.com"},
        {"id": 102, "name_value": "notexample.com\noutside.test"},
    ]
    monkeypatch.setattr(discovery, "urlopen", lambda *_args, **_kwargs: FakeResponse(rows))

    batch = discovery.discover_from_certificate_transparency("example.com")

    assert set(batch.evidence_by_hostname) == {"www.example.com", "example.com"}
    assert batch.evidence_by_hostname["www.example.com"] == [
        {"provider": "crt.sh", "record_id": "101"}
    ]
    assert batch.pages_fetched == 1
    assert batch.has_more is False


def test_commoncrawl_discovery_uses_latest_index_and_stores_historical_host_evidence(
    monkeypatch,
):
    results = (
        json.dumps(
            {
                "url": "https://www.example.com/old/path",
                "timestamp": "20240102030405",
                "status": "200",
            }
        )
        + "\n"
        + json.dumps(
            {
                "url": "https://api.example.com/",
                "timestamp": "20230101000000",
                "status": "301",
            }
        )
        + "\n"
        + json.dumps(
            {
                "url": "https://notexample.com/",
                "timestamp": "20240102030405",
                "status": "200",
            }
        )
        + "\n"
    ).encode()
    responses = iter(
        [
            FakeResponse(
                [
                    {"id": "CC-MAIN-2026-03"},
                    {"id": "CC-MAIN-2026-11"},
                    {"id": "invalid"},
                ]
            ),
            FakeResponse(results),
        ]
    )
    requests = []

    def fake_urlopen(request, timeout):
        requests.append((request, timeout))
        return next(responses)

    monkeypatch.setattr(discovery, "urlopen", fake_urlopen)
    batch = discovery.discover_from_commoncrawl("example.com")

    assert set(batch.evidence_by_hostname) == {
        "www.example.com",
        "api.example.com",
    }
    assert batch.evidence_by_hostname["www.example.com"] == [
        {
            "provider": "commoncrawl",
            "collection_id": "CC-MAIN-2026-11",
            "evidence_type": "historical_url_host",
            "crawl_timestamp": "20240102030405",
            "archived_status": "200",
        }
    ]
    assert batch.pages_fetched == 1
    assert batch.has_more is False
    assert "CC-MAIN-2026-11-index" in requests[1][0].full_url
    params = parse_qs(urlparse(requests[1][0].full_url).query)
    assert params["url"] == ["example.com"]
    assert params["matchType"] == ["domain"]
    assert params["limit"] == [str(discovery.COMMONCRAWL_MAX_RECORDS)]
    assert all(timeout == discovery.TIMEOUT_SECONDS for _, timeout in requests)


def test_commoncrawl_discovery_marks_capped_result_partial(monkeypatch):
    monkeypatch.setattr(discovery, "COMMONCRAWL_MAX_RECORDS", 2)
    responses = iter(
        [
            FakeResponse([{"id": "CC-MAIN-2026-11"}]),
            FakeResponse(
                (
                    json.dumps({"url": "https://a.example.com/", "timestamp": "20260101"})
                    + "\n"
                    + json.dumps({"url": "https://b.example.com/", "timestamp": "20260102"})
                    + "\n"
                ).encode()
            ),
        ]
    )
    monkeypatch.setattr(
        discovery, "urlopen", lambda *_args, **_kwargs: next(responses)
    )

    batch = discovery.discover_from_commoncrawl("example.com")

    assert batch.has_more is True
    assert batch.pages_fetched == 1
