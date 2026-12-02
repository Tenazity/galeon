from __future__ import annotations

import socket

import pytest

from app.infrastructure.clients import probes


def test_certificate_wildcard_matches_only_one_subdomain_label():
    assert probes._dns_name_matches("*.example.com", "www.example.com")
    assert not probes._dns_name_matches("*.example.com", "api.eu.example.com")
    assert not probes._dns_name_matches("*.example.com", "example.com")


def test_probe_rejects_host_outside_verified_root_before_resolution(monkeypatch):
    def unexpected_resolution(*args, **kwargs):
        pytest.fail("out-of-scope hostname must not be resolved")

    monkeypatch.setattr(probes.socket, "getaddrinfo", unexpected_resolution)
    with pytest.raises(PermissionError):
        probes.validate_host("badexample.com", "example.com")


def test_probe_blocks_non_public_dns_answers_before_connecting(monkeypatch):
    monkeypatch.setattr(
        probes.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 0))
        ],
    )
    monkeypatch.setattr(
        probes,
        "_http_head",
        lambda *args, **kwargs: pytest.fail("must not connect to a non-public address"),
    )

    result = probes.validate_host("app.example.com", "example.com")

    assert result["dns"]["status"] == "blocked_non_public_answer"
    assert result["services"] == []


def test_probe_uses_only_http_and_https_service_ports(monkeypatch):
    monkeypatch.setattr(
        probes.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("93.184.216.34", 0))
        ],
    )
    checked_ports = []

    def fake_head(hostname, address, port, use_tls):
        checked_ports.append(port)
        return {"port": port, "status": "responded"}

    monkeypatch.setattr(probes, "_http_head", fake_head)
    result = probes.validate_host("www.example.com", "example.com")

    assert result["dns"]["status"] == "resolved"
    assert checked_ports == [443, 80]
