from __future__ import annotations

import ipaddress
import re


_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(value: str) -> str:
    candidate = value.strip().rstrip(".")
    if not candidate or "://" in candidate or "/" in candidate or "*" in candidate:
        raise ValueError("Provide a bare, fully-qualified domain name.")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise ValueError("IP addresses are not supported as domain scopes.")

    try:
        normalized = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Domain name is not valid IDNA.") from exc

    labels = normalized.split(".")
    if len(normalized) > 253 or len(labels) < 2:
        raise ValueError("Provide a fully-qualified public domain name.")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError("Domain name contains an invalid label.")
    if labels[-1].isdigit():
        raise ValueError("Domain name must have a non-numeric top-level label.")
    return normalized


def is_within_domain(hostname: str, root_domain: str) -> bool:
    host = hostname.rstrip(".").lower()
    root = root_domain.rstrip(".").lower()
    return host == root or host.endswith(f".{root}")


def is_excluded(hostname: str, exclusions: list[str]) -> bool:
    return any(is_within_domain(hostname, excluded) for excluded in exclusions)
