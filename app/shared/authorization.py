from __future__ import annotations

import secrets
from datetime import datetime, timezone

import dns.exception
import dns.resolver


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds")


def verify_dns_challenge(domain: str, challenge: str) -> bool:
    name = f"_galeon-verification.{domain}"
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=4)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return False
    except dns.exception.DNSException:
        raise
    for answer in answers:
        value = b"".join(answer.strings).decode("utf-8", errors="replace")
        if secrets.compare_digest(value, challenge):
            return True
    return False


def new_challenge() -> str:
    return secrets.token_urlsafe(24)
