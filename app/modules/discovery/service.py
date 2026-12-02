from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

from app.shared.domains import is_within_domain, normalize_domain


MAX_RESPONSE_BYTES = 2_000_000
TIMEOUT_SECONDS = 12
SSLMATE_MAX_PAGES = 3
COMMONCRAWL_MAX_RECORDS = 1000
COMMONCRAWL_COLLECTIONS_URL = "https://index.commoncrawl.org/collinfo.json"
_NEXT_LINK = re.compile(r'<[^>]+>;\s*rel="?next"?')
_COMMONCRAWL_COLLECTION_ID = re.compile(r"CC-MAIN-\d{4}-\d{2}")


class DiscoveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class PassiveDiscoveryBatch:
    evidence_by_hostname: dict[str, list[dict[str, str]]]
    pages_fetched: int
    has_more: bool


def discover_from_certificate_transparency(root_domain: str) -> PassiveDiscoveryBatch:
    query = urlencode({"q": f"%.{root_domain}", "output": "json"})
    request = Request(
        f"https://crt.sh/?{query}",
        headers={"User-Agent": "Galeon-EASM/0.1 (authorized asset inventory)"},
    )
    try:
        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except (TimeoutError, URLError, OSError) as exc:
        raise DiscoveryError("Certificate-transparency lookup failed.") from exc
    if len(body) > MAX_RESPONSE_BYTES:
        raise DiscoveryError("Certificate-transparency response exceeded the size limit.")
    try:
        rows = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiscoveryError("Certificate-transparency response was not valid JSON.") from exc
    if not isinstance(rows, list):
        raise DiscoveryError("Certificate-transparency response had an unexpected format.")

    evidence_by_hostname: dict[str, list[dict[str, str]]] = {}
    evidence_truncated = False
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name_value"), str):
            continue
        evidence = {"provider": "crt.sh"}
        record_id = row.get("id")
        if isinstance(record_id, (int, str)):
            evidence["record_id"] = str(record_id)
        for candidate in row["name_value"].splitlines():
            candidate = candidate.strip().removeprefix("*.")
            try:
                hostname = normalize_domain(candidate)
            except ValueError:
                continue
            if is_within_domain(hostname, root_domain):
                records = evidence_by_hostname.setdefault(hostname, [])
                if evidence not in records and len(records) < 20:
                    records.append(evidence)
                elif evidence not in records:
                    evidence_truncated = True
    return PassiveDiscoveryBatch(
        evidence_by_hostname=evidence_by_hostname,
        pages_fetched=1,
        has_more=evidence_truncated,
    )


def discover_from_sslmate(root_domain: str) -> PassiveDiscoveryBatch:
    """Query SSLMate's CT index, keeping bounded, source-attributed evidence."""
    root_domain = normalize_domain(root_domain)
    evidence_by_hostname: dict[str, list[dict[str, str]]] = {}
    after: str | None = None
    pages_fetched = 0
    has_more = False
    evidence_truncated = False

    while pages_fetched < SSLMATE_MAX_PAGES:
        params = {
            "domain": root_domain,
            "include_subdomains": "true",
            "expand": "dns_names",
        }
        if after is not None:
            params["after"] = after
        request = Request(
            f"https://api.certspotter.com/v1/issuances?{urlencode(params)}",
            headers={"User-Agent": "Galeon-EASM/0.1 (authorized asset inventory)"},
        )
        try:
            with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
                link_header = response.headers.get("Link", "")
        except (TimeoutError, URLError, OSError) as exc:
            raise DiscoveryError("SSLMate certificate-transparency lookup failed.") from exc
        if len(body) > MAX_RESPONSE_BYTES:
            raise DiscoveryError("SSLMate response exceeded the size limit.")
        try:
            rows = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DiscoveryError("SSLMate response was not valid JSON.") from exc
        if not isinstance(rows, list):
            raise DiscoveryError("SSLMate response had an unexpected format.")

        pages_fetched += 1
        for row in rows:
            if not isinstance(row, dict):
                continue
            issuance_id = row.get("id")
            names = row.get("dns_names")
            if not isinstance(names, list):
                continue
            evidence = {"provider": "sslmate"}
            if isinstance(issuance_id, str):
                evidence["issuance_id"] = issuance_id
            for key in ("cert_sha256", "not_before", "not_after"):
                value = row.get(key)
                if isinstance(value, str):
                    evidence[key] = value
            for candidate in names:
                if not isinstance(candidate, str):
                    continue
                try:
                    hostname = normalize_domain(candidate.strip().removeprefix("*."))
                except ValueError:
                    continue
                if not is_within_domain(hostname, root_domain):
                    continue
                records = evidence_by_hostname.setdefault(hostname, [])
                if evidence not in records and len(records) < 20:
                    records.append(evidence)
                elif evidence not in records:
                    evidence_truncated = True

        has_more = bool(_NEXT_LINK.search(link_header))
        if not has_more:
            break
        if pages_fetched == SSLMATE_MAX_PAGES:
            break
        if not rows or not isinstance(rows[-1], dict):
            raise DiscoveryError("SSLMate pagination response was incomplete.")
        after_value = rows[-1].get("id")
        if not isinstance(after_value, str) or not after_value:
            raise DiscoveryError("SSLMate pagination cursor was missing.")
        after = after_value

    return PassiveDiscoveryBatch(
        evidence_by_hostname=evidence_by_hostname,
        pages_fetched=pages_fetched,
        has_more=has_more or evidence_truncated,
    )


def discover_from_commoncrawl(root_domain: str) -> PassiveDiscoveryBatch:
    """Find bounded historical URL hosts from the latest Common Crawl index."""
    root_domain = normalize_domain(root_domain)
    headers = {"User-Agent": "Galeon-EASM/0.1 (authorized asset inventory)"}
    try:
        with urlopen(
            Request(COMMONCRAWL_COLLECTIONS_URL, headers=headers),
            timeout=TIMEOUT_SECONDS,
        ) as response:
            collection_body = response.read(MAX_RESPONSE_BYTES + 1)
    except (TimeoutError, URLError, OSError) as exc:
        raise DiscoveryError("Common Crawl collection lookup failed.") from exc
    if len(collection_body) > MAX_RESPONSE_BYTES:
        raise DiscoveryError("Common Crawl collection list exceeded the size limit.")
    try:
        collections = json.loads(collection_body)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DiscoveryError("Common Crawl collection list was not valid JSON.") from exc
    if not isinstance(collections, list) or not collections:
        raise DiscoveryError("Common Crawl collection list had an unexpected format.")

    collection_ids = [
        row.get("id")
        for row in collections
        if isinstance(row, dict)
        and isinstance(row.get("id"), str)
        and _COMMONCRAWL_COLLECTION_ID.fullmatch(row["id"])
    ]
    if not collection_ids:
        raise DiscoveryError("Common Crawl collection identifier was invalid.")
    collection_id = max(collection_ids)

    query = urlencode(
        {
            "url": root_domain,
            "matchType": "domain",
            "output": "json",
            "limit": str(COMMONCRAWL_MAX_RECORDS),
            "fl": "url,timestamp,status",
        }
    )
    index_url = (
        f"https://index.commoncrawl.org/{collection_id}-index?{query}"
    )
    try:
        with urlopen(Request(index_url, headers=headers), timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except (TimeoutError, URLError, OSError) as exc:
        raise DiscoveryError("Common Crawl index lookup failed.") from exc
    if len(body) > MAX_RESPONSE_BYTES:
        raise DiscoveryError("Common Crawl response exceeded the size limit.")

    evidence_by_hostname: dict[str, list[dict[str, str]]] = {}
    lines = body.splitlines()
    evidence_truncated = False
    for line in lines:
        if not line:
            continue
        try:
            row = json.loads(line)
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(row, dict) or not isinstance(row.get("url"), str):
            continue
        try:
            candidate = normalize_domain(urlsplit(row["url"]).hostname or "")
        except ValueError:
            continue
        if not is_within_domain(candidate, root_domain):
            continue
        evidence = {
            "provider": "commoncrawl",
            "collection_id": collection_id,
            "evidence_type": "historical_url_host",
        }
        timestamp = row.get("timestamp")
        if isinstance(timestamp, str):
            evidence["crawl_timestamp"] = timestamp
        status = row.get("status")
        if isinstance(status, str):
            evidence["archived_status"] = status
        records = evidence_by_hostname.setdefault(candidate, [])
        if evidence not in records and len(records) < 20:
            records.append(evidence)
        elif evidence not in records:
            evidence_truncated = True

    return PassiveDiscoveryBatch(
        evidence_by_hostname=evidence_by_hostname,
        pages_fetched=1,
        has_more=len(lines) >= COMMONCRAWL_MAX_RECORDS or evidence_truncated,
    )
