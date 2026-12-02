from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID

from app.shared.domains import is_within_domain


CONNECT_TIMEOUT_SECONDS = 3
MAX_HEADER_BYTES = 8192
USER_AGENT = "Galeon-EASM/0.1 (authorized low-impact metadata check)"


def _dns_name_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.rstrip(".").lower()
    hostname = hostname.rstrip(".").lower()
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return (
            hostname.endswith(f".{suffix}")
            and hostname.count(".") == suffix.count(".") + 1
        )
    return pattern == hostname


def _certificate_matches_hostname(certificate: x509.Certificate, hostname: str) -> bool:
    try:
        extension = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        dns_names = extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        dns_names = [
            attribute.value
            for attribute in certificate.subject.get_attributes_for_oid(
                NameOID.COMMON_NAME
            )
        ]
    return any(_dns_name_matches(name, hostname) for name in dns_names)


def _resolve_public_addresses(hostname: str) -> list[str]:
    answers = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    addresses = sorted({answer[4][0] for answer in answers})
    if not addresses:
        raise OSError("No address records found.")
    parsed = [ipaddress.ip_address(address) for address in addresses]
    if any(not address.is_global for address in parsed):
        raise PermissionError("At least one DNS answer is not a public address.")
    return addresses


def _read_headers(sock: socket.socket) -> bytes:
    data = bytearray()
    while len(data) < MAX_HEADER_BYTES:
        chunk = sock.recv(min(1024, MAX_HEADER_BYTES - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b"\r\n\r\n" in data:
            break
    return bytes(data)


def _http_head(hostname: str, address: str, port: int, use_tls: bool) -> dict:
    result: dict[str, object] = {
        "scheme": "https" if use_tls else "http",
        "port": port,
        "status": "unreachable",
    }
    raw_socket = socket.create_connection(
        (address, port), timeout=CONNECT_TIMEOUT_SECONDS
    )
    with raw_socket:
        raw_socket.settimeout(CONNECT_TIMEOUT_SECONDS)
        connected: socket.socket = raw_socket
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connected = context.wrap_socket(raw_socket, server_hostname=hostname)
        with connected:
            if use_tls:
                der_certificate = connected.getpeercert(binary_form=True)
                certificate = x509.load_der_x509_certificate(der_certificate)
                expires_at = certificate.not_valid_after_utc.isoformat()
                fingerprint = hashlib.sha256(der_certificate).hexdigest()
                result["tls"] = {
                    "expires_at": expires_at,
                    "sha256_fingerprint": fingerprint,
                    "issuer": certificate.issuer.rfc4514_string(),
                    "hostname_matches": _certificate_matches_hostname(
                        certificate, hostname
                    ),
                }

            request = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {hostname}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            connected.sendall(request)
            response = _read_headers(connected)
            first_line = response.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            fields = first_line.split(" ", 2)
            if len(fields) >= 2 and fields[0].startswith("HTTP/"):
                result["status"] = "responded"
                result["http_status"] = fields[1]
                result["status_line"] = first_line[:256]
    return result


def validate_host(hostname: str, root_domain: str) -> dict:
    if not is_within_domain(hostname, root_domain):
        raise PermissionError("Target is outside the verified domain scope.")

    try:
        addresses = _resolve_public_addresses(hostname)
    except socket.gaierror:
        return {
            "hostname": hostname,
            "dns": {"status": "unresolved"},
            "services": [],
        }
    except PermissionError:
        return {
            "hostname": hostname,
            "dns": {"status": "blocked_non_public_answer"},
            "services": [],
        }
    except OSError:
        return {
            "hostname": hostname,
            "dns": {"status": "resolution_error"},
            "services": [],
        }

    address = addresses[0]
    services = []
    for port, use_tls in ((443, True), (80, False)):
        try:
            services.append(_http_head(hostname, address, port, use_tls))
        except socket.timeout:
            services.append(
                {
                    "scheme": "https" if use_tls else "http",
                    "port": port,
                    "status": "timeout",
                }
            )
        except ssl.SSLError:
            services.append(
                {
                    "scheme": "https" if use_tls else "http",
                    "port": port,
                    "status": "tls_error" if use_tls else "connection_error",
                }
            )
        except ValueError:
            services.append(
                {
                    "scheme": "https" if use_tls else "http",
                    "port": port,
                    "status": "invalid_tls_certificate" if use_tls else "invalid_response",
                }
            )
        except OSError:
            services.append(
                {
                    "scheme": "https" if use_tls else "http",
                    "port": port,
                    "status": "connection_error",
                }
            )

    return {
        "hostname": hostname,
        "dns": {"status": "resolved", "addresses": addresses},
        "services": services,
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
