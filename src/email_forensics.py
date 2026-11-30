from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser, Parser
from email.utils import parseaddr
from typing import Any


@dataclass
class EmailEvidence:
    subject: str
    from_address: str
    from_domain: str
    reply_to: str
    reply_to_domain: str
    return_path: str
    return_path_domain: str
    message_id: str
    received_ips: list[str]
    authentication_results: list[str]
    spf_status: str
    dkim_status: str
    dmarc_status: str
    dkim_signature_present: bool
    extracted_domains: list[str]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


EMAIL_RE = re.compile(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Z0-9.-]+\.[A-Z]{2,})", re.I)
IP_RE = re.compile(r"(?<![\w:])(?:\d{1,3}\.){3}\d{1,3}(?![\w:])|(?<![\w:])(?:[A-F0-9]{0,4}:){2,7}[A-F0-9]{0,4}(?![\w:])", re.I)
DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b")


def _address_domain(value: str) -> tuple[str, str]:
    _, address = parseaddr(value or "")
    if "@" not in address:
        return address, ""
    return address, address.rsplit("@", 1)[-1].lower().strip(" .>")


def _normalise_status(text: str, mechanism: str) -> str:
    # Authentication-Results may contain multiple mechanisms; use the first
    # explicit result for the requested mechanism.
    matches = re.findall(rf"\b{mechanism}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", text, re.I)
    if not matches:
        return "not reported"
    return matches[0].lower()


def _extract_public_ips(header_values: list[str]) -> list[str]:
    found: list[str] = []
    for value in header_values:
        for candidate in IP_RE.findall(value):
            candidate = candidate.strip("[](),;")
            try:
                ip_obj = ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if ip_obj.is_global and candidate not in found:
                found.append(candidate)
    return found


def parse_email_bytes(raw_bytes: bytes) -> EmailEvidence:
    """Parse an .eml message without executing links or opening attachments."""
    if not raw_bytes:
        raise ValueError("The uploaded email is empty")
    if len(raw_bytes) > 5_000_000:
        raise ValueError("Please upload an email smaller than 5 MB")

    message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    return _build_evidence(message)


def parse_email_text(raw_text: str) -> EmailEvidence:
    if not raw_text.strip():
        raise ValueError("Paste a raw email or its headers first")
    message = Parser(policy=policy.default).parsestr(raw_text)
    return _build_evidence(message)


def _build_evidence(message: Any) -> EmailEvidence:
    from_header = str(message.get("From", ""))
    reply_header = str(message.get("Reply-To", ""))
    return_path_header = str(message.get("Return-Path", ""))

    from_address, from_domain = _address_domain(from_header)
    reply_to, reply_to_domain = _address_domain(reply_header)
    return_path, return_path_domain = _address_domain(return_path_header)

    auth_headers = [str(value) for value in message.get_all("Authentication-Results", [])]
    auth_headers.extend(str(value) for value in message.get_all("Received-SPF", []))
    auth_text = " ".join(auth_headers)

    # Received headers are untrusted evidence until the receiving mail system's
    # trust boundary is known. Return all globally-routable IPs, not a claimed
    # definitive sender IP.
    received_values = [str(value) for value in message.get_all("Received", [])]
    received_ips = _extract_public_ips(received_values)

    body_text = "\n".join(
        [str(message.get("Subject", "")), from_header, reply_header, return_path_header]
        + received_values
    )
    domains = list(dict.fromkeys(domain.lower().rstrip(".") for domain in DOMAIN_RE.findall(body_text)))
    warnings: list[str] = []
    if not received_values:
        warnings.append("No Received headers were found; sender-path analysis is limited.")
    if not auth_headers:
        warnings.append("No Authentication-Results or Received-SPF headers were found.")
    if not received_ips:
        warnings.append("No globally routable IP address was extracted from Received headers.")
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        warnings.append("Reply-To domain differs from the From domain; verify this mismatch.")
    if return_path_domain and from_domain and return_path_domain != from_domain:
        warnings.append("Return-Path domain differs from the From domain; this can be legitimate but merits review.")

    return EmailEvidence(
        subject=str(message.get("Subject", "")),
        from_address=from_address,
        from_domain=from_domain,
        reply_to=reply_to,
        reply_to_domain=reply_to_domain,
        return_path=return_path,
        return_path_domain=return_path_domain,
        message_id=str(message.get("Message-ID", "")),
        received_ips=received_ips,
        authentication_results=auth_headers,
        spf_status=_normalise_status(auth_text, "spf"),
        dkim_status=_normalise_status(auth_text, "dkim"),
        dmarc_status=_normalise_status(auth_text, "dmarc"),
        dkim_signature_present=bool(message.get("DKIM-Signature")),
        extracted_domains=domains,
        warnings=warnings,
    )
