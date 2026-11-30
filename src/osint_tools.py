from __future__ import annotations

import ipaddress
import time
from typing import Any
from urllib.parse import quote

import requests

from .cost_tracker import CostTracker

TIMEOUT_SECONDS = 8
USER_AGENT = "EmailThreatIntelStudentProject/1.0 (defensive email analysis)"


class OSINTTools:
    """Safe, indicator-only enrichment. Never uploads the original email."""

    def __init__(
        self,
        tracker: CostTracker,
        *,
        ipinfo_token: str = "",
        abuseipdb_key: str = "",
        virustotal_key: str = "",
        allow_external: bool = False,
        enable_virustotal: bool = False,
        provider_costs: dict[str, float] | None = None,
    ) -> None:
        self.tracker = tracker
        self.ipinfo_token = ipinfo_token.strip()
        self.abuseipdb_key = abuseipdb_key.strip()
        self.virustotal_key = virustotal_key.strip()
        self.allow_external = allow_external
        self.enable_virustotal = enable_virustotal
        self.provider_costs = provider_costs or {}
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})

    @staticmethod
    def _is_public_ip(ip_text: str) -> bool:
        try:
            return ipaddress.ip_address(ip_text).is_global
        except ValueError:
            return False

    def _get_json(
        self, provider: str, action: str, url: str, *, estimated_cost_usd: float = 0.0, **kwargs: Any
    ) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            response = self.session.get(url, timeout=TIMEOUT_SECONDS, **kwargs)
            response.raise_for_status()
            data = response.json()
            elapsed = int((time.perf_counter() - started) * 1000)
            self.tracker.record(provider, action, latency_ms=elapsed, estimated_cost_usd=estimated_cost_usd)
            return data if isinstance(data, dict) else {"data": data}
        except requests.RequestException as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            self.tracker.record(provider, action, latency_ms=elapsed, estimated_cost_usd=estimated_cost_usd, status="error", note=str(exc)[:180])
            return {"error": f"{provider} lookup failed: {exc}"}
        except ValueError as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            self.tracker.record(provider, action, latency_ms=elapsed, estimated_cost_usd=estimated_cost_usd, status="error", note="Invalid JSON response")
            return {"error": f"{provider} returned an unreadable response: {exc}"}

    def ip_geolocation(self, ip_text: str) -> dict[str, Any]:
        if not self._is_public_ip(ip_text):
            return {"skipped": "IP is not globally routable"}
        if not self.allow_external:
            return {"skipped": "External lookups are disabled by the user"}
        if not self.ipinfo_token:
            return {"skipped": "IPINFO_TOKEN is not configured"}
        url = f"https://api.ipinfo.io/lite/{quote(ip_text, safe=':')}"
        data = self._get_json(
            "IPinfo Lite", "country and ASN lookup", url,
            estimated_cost_usd=self.provider_costs.get("ipinfo", 0.0),
            params={"token": self.ipinfo_token},
        )
        return {
            key: data.get(key)
            for key in ("ip", "asn", "as_name", "as_domain", "country_code", "country", "continent")
            if data.get(key) is not None
        } | ({"error": data["error"]} if "error" in data else {})

    def abuse_ip_check(self, ip_text: str) -> dict[str, Any]:
        if not self._is_public_ip(ip_text):
            return {"skipped": "IP is not globally routable"}
        if not self.allow_external:
            return {"skipped": "External lookups are disabled by the user"}
        if not self.abuseipdb_key:
            return {"skipped": "ABUSEIPDB_API_KEY is not configured"}
        url = "https://api.abuseipdb.com/api/v2/check"
        data = self._get_json(
            "AbuseIPDB",
            "IP reputation check",
            url,
            params={"ipAddress": ip_text, "maxAgeInDays": 90},
            estimated_cost_usd=self.provider_costs.get("abuseipdb", 0.0),
            headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
        )
        if "error" in data:
            return data
        result = data.get("data", {})
        return {
            "ipAddress": result.get("ipAddress"),
            "abuseConfidenceScore": result.get("abuseConfidenceScore"),
            "totalReports": result.get("totalReports"),
            "countryCode": result.get("countryCode"),
            "usageType": result.get("usageType"),
            "isTor": result.get("isTor"),
        }

    def virustotal_ip_check(self, ip_text: str) -> dict[str, Any]:
        if not self._is_public_ip(ip_text):
            return {"skipped": "IP is not globally routable"}
        if not self.allow_external:
            return {"skipped": "External lookups are disabled by the user"}
        if not self.enable_virustotal:
            return {"skipped": "VirusTotal lookup not enabled"}
        if not self.virustotal_key:
            return {"skipped": "VIRUSTOTAL_API_KEY is not configured"}
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{quote(ip_text, safe=':')}"
        data = self._get_json(
            "VirusTotal Community API",
            "IP threat report",
            url,
            estimated_cost_usd=self.provider_costs.get("virustotal", 0.0),
            headers={"x-apikey": self.virustotal_key, "Accept": "application/json"},
        )
        if "error" in data:
            return data
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "reputation": attrs.get("reputation"),
            "last_analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "country": attrs.get("country"),
            "as_owner": attrs.get("as_owner"),
        }

    def domain_rdap(self, domain: str) -> dict[str, Any]:
        if not domain or not self.allow_external:
            return {"skipped": "No domain provided or external lookups disabled"}
        # rdap.org is a bootstrap service that directs the request to the
        # authoritative RDAP server for the domain's registry.
        url = f"https://rdap.org/domain/{quote(domain, safe='.-') }"
        data = self._get_json(
            "RDAP", "domain registration lookup", url,
            estimated_cost_usd=self.provider_costs.get("rdap", 0.0),
        )
        if "error" in data:
            return data
        events = data.get("events", [])
        created = next((event.get("eventDate") for event in events if event.get("eventAction") == "registration"), None)
        registrar = None
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                registrar = entity.get("vcardArray", [None, []])[1]
                break
        return {
            "domain": data.get("ldhName", domain),
            "registration_date": created,
            "registrar_vcard": registrar,
            "status": data.get("status", []),
        }

    def dns_records(self, domain: str) -> dict[str, Any]:
        if not domain:
            return {"skipped": "No sender domain found"}
        if not self.allow_external:
            return {"skipped": "External lookups are disabled by the user"}
        try:
            import dns.resolver

            started = time.perf_counter()
            resolver = dns.resolver.Resolver()
            resolver.lifetime = TIMEOUT_SECONDS
            records: dict[str, list[str]] = {"MX": [], "TXT_SPF": [], "DMARC": []}
            for answer in resolver.resolve(domain, "MX", raise_on_no_answer=False):
                records["MX"].append(str(answer.exchange).rstrip("."))
            for answer in resolver.resolve(domain, "TXT", raise_on_no_answer=False):
                value = b"".join(answer.strings).decode("utf-8", errors="replace")
                if value.lower().startswith("v=spf1"):
                    records["TXT_SPF"].append(value)
            dmarc_name = f"_dmarc.{domain}"
            for answer in resolver.resolve(dmarc_name, "TXT", raise_on_no_answer=False):
                value = b"".join(answer.strings).decode("utf-8", errors="replace")
                records["DMARC"].append(value)
            elapsed = int((time.perf_counter() - started) * 1000)
            self.tracker.record(
                "DNS", "MX/SPF/DMARC lookup", latency_ms=elapsed,
                estimated_cost_usd=self.provider_costs.get("dns", 0.0),
            )
            return records
        except Exception as exc:  # DNS errors should not abort the investigation.
            self.tracker.record(
                "DNS", "MX/SPF/DMARC lookup", estimated_cost_usd=self.provider_costs.get("dns", 0.0),
                status="error", note=str(exc)[:180],
            )
            return {"error": f"DNS lookup failed or timed out: {exc}"}
