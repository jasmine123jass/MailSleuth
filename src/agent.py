from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .cost_tracker import CostTracker
from .email_forensics import EmailEvidence
from .osint_tools import OSINTTools


class InvestigationAgent:
    """Bounded, evidence-led OSINT workflow. Never uploads the original email."""

    def __init__(self, tools: OSINTTools, tracker: CostTracker, max_tool_calls: int = 8) -> None:
        self.tools = tools
        self.tracker = tracker
        self.max_tool_calls = max(1, min(max_tool_calls, 12))
        self.trace: list[dict[str, str]] = []
        self.tool_calls = 0

    def _step(self, rationale: str, action: str, observation: str) -> None:
        self.trace.append({
            "time_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "decision": rationale,
            "action": action,
            "observation": observation,
        })

    def _can_call(self) -> bool:
        return self.tool_calls < self.max_tool_calls and self.tracker.within_budget

    def _call(self, rationale: str, action: str, fn: Any, *args: Any) -> dict[str, Any]:
        """Run one lookup, preserve errors, and record an audit-trace entry."""
        if not self._can_call():
            message = "Skipped: tool-call limit or estimated cost budget reached"
            self._step(rationale, action, message)
            return {"skipped": message}

        try:
            result = fn(*args)
        except Exception as exc:
            result = {"error": f"{type(exc).__name__}: {exc}"}

        if not isinstance(result, dict):
            result = {"data": result}

        # A provider-level skipped result is not a network request.
        if "skipped" not in result:
            self.tool_calls += 1

        if result.get("skipped"):
            observation = f"Skipped: {result['skipped']}"
        elif result.get("error"):
            observation = f"Lookup error: {result['error']}"
        else:
            observation = "Lookup completed; result recorded"

        self._step(rationale, action, observation)
        return result

    def investigate(self, evidence: EmailEvidence) -> dict[str, Any]:
        findings: dict[str, Any] = {
            "ip_enrichment": {},
            "domain_enrichment": {},
        }

        self._step(
            "Start with locally parsed evidence. Do not upload the email body or attachments.",
            "Identify sender domain and public IP candidates from Received headers",
            f"Found {len(evidence.received_ips)} public IP candidate(s); sender domain: {evidence.from_domain or 'not found'}",
        )

        if evidence.from_domain:
            domain = evidence.from_domain.strip().lower().rstrip(".")

            findings["domain_enrichment"]["dns"] = self._call(
                "Inspect public mail-routing and authentication records for the sender domain.",
                f"Query MX, SPF and DMARC DNS records for {domain}",
                self.tools.dns_records,
                domain,
            )
            findings["domain_enrichment"]["rdap"] = self._call(
                "Retrieve registration context; domain age or privacy protection alone is not proof of abuse.",
                f"Retrieve RDAP registration information for {domain}",
                self.tools.domain_rdap,
                domain,
            )
        else:
            self._step(
                "Domain enrichment requires a parsed sender domain.",
                "Skip DNS and RDAP lookups",
                "Skipped: no sender domain was extracted",
            )

        # Deduplicate IPs and inspect at most three public candidates.
        public_ips: list[str] = []
        for candidate in evidence.received_ips:
            ip_text = str(candidate).strip()
            if ip_text and ip_text not in public_ips:
                public_ips.append(ip_text)

        for ip_text in public_ips[:3]:
            ip_facts: dict[str, Any] = {}
            ip_facts["geolocation_asn"] = self._call(
                "Use country and ASN context to understand the network endpoint, not identify a person.",
                f"Look up IP geolocation and ASN for {ip_text}",
                self.tools.ip_geolocation,
                ip_text,
            )
            ip_facts["abuse_reputation"] = self._call(
                "Check community abuse reports; treat scores as signals, not proof.",
                f"Check AbuseIPDB reputation for {ip_text}",
                self.tools.abuse_ip_check,
                ip_text,
            )
            ip_facts["virustotal"] = self._call(
                "Use VirusTotal only when explicitly enabled and configured.",
                f"Retrieve VirusTotal IP intelligence for {ip_text}",
                self.tools.virustotal_ip_check,
                ip_text,
            )
            findings["ip_enrichment"][ip_text] = ip_facts

        score, reasons, severity = calculate_risk(evidence, findings)
        self._step(
            "Combine deterministic authentication checks and available IP reputation evidence. Missing data is not treated as a failed check.",
            "Calculate explainable heuristic risk score",
            f"Risk score: {score}/100 ({severity}); {len(reasons)} contributing signal(s)",
        )

        return {
            "risk_score": score,
            "severity": severity,
            "risk_reasons": reasons,
            "findings": findings,
            "trace": self.trace,
            "tool_calls": self.tool_calls,
            "completed_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }


def calculate_risk(evidence: EmailEvidence, findings: dict[str, Any]) -> tuple[int, list[dict[str, Any]], str]:
    """Explainable prioritisation heuristic, not a calibrated probability."""
    score = 0
    reasons: list[dict[str, Any]] = []

    def add(points: int, label: str, evidence_text: str) -> None:
        nonlocal score
        score += points
        reasons.append({"points": points, "signal": label, "evidence": evidence_text})

    for mechanism, status in (
        ("SPF", evidence.spf_status),
        ("DKIM", evidence.dkim_status),
        ("DMARC", evidence.dmarc_status),
    ):
        normalized = str(status).strip().lower()
        if normalized == "fail":
            add(20, f"{mechanism} failed", f"Parsed authentication result reports {mechanism}=fail")
        elif normalized in {"softfail", "permerror", "temperror"}:
            add(8, f"{mechanism} returned {normalized}", f"Parsed authentication result reports {mechanism}={normalized}")

    if evidence.reply_to_domain and evidence.from_domain and evidence.reply_to_domain.lower() != evidence.from_domain.lower():
        add(15, "Reply-To mismatch", f"From domain {evidence.from_domain} differs from Reply-To domain {evidence.reply_to_domain}")

    if evidence.return_path_domain and evidence.from_domain and evidence.return_path_domain.lower() != evidence.from_domain.lower():
        add(8, "Return-Path mismatch", f"From domain {evidence.from_domain} differs from Return-Path domain {evidence.return_path_domain}")

    for ip_text, facts in findings.get("ip_enrichment", {}).items():
        abuse = facts.get("abuse_reputation", {})
        if isinstance(abuse, dict):
            abuse_score = abuse.get("abuseConfidenceScore")
            if isinstance(abuse_score, (int, float)):
                if abuse_score >= 75:
                    add(25, "High IP abuse score", f"AbuseIPDB reports confidence score {abuse_score} for {ip_text}")
                elif abuse_score >= 25:
                    add(12, "Moderate IP abuse score", f"AbuseIPDB reports confidence score {abuse_score} for {ip_text}")

        vt = facts.get("virustotal", {})
        if isinstance(vt, dict):
            malicious = vt.get("malicious")
            if isinstance(malicious, int) and malicious > 0:
                add(25, "VirusTotal malicious detections", f"VirusTotal reports {malicious} malicious detection(s) for {ip_text}")

    score = min(100, score)
    severity = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    return score, reasons, severity
