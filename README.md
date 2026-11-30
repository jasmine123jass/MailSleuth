# MailSleuth — AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence

A defensive, student-friendly ReAct-style email investigation prototype. It parses email headers locally, extracts public IP/domain indicators, enriches them with optional OSINT services, assigns an explainable heuristic risk score, displays the investigation trace, and evaluates operational/API cost.

## What it does

1. Accepts an `.eml` / `.txt` file or pasted raw email/header content.
2. Parses `From`, `Reply-To`, `Return-Path`, `Received`, `Authentication-Results`, `Received-SPF`, `DKIM-Signature`, and `Message-ID`.
3. Extracts globally routable IP candidates from `Received` headers and the sender domain.
4. Optionally checks:
   - DNS MX, SPF and DMARC records.
   - RDAP domain registration metadata.
   - IPinfo Lite country/ASN metadata.
   - AbuseIPDB IP reputation.
   - VirusTotal Community IP report (off by default; strict usage conditions apply).
5. Runs a bounded ReAct-style loop: concise decision rationale → tool action → observation.
6. Calculates a transparent 0–100 heuristic score and lists every score contribution.
7. Tracks call count, latency, budget, and estimated monetary spend; exports a JSON report.

## Important scope and limitations

- This is a defensive email triage prototype, not a production mail gateway.
- The score is a heuristic, not a probability or a guarantee that an email is malicious/safe.
- `Received` headers can include intermediate relays and can be misleading. The app shows public IP candidates; it does not claim to know the attacker's identity.
- IP geolocation is approximate network-level context. It does not identify a person's home, exact location, or identity.
- SPF/DKIM/DMARC results are meaningful only when added by a trusted receiving mail system.
- The project does not click links, download attachments, execute files, send email, block senders, or scan a user's inbox.
- Email content is parsed locally. When external enrichment is enabled, only extracted public IP/domain indicators are sent to selected providers. Do not submit confidential indicators to third parties unless you are authorized.

## Requirements

- Python 3.10+
- Internet connection only for optional DNS/RDAP/API enrichment
- macOS / Windows / Linux

## Setup on macOS (VS Code)

Open the project folder in VS Code, then run these commands in the VS Code terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Add API keys to `.env` only when you have created the relevant free accounts:

```env
IPINFO_TOKEN=your_ipinfo_token
ABUSEIPDB_API_KEY=your_abuseipdb_key
VIRUSTOTAL_API_KEY=your_virustotal_key
MAX_RUN_BUDGET_USD=0.05
COST_IPINFO_PER_CALL_USD=0
COST_ABUSEIPDB_PER_CALL_USD=0
COST_VIRUSTOTAL_PER_CALL_USD=0
COST_RDAP_PER_CALL_USD=0
COST_DNS_PER_LOOKUP_USD=0
```

Run the app:

```bash
streamlit run app.py
```

The browser UI should open automatically. If it does not, use the local URL printed by Streamlit.

## Cost evaluation design

The app tracks:

- **Direct monetary cost:** estimated provider charges in USD.
- **API/tool calls:** number of network calls, including failed attempts.
- **Latency:** measured wall-clock time for API requests.
- **Budget compliance:** whether estimated spend remains within the per-run budget.
- **Free-tier consumption:** calls can be $0 in monetary terms but still consume quotas and incur time/privacy/network costs.

The current integrations are designed for free-tier/academic use, so recorded API charges default to `$0.00`. You can simulate or record paid usage by setting the `COST_*_PER_CALL_USD` values in `.env`; the budget guard then stops further tool calls when the estimated total reaches the per-run cap. Do not interpret zero-dollar calls as unlimited production capacity. Provider quotas and terms still apply. If a paid LLM summarizer is added later, `CostTracker.estimate_token_cost()` implements the generic token-cost formula without hard-coding changing model prices.

## Suggested API account setup

- **IPinfo Lite:** free country/continent and basic ASN context; unlimited requests according to the current provider documentation. City-level precision is not included in Lite.
- **AbuseIPDB Individual:** current free plan includes up to 1,000 IP checks/reports per day.
- **VirusTotal Community API:** optional only. Current documentation states 500 requests/day and 4 requests/minute, and restricts public API use to non-commercial/academic contexts. It is disabled by default; enable it only for permitted academic testing.

Check current provider terms and quotas before demonstrations or publication; they may change.

## How to explain the ReAct-style agent in a viva

- **Reason / decision:** The app sees a public IP in a `Received` header and decides IP enrichment is relevant.
- **Act:** It calls the selected IP intelligence tool (only if the user enabled external lookups and configured a key).
- **Observe:** It records the country/ASN or reputation result, errors, and latency.
- **Repeat:** It checks the sender domain's DNS/RDAP data and other extracted IP candidates, subject to a fixed call limit and budget.
- **Final answer:** It aggregates observations into a transparent risk score with evidence and a downloadable report.

This implementation uses a deterministic decision policy so the investigation remains predictable and auditable. It is ReAct-style, but does not use an autonomous LLM to invent tools or run arbitrary actions. A language model can be added later as a controlled report-writing layer.

## Cost evaluation examples

| Run | External enrichment | Calls | Example monetary spend | Evaluation |
|---|---|---:|---:|---|
| A | Disabled | 0 | $0.00 | Fast/private baseline; no third-party indicators sent |
| B | DNS + RDAP + free API tiers | Depends on extracted indicators | $0.00 within free quotas | Best academic demo configuration |
| C | Paid LLM summarizer added later | Depends on tokens | Formula-based | Compare cost per email with time saved and report quality |

A good experiment is to test 10–20 sample emails in baseline mode and enrichment mode, then compare average latency, number of calls, evidence coverage, analyst time, and cost per email.

## Project structure

```text
email_threat_intel_agent/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
├── sample_emails/
│   └── sample_suspicious.eml
├── src/
│   ├── __init__.py
│   ├── agent.py
│   ├── cost_tracker.py
│   ├── email_forensics.py
│   └── osint_tools.py
└── tests/
    └── test_email_forensics.py
```

## Next-level improvements

1. Add a controlled LLM report-writing stage with citations to source observations and strict token/cost limits.
2. Add a labelled test corpus (phishing / legitimate) and report precision, recall, F1, false-positive rate, and calibration—not accuracy alone.
3. Persist case reports in SQLite with case IDs and analyst notes.
4. Add an indicator cache so repeated IP/domain checks do not consume API quotas unnecessarily.
5. Add a source reliability and timestamp column to every observation.
6. Add analyst approval before any future blocking, quarantine, or notification action.

## Ethical and legal use

Use only emails you own or are authorized to investigate. Respect each OSINT provider's terms, rate limits, and privacy requirements. Do not use this tool to deanonymize private individuals or to target systems.
