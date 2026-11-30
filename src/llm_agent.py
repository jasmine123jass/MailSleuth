
import os
import json
from groq import Groq


class LLMAgent:

    def __init__(self):
        api_key = os.getenv("GROQ_API_KEY")

        if not api_key:
            raise ValueError("GROQ_API_KEY is missing from environment variables.")

        self.client = Groq(api_key=api_key)

        self.model = os.getenv(
            "GROQ_MODEL",
            "openai/gpt-oss-20b"
        )

    def generate_report(self, evidence, findings, risk_score, severity):

        email_evidence = json.dumps(evidence, indent=2, default=str)
        osint_findings = json.dumps(findings, indent=2, default=str)

        prompt = f"""
You are MailSleuth, a defensive email security investigation assistant.

Your task is to explain the supplied email investigation results
in clear, professional English that both technical and non-technical
readers can understand.

IMPORTANT INVESTIGATION RULES:

1. Use only the evidence supplied below.
2. Never invent email addresses, domains, IP addresses, URLs,
   authentication results, locations, or security findings.
3. Do not describe missing information as a failed security check.
4. "Not reported" means the result is unavailable.
   It does NOT mean the check failed.
5. Missing Received headers mean the sender's route cannot be
   verified. Do not claim that an attacker intentionally removed them.
6. Do not claim that an IP address is malicious unless the supplied
   OSINT findings support that conclusion.
7. Do not claim malware delivery or credential theft unless
   evidence supports it.
8. Do not change, recalculate, or contradict the supplied
   deterministic risk score and severity.
9. Explain the difference between the risk score and the
   evidence-based assessment.
10. Recommend actions that are practical and relevant to the findings.
11. Include MITRE ATT&CK techniques only when the supplied evidence
    supports the mapping. Otherwise write "No technique confidently
    identified from the available evidence."
12. If evidence is insufficient, clearly state what could not be
    established.

EMAIL EVIDENCE:
{email_evidence}

OSINT FINDINGS:
{osint_findings}

DETERMINISTIC RISK SCORE: {risk_score}/100
SYSTEM SEVERITY: {severity}

WRITE THE REPORT USING EXACTLY THESE SECTIONS:

1. INVESTIGATION RESULT

State the overall finding in 2-3 simple sentences.
Explain whether the email appears legitimate, suspicious,
or potentially malicious based on the available evidence.

2. WHAT IS THIS EMAIL ABOUT?

Explain what the sender appears to be communicating.
Use the subject and email evidence.
Do not assume the sender's claimed identity is genuine.

3. WHY WAS THIS EMAIL FLAGGED?

For each relevant finding, provide:
- Finding:
- Evidence:
- What it means:

Include only findings supported by the supplied evidence.
Explain technical terms in simple language.

4. RISK ASSESSMENT

Risk Score: {risk_score}/100
Severity: {severity}

Explain what the supplied score and severity mean.
Mention the important signals contributing to the score
if they are available.

Do not call a low score proof that an email is safe.
Do not independently assign a different severity.

5. OSINT INVESTIGATION

Explain the available domain, IP, DNS, registration,
or reputation findings.

Clearly state which checks were completed, which were skipped,
and which results were unavailable.

Do not invent a geographical location or threat reputation.

6. RECOMMENDED ACTIONS

Give 3-5 specific actions based on the actual findings.
Prioritize immediate actions for the email recipient.

7. INVESTIGATION LIMITATIONS

Explain what could not be verified and what additional
evidence would improve the investigation.

8. FINAL CONCLUSION

Write a short, direct conclusion in 2-3 sentences.
Clearly communicate the level of concern without exaggeration.

FORMATTING REQUIREMENTS:

- Use simple, professional English.
- Write complete sentences.
- Use short paragraphs.
- Use clear section headings.
- Use plain text only.
- Do not use Markdown symbols such as **, ##, |, or backticks.
- Do not output JSON.
- Avoid unnecessary cybersecurity jargon.
- Explain technical terms whenever they are necessary.
- Avoid repeating the same finding in multiple sections.
- Keep the report concise but informative.
"""

        response = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are MailSleuth, a careful defensive "
                        "cybersecurity analyst. You prioritize "
                        "accuracy, evidence, clarity, and honesty."
                    )
                },
                {
                    "role": "user",
                    "content": prompt
                }
            ],
            temperature=0.2,
            max_completion_tokens=1800
        )

        report = response.choices[0].message.content

        if not report:
            raise ValueError("The AI returned an empty investigation report.")

        return report.strip()
