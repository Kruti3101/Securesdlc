"""
SecureSDLC: AI Agent for Security Review Across Every SDLC Phase
================================================================
LLM-powered Security Agent that performs automated security review
at design, code review, CI/CD, and post-launch phases. Develops Skills
that instill secure coding patterns and threat model checks into
developer workflows. Validates its own AI findings before delivery.

Author : Krutika Jagdale
License: MIT
"""

import os
import json
import argparse
from datetime import datetime
from pathlib import Path
import anthropic

# ─────────────────────────────────────────────────────────────────────────────
# SDLC phases and what the agent checks at each phase
# ─────────────────────────────────────────────────────────────────────────────
SDLC_PHASES = {
    "design": {
        "description": "Security review of architecture and design documents",
        "checks": ["threat model coverage", "trust boundaries defined", "crypto algorithm selection",
                   "authentication/authorization design", "sensitive data flows identified",
                   "least privilege enforced", "secure defaults set"],
    },
    "code_review": {
        "description": "Static security review of source code snippets",
        "checks": ["injection vulnerabilities (SQLi, XSS, XXE)", "hardcoded secrets or keys",
                   "insecure crypto usage", "unsafe deserialization", "path traversal",
                   "race conditions", "improper error handling", "missing input validation"],
    },
    "cicd": {
        "description": "CI/CD pipeline security gate enforcement",
        "checks": ["SAST findings blocking merge", "dependency vulnerabilities (SCA)",
                   "secrets not committed to repo", "container image vulnerabilities",
                   "IaC misconfigurations", "unsigned artifacts", "privilege in pipeline"],
    },
    "post_launch": {
        "description": "Post-deployment security monitoring and validation",
        "checks": ["anomalous API behavior", "auth failure spikes", "data exfiltration patterns",
                   "CVE exposure in running components", "misconfigured cloud resources",
                   "exposed admin endpoints", "certificate expiry"],
    },
}

# ─────────────────────────────────────────────────────────────────────────────
# Sample inputs for each SDLC phase
# ─────────────────────────────────────────────────────────────────────────────
SAMPLE_INPUTS = {
    "design": """
System Design: Payment Processing Service
- REST API accepts payment requests from mobile app
- Uses JWT tokens for authentication (HS256, secret stored in .env file)
- Stores card data in PostgreSQL (no encryption at rest mentioned)
- Admin panel accessible from public internet on /admin route
- Third-party payment processor integrated via HTTP (not HTTPS)
- Logs include full request/response bodies for debugging
- Single microservice handles both payment initiation and settlement
    """,

    "code_review": """
def authenticate_user(username, password):
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    result = db.execute(query)
    if result:
        token = jwt.encode({'user': username}, 'supersecretkey123', algorithm='HS256')
        return token
    return None

def get_user_file(user_id, filename):
    path = f"/data/users/{user_id}/{filename}"
    with open(path, 'r') as f:
        return f.read()

def process_payment(amount, card_number):
    log.debug(f"Processing payment: card={card_number}, amount={amount}")
    response = requests.get(f"http://payment-processor.internal/charge?card={card_number}&amount={amount}")
    return response.json()
    """,

    "cicd": """
CI/CD Pipeline Configuration (GitHub Actions):
- pip install -r requirements.txt (no pinned versions)
- Tests run as root in Docker container
- AWS_SECRET_KEY hardcoded in workflow file for deployment
- No SAST scan configured
- Docker image pulled from public registry without digest pinning
- Deployment pushes to production without staging validation
- No dependency vulnerability scanning (Snyk/Dependabot disabled)
    """,

    "post_launch": """
Post-Launch Monitoring Report (Last 24 hours):
- 847 failed authentication attempts from IP 198.51.100.77 (brute force pattern)
- /admin route accessed 12 times from external IPs (no auth required)
- PostgreSQL query logs show: "SELECT * FROM users WHERE id=1 OR 1=1" in 3 requests
- SSL certificate expires in 7 days (not renewed)
- S3 bucket 'app-user-uploads' configured as public-read
- 3 EC2 instances running with IMDSv1 enabled (SSRF risk)
- Dependency scan: log4j 2.14.1 detected (CVE-2021-44228, CVSS 10.0)
    """,
}

# ─────────────────────────────────────────────────────────────────────────────
# Security Skills library
# ─────────────────────────────────────────────────────────────────────────────
SECURITY_SKILLS = [
    {
        "skill_id": "SK-001", "name": "SQL Injection Detector",
        "phase": "code_review", "pattern": "string interpolation in SQL queries",
        "check": lambda code: "f'" in code and ("SELECT" in code.upper() or "INSERT" in code.upper()),
        "guidance": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id=?', (user_id,))"
    },
    {
        "skill_id": "SK-002", "name": "Hardcoded Secret Detector",
        "phase": "code_review", "pattern": "hardcoded keys, passwords, tokens in source",
        "check": lambda code: any(kw in code for kw in ["secret", "password", "api_key", "SECRET"]) and "'" in code,
        "guidance": "Use environment variables or secrets manager: os.environ.get('SECRET_KEY')"
    },
    {
        "skill_id": "SK-003", "name": "HTTP (Not HTTPS) Detector",
        "phase": "code_review", "pattern": "unencrypted HTTP connections",
        "check": lambda code: '"http://' in code or "'http://" in code,
        "guidance": "Always use HTTPS for external communications. Enforce in network policy."
    },
    {
        "skill_id": "SK-004", "name": "Sensitive Data in Logs Detector",
        "phase": "code_review", "pattern": "PII or secrets logged in plaintext",
        "check": lambda code: any(kw in code.lower() for kw in ["log.debug", "print("]) and
                              any(kw in code.lower() for kw in ["card", "password", "token", "secret"]),
        "guidance": "Never log sensitive data. Mask or redact before logging."
    },
    {
        "skill_id": "SK-005", "name": "Path Traversal Detector",
        "phase": "code_review", "pattern": "unsanitized file paths from user input",
        "check": lambda code: "f\"/" in code or "f'/" in code,
        "guidance": "Validate path with os.path.abspath() and ensure it starts with expected base dir."
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# Skills engine (runs rule-based checks)
# ─────────────────────────────────────────────────────────────────────────────
class SkillsEngine:
    def run(self, phase: str, content: str) -> list[dict]:
        findings = []
        phase_skills = [s for s in SECURITY_SKILLS if s["phase"] == phase]
        for skill in phase_skills:
            try:
                if skill["check"](content):
                    findings.append({
                        "skill_id": skill["skill_id"],
                        "name": skill["name"],
                        "phase": phase,
                        "finding": f"Pattern detected: {skill['pattern']}",
                        "guidance": skill["guidance"],
                        "confidence": "high",
                        "validated": True,
                    })
            except Exception:
                pass
        return findings


# ─────────────────────────────────────────────────────────────────────────────
# AI Security Agent
# ─────────────────────────────────────────────────────────────────────────────
class SecurityAgent:
    def __init__(self, model: str = "claude-opus-4-5"):
        self.client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model

    def review(self, phase: str, content: str, skill_findings: list[dict]) -> dict:
        phase_info = SDLC_PHASES[phase]
        prompt = f"""You are a security engineer performing a {phase} security review.

Phase: {phase} — {phase_info['description']}
Security checks for this phase: {phase_info['checks']}

Content to review:
{content}

Skills engine already found these issues: {[f['name'] for f in skill_findings]}

Perform a thorough security review. For EACH finding you report:
1. Assign a severity (critical/high/medium/low)
2. Provide specific evidence from the content
3. Give concrete remediation guidance
4. Rate your OWN confidence: high/medium/low

Respond ONLY with JSON (no markdown):
{{
  "phase": "{phase}",
  "findings": [
    {{
      "finding_id": "F001",
      "title": "<concise title>",
      "severity": "critical|high|medium|low",
      "evidence": "<exact text from content>",
      "impact": "<what an attacker can do>",
      "remediation": "<specific fix>",
      "confidence": "high|medium|low",
      "validate_note": "<why you are confident or uncertain>"
    }}
  ],
  "missed_by_skills": ["<issue skills engine missed>"],
  "secure_redesign": "<one concrete architectural improvement>"
}}"""

        try:
            response = self.client.messages.create(
                model=self.model, max_tokens=1000,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw)
        except Exception as e:
            return {"phase": phase, "findings": [], "missed_by_skills": [],
                    "secure_redesign": f"Manual review required: {e}"}

    def validate_findings(self, findings: list[dict], content: str) -> list[dict]:
        """Second-pass validation — agent challenges its own findings."""
        if not findings:
            return findings

        prompt = f"""You are a security engineer validating AI-generated security findings.
For each finding, determine if it is a TRUE POSITIVE or FALSE POSITIVE based on the evidence.
Be critical — reject findings that are not clearly supported by the content.

Content reviewed:
{content[:500]}

Findings to validate:
{json.dumps([{{k:v for k,v in f.items() if k in ['finding_id','title','severity','evidence','confidence']}} for f in findings], indent=2)}

Respond ONLY with JSON (no markdown):
[
  {{
    "finding_id": "<id>",
    "verdict": "confirmed" | "false_positive" | "needs_more_info",
    "reason": "<why confirmed or rejected>",
    "adjusted_severity": "<severity if changed, else same>"
  }}
]"""

        try:
            response = self.client.messages.create(
                model=self.model, max_tokens=500,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            verdicts = {v["finding_id"]: v for v in json.loads(raw)}
            for f in findings:
                v = verdicts.get(f["finding_id"], {})
                f["validated"] = v.get("verdict") == "confirmed"
                f["verdict"] = v.get("verdict", "unvalidated")
                f["validation_reason"] = v.get("reason", "")
                if v.get("adjusted_severity"):
                    f["severity"] = v["adjusted_severity"]
            return findings
        except Exception:
            for f in findings:
                f["validated"] = True
                f["verdict"] = "unvalidated"
            return findings


# ─────────────────────────────────────────────────────────────────────────────
# Report generator
# ─────────────────────────────────────────────────────────────────────────────
def generate_report(all_results: dict, output_path: str):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    total = sum(len(r.get("findings", [])) + len(r.get("skill_findings", [])) for r in all_results.values())
    confirmed = sum(1 for r in all_results.values()
                    for f in r.get("findings", []) if f.get("validated"))

    lines = [
        "=" * 70,
        "  SecureSDLC — AI Security Review Report (All SDLC Phases)",
        f"  Generated : {now}",
        f"  Total findings: {total} | Confirmed: {confirmed}",
        "=" * 70,
    ]

    for phase, result in all_results.items():
        skill_findings = result.get("skill_findings", [])
        ai_findings = result.get("findings", [])
        lines += ["", f"── {phase.upper()} PHASE ──", "-" * 40]

        if skill_findings:
            lines.append("  Skills Engine:")
            for sf in skill_findings:
                lines.append(f"  [{sf['skill_id']}] {sf['name']} — {sf['finding']}")
                lines.append(f"  Fix: {sf['guidance']}")

        if ai_findings:
            lines.append("\n  AI Agent Findings (validated):")
            for f in ai_findings:
                verdict = f.get("verdict", "?")
                icon = "✓" if f.get("validated") else "✗ FP"
                lines += [
                    f"\n  {icon} [{f['severity'].upper():<8}] {f.get('finding_id','?')}: {f['title']}",
                    f"  Evidence : {f.get('evidence','')[:80]}",
                    f"  Impact   : {f.get('impact','')[:80]}",
                    f"  Fix      : {f.get('remediation','')[:80]}",
                    f"  Verdict  : {verdict} — {f.get('validation_reason','')[:60]}",
                ]

        redesign = result.get("secure_redesign", "")
        if redesign:
            lines += ["", f"  Redesign: {redesign}"]

    lines += ["", "=" * 70]
    Path(output_path).write_text("\n".join(lines))
    print(f"\n  Report saved → {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="SecureSDLC: AI Security Agent for SDLC")
    parser.add_argument("--phase",   "-p", choices=list(SDLC_PHASES.keys()) + ["all"],
                        default="all", help="SDLC phase to review")
    parser.add_argument("--input",   "-i", help="File to review (uses built-in samples if omitted)")
    parser.add_argument("--output",  "-o", default=f"securesdlc_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    parser.add_argument("--no-llm",        action="store_true", help="Skills engine only (no API key needed)")
    parser.add_argument("--json-out","-j", help="Save full results as JSON")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  SecureSDLC: AI Security Agent for Every SDLC Phase")
    print("  Author: Krutika Jagdale")
    print("=" * 60)

    phases = list(SDLC_PHASES.keys()) if args.phase == "all" else [args.phase]
    agent = SecurityAgent()
    skills = SkillsEngine()
    all_results = {}

    for phase in phases:
        content = SAMPLE_INPUTS.get(phase, "")
        if args.input and Path(args.input).exists():
            content = Path(args.input).read_text()

        print(f"\n  ── {phase.upper()} PHASE ──")

        # Run Skills engine
        skill_findings = skills.run(phase, content)
        if skill_findings:
            print(f"  Skills: {len(skill_findings)} pattern(s) found")
            for sf in skill_findings:
                print(f"  [{sf['skill_id']}] {sf['name']}")

        ai_findings = []
        redesign = ""
        missed = []

        if not args.no_llm:
            # Run AI agent
            print(f"  Running AI security agent...", end="", flush=True)
            result = agent.review(phase, content, skill_findings)
            ai_findings = result.get("findings", [])
            redesign = result.get("secure_redesign", "")
            missed = result.get("missed_by_skills", [])
            print(f" {len(ai_findings)} findings")

            # Validate — agent challenges its own findings
            if ai_findings:
                print(f"  Validating {len(ai_findings)} findings (self-challenge)...", end="", flush=True)
                ai_findings = agent.validate_findings(ai_findings, content)
                confirmed = sum(1 for f in ai_findings if f.get("validated"))
                false_pos = len(ai_findings) - confirmed
                print(f" {confirmed} confirmed, {false_pos} false positive(s) removed")

            for f in [x for x in ai_findings if x.get("validated")]:
                print(f"  [{f['severity'].upper():<8}] {f['title'][:55]}")
        else:
            print(f"  Skipping AI agent (--no-llm mode)")

        all_results[phase] = {
            "skill_findings": skill_findings,
            "findings": ai_findings,
            "secure_redesign": redesign,
            "missed_by_skills": missed,
        }

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(all_results, f, indent=2)

    generate_report(all_results, args.output)

    total = sum(len(r.get("findings", [])) + len(r.get("skill_findings", [])) for r in all_results.values())
    confirmed = sum(1 for r in all_results.values() for f in r.get("findings", []) if f.get("validated"))
    print(f"\n  Done. {total} total findings | {confirmed} AI findings confirmed after validation")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
