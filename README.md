# SecureSDLC: AI Security Agent for Every SDLC Phase

> LLM-powered Security Agent that performs automated security review at design, code review, CI/CD, and post-launch phases. Validates its own AI findings — flags false positives before delivery.

## What Makes It Different
Most SAST tools run rules. SecureSDLC runs an AI agent that reviews context, then **challenges its own findings** via a second validation pass — rejecting false positives before the developer sees them.

## SDLC Phases Covered
| Phase | What It Reviews |
|---|---|
| **design** | Architecture docs — trust boundaries, crypto choices, auth design, data flows |
| **code_review** | Source code — SQLi, hardcoded secrets, path traversal, HTTP usage, sensitive logging |
| **cicd** | Pipeline config — missing SAST, pinned deps, secrets in workflow files, container risks |
| **post_launch** | Runtime telemetry — brute force, exposed endpoints, CVE exposure, cloud misconfigs |

## Requirements
```bash
pip install anthropic
export ANTHROPIC_API_KEY="your-key"  # optional — use --no-llm without it
```

## Usage
```bash
# Run all 4 phases (no API key needed)
python securesdlc.py --no-llm

# Full AI agent with self-validation
python securesdlc.py

# Review a specific phase
python securesdlc.py --phase code_review --no-llm

# Review your own code/config file
python securesdlc.py --phase code_review --input mycode.py

# Save full results as JSON
python securesdlc.py --json-out results.json
```

## Author
**Krutika Jagdale** | M.S. Cybersecurity, University of Colorado Denver
[GitHub](https://github.com/Kruti3101) | License: MIT
