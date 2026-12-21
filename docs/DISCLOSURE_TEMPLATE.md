# Coordinated Vulnerability Disclosure Template

Use this template when reporting a verified finding on an **explicitly authorized** target (for example, your own staging services or an in-scope Bug Bounty / Vulnerability Disclosure Program).

## 1. Program & Scope Confirmation
- **Target / Asset:** `<domain or IP in explicit scope>`
- **Authorization Source:** `<security.txt URL / bug bounty program URL / written authorization>`
- **Tor Routing Permitted:** `<Yes / No — confirm against program rules>`
- **Date Discovered (UTC):** `<YYYY-MM-DD>`

## 2. AI-Assisted Tooling Disclosure
Many security programs (including the Tor Project's bug bounty program on HackerOne) require disclosing whether AI-assisted tooling or LLMs were used in research or drafting.
- **AI/LLM Assistance Used:** `<Yes / No>`
- **Details (if yes):** `<describe scope of assistance; note that findings were manually reviewed and verified>`

## 3. Summary
A concise 2–3 sentence description of the issue, the affected endpoint/component, and the defensive or privacy impact.

## 4. Minimal Reproduction Steps
Keep reproduction minimal and avoid accessing, modifying, or exfiltrating sensitive user data.
1. Precondition(s): `<e.g., local Tor daemon running on 127.0.0.1:9050>`
2. Command / Request:
   ```bash
   # Include minimal redacted request or gc-tor-check command
   ```
3. Observed Response:
   `<status code, relevant non-sensitive headers, or minimal excerpt>`
4. Expected Response:
   `<what should have happened>`

## 5. Observed Impact
Explain concretely what could be affected (e.g., Tor users blocked unnecessarily, missing transport/security header, unintended metadata exposure) without overstating severity.

## 6. Suggested Remediation
Provide specific, actionable fix guidance (configuration change, header policy update, WAF rule tuning, or code fix).

## 7. Coordinated Disclosure Timeline
- `<YYYY-MM-DD>`: Initial private report submitted via `<security contact / platform>`.
- `<YYYY-MM-DD>`: Vendor acknowledgment target.
- `<YYYY-MM-DD>`: Remediation deployed and re-verified (if authorized).
- `<YYYY-MM-DD>`: Public disclosure date (follow program policy; default coordinated disclosure window is typically 90 days after report or earlier if mutually agreed).
