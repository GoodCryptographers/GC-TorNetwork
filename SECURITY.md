# Security & Authorized Use Policy

`GC-TorNetwork` is built strictly for **authorized defensive security testing**, **privacy engineering**, and **isolated local lab verification** (for example, confirming how your own applications, WAFs, CDNs, or staging APIs behave when accessed over Tor).

## Permitted Use
- Systems, services, and isolated labs that you own or administer.
- Authorized security assessments and published bug bounty / vulnerability disclosure programs that explicitly permit Tor-routed testing and remain strictly inside documented scope.
- Local privacy-engineering checks (for example, verifying fail-closed behavior and remote DNS resolution).

## Prohibited Use
- Unauthorized scanning, probing, or exploitation of third-party infrastructure.
- High-volume automated scanning, denial-of-service (DoS), or attempts to bypass target rate limits or protections.
- Accessing, modifying, or exfiltrating sensitive data beyond a minimal proof of concept.
- Using this library without an accurate, up-to-date scope allowlist.

## Operational Hygiene
- **Default-deny scope:** Leave `allow_external` set to `false` unless you have explicit written authorization for the domains or CIDR blocks added to your allowlist.
- **Keep ControlPort local and authenticated:** Bind `SocksPort` and `ControlPort` to `127.0.0.1` (or use a local Unix domain `ControlSocket`) and protect ControlPort cookie files with restrictive filesystem permissions (`CookieAuthFileGroupReadable 0`).
- **Never commit secrets or sensitive logs:** Do not commit Tor control cookies, control passwords, real `local_allowlist.json` files, or audit logs containing target details.

## Coordinated Disclosure
If authorized testing uncovers a vulnerability:
1. Reproduce the issue minimally without accessing sensitive user data.
2. Check the target's `/.well-known/security.txt` or program policy for reporting instructions (including any disclosure requirement for AI-assisted tooling).
3. Submit a clear, reproducible report and follow coordinated disclosure timelines before publishing any write-up.
