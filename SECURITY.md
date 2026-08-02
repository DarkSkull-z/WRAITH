# 🛡️ Security Policy & Authorized-Use Notice

## ⚠️ Authorized use only

**WRAITH is intended exclusively for authorized security testing.** Before you
point the tool at any target you must have **explicit, written authorization**
from the asset owner, or the target must fall within a scope you are legally
permitted to test (e.g. your own infrastructure, a sanctioned CTF platform, a
bug-bounty program with that target in scope).

Unauthorized scanning, fuzzing or probing of third-party systems is illegal in
most jurisdictions and may constitute a criminal offence (e.g. CFAA in the US,
Computer Misuse Act in the UK, Ley Orgánica 10/1995 art. 197 bis in Spain,
Código Penal brasileiro art. 154-A, among many others).

### Acceptable contexts

- ✅ Penetration tests under a signed Statement of Work / Rules of Engagement.
- ✅ Bug-bounty programs (HackerOne, Bugcrowd, Intigriti, YesWeHack, etc.)
  **where the target is explicitly listed in scope.**
- ✅ CTF platforms and practice labs (HackTheBox, TryHackMe, PortSwigger Web
  Security Academy, OWASP Juice Shop, DVWA, your own lab VMs).
- ✅ Defensive auditing of systems you own or operate.
- ✅ Academic research and security education with disclosure consent.

### Unacceptable use

- ❌ Scanning targets "to see what's there" without authorization.
- ❌ Using WRAITH to facilitate unauthorized access, data theft or disruption.
- ❌ Aggressive intrusive testing against production systems without a change
  window and rollback plan.
- ❌ Evading detection or hiding your identity while testing systems you do not
  own.

The maintainers of WRAITH **do not condone and are not responsible for** any
unlawful use of this software. You alone are responsible for complying with all
applicable laws and the terms of service of every system you interact with.

## 🔒 Reporting a vulnerability in WRAITH itself

Found a security issue **in WRAITH** (e.g. the matcher mishandles untrusted
YAML, the web dashboard exposes an SSRF, a component has a memory-safety bug)?

**Please do not open a public GitHub issue.** Instead:

1. Email the maintainers at `security@<project-domain>` (TBD), or
2. Open a private vulnerability report via GitHub's
   ["Report a vulnerability"](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
   flow on this repository.

Please include:

- A clear description of the issue and its security impact.
- The component(s) affected (`wraith-recon`, `wraith-fuzz`, `wraith-match`,
  Python orchestrator, web UI).
- A minimal reproduction (PoC) if possible.
- The version / commit you tested.

We will acknowledge within 72 hours and aim for a fix or mitigation within
30 days, coordinated with public disclosure once a patch is available.

## Supported versions

Only the latest released version of WRAITH receives security fixes. Users are
strongly encouraged to track `main` or the newest tagged release.

## Built-in safety features

WRAITH ships with several guard-rails to reduce the risk of accidents:

- **`--confirm-target`**: required flag for any intrusive module (fuzz/vuln).
  Prompts the operator to acknowledge authorization before sending traffic.
- **Rate limiting** is on by default in `wraith-fuzz` and the Python orchestrator
  to avoid accidental DoS.
- **Scope guards**: the orchestrator refuses to run intrusive modules against
  RFC1918 / loopback ranges unless `--allow-private` is explicitly passed.
- **No destructive payloads**: detection templates probe and observe; they do
  not modify remote state (no `DROP TABLE`, no file upload by default).
