"""Security-header auditing.

A focused, low-false-positive check of HTTP security headers. We don't run
these through the C matcher (which is body-oriented); instead we fetch the
target once and evaluate the response headers directly, producing Findings
with stage-3 confidence (they are deterministic config checks, not probings).
"""

from __future__ import annotations

from typing import Any

import httpx

from ..models import Finding, Severity

# Each entry: header name, recommended value pattern (None = presence suffices),
# severity when missing, remediation advice.
HEADER_CHECKS: list[dict[str, Any]] = [
    {
        "header": "strict-transport-security",
        "severity": Severity.MEDIUM,
        "title": "Missing Strict-Transport-Security header",
        "remediation": "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.",
        "cwe": "CWE-319",
    },
    {
        "header": "content-security-policy",
        "severity": Severity.MEDIUM,
        "title": "Missing Content-Security-Policy header",
        "remediation": "Define a restrictive CSP to mitigate XSS and data injection.",
        "cwe": "CWE-693",
    },
    {
        "header": "x-frame-options",
        "severity": Severity.LOW,
        "title": "Missing X-Frame-Options header",
        "remediation": "Set 'X-Frame-Options: DENY' or use CSP 'frame-ancestors'.",
        "cwe": "CWE-1021",
    },
    {
        "header": "x-content-type-options",
        "severity": Severity.LOW,
        "title": "Missing X-Content-Type-Options header",
        "remediation": "Set 'X-Content-Type-Options: nosniff'.",
        "cwe": "CWE-79",
    },
    {
        "header": "referrer-policy",
        "severity": Severity.INFO,
        "title": "Missing Referrer-Policy header",
        "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
        "cwe": "CWE-200",
    },
    {
        "header": "permissions-policy",
        "severity": Severity.INFO,
        "title": "Missing Permissions-Policy header",
        "remediation": "Define a Permissions-Policy to restrict powerful browser features.",
        "cwe": "CWE-693",
    },
]

INFO_LEAK_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]


def audit_headers(url: str, client: httpx.Client, *, target: str) -> list[Finding]:
    """Fetch `url` once and evaluate its security headers.

    Returns a list of Findings. Missing security headers get MEDIUM/LOW severity
    at stage-3 confidence (deterministic). Leaky information headers get INFO.
    """
    try:
        resp = client.get(url, timeout=10.0, follow_redirects=True)
    except httpx.HTTPError:
        return []

    findings: list[Finding] = []
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}
    server_tech = headers_lower.get("server", "")
    powered_by = headers_lower.get("x-powered-by", "")

    for check in HEADER_CHECKS:
        h = check["header"]
        if h not in headers_lower:
            findings.append(
                Finding(
                    id=f"missing-header-{h}",
                    title=check["title"],
                    severity=check["severity"],
                    confidence=90,
                    module="headers",
                    target=target,
                    url=url,
                    evidence={"missing": h, "status": resp.status_code},
                    cwe=check.get("cwe", ""),
                    remediation=check["remediation"],
                    description=f"Response to {url} does not include the {h} security header.",
                )
            )

    # Information-disclosure headers (only when they leak a version).
    if server_tech and any(c.isdigit() for c in server_tech):
        findings.append(
            Finding(
                id="info-server-version",
                title="Server header reveals version",
                severity=Severity.INFO,
                confidence=90,
                module="headers",
                target=target,
                url=url,
                evidence={"server": server_tech},
                cwe="CWE-200",
                remediation="Configure the web server to suppress version information.",
                description=f"The Server header advertises '{server_tech}'.",
            )
        )
    if powered_by:
        findings.append(
            Finding(
                id="info-x-powered-by",
                title="X-Powered-By header present",
                severity=Severity.INFO,
                confidence=90,
                module="headers",
                target=target,
                url=url,
                evidence={"x_powered_by": powered_by},
                cwe="CWE-200",
                remediation="Remove the X-Powered-By response header.",
                description=f"The X-Powered-By header is set to '{powered_by}'.",
            )
        )

    return findings
