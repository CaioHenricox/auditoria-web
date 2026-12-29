from models import Finding


def finding(
    description: str,
    evidence: str,
    severity: str,
    impact: str,
    recommendation: str,
    *,
    cwe: tuple[str, ...] = (),
    cvss: float | None = None,
    category: str = "configuration",
) -> Finding:
    return Finding(
        description=description,
        evidence=evidence,
        severity=severity,
        impact=impact,
        recommendation=recommendation,
        owasp=(
            "OWASP Top 10:2021 A05 - Security Misconfiguration",
            "OWASP ASVS - map to applicable control for the deployment context",
        ),
        cwe=cwe,
        cvss_estimate=cvss,
        category=category,
    )
