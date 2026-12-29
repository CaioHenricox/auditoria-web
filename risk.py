from collections.abc import Mapping, Sequence

SEVERITY_POINTS = {"Crítico": 25, "Alto": 15, "Médio": 5, "Baixo": 1, "Informativo": 0}


def calculate(findings: Sequence[Mapping[str, object]]) -> dict[str, object]:
    severity_points = sum(
        SEVERITY_POINTS.get(str(item.get("severity", "Informativo")), 0)
        for item in findings
    )
    cvss_values = [
        float(value)
        for item in findings
        if isinstance((value := item.get("cvss_estimate")), (int, float))
        and 0 <= float(value) <= 10
    ]
    cvss_points = sum(round(value) for value in cvss_values)
    points = severity_points + cvss_points
    score = min(100, points)
    if score >= 15:
        level = "Atenção"
    elif score >= 5:
        level = "Moderado"
    else:
        level = "Baixo"
    return {
        "score": score,
        "level": level,
        "method": "soma heurística limitada a 100; não é CVSS nem certificação",
        "severity_points": severity_points,
        "cvss_approximation_points": cvss_points,
        "average_cvss_estimate": (
            round(sum(cvss_values) / len(cvss_values), 1) if cvss_values else None
        ),
        "references": [
            "OWASP ASVS - usar como checklist de requisitos, não como pontuação.",
            "OWASP Top 10:2021 A05 - Security Misconfiguration.",
            "CWE e estimativas CVSS por achado são indicativas; validar no contexto.",
        ],
        "finding_count": len(findings),
    }
