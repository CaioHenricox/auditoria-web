from collections.abc import Mapping

from analysis_utils import finding
from models import Finding

RECOMMENDED_HEADERS = {
    "Content-Security-Policy": (
        "Médio",
        "A política CSP pode limitar scripts e outras fontes de conteúdo.",
        "Defina uma política Content-Security-Policy apropriada à aplicação.",
        "CWE-693",
    ),
    "Strict-Transport-Security": (
        "Médio",
        "Sem HSTS, acessos futuros podem não ser forçados a HTTPS.",
        "Envie HSTS somente por HTTPS, com duração deliberada.",
        "CWE-319",
    ),
    "X-Content-Type-Options": (
        "Médio",
        "Sem nosniff, o navegador pode interpretar conteúdo com tipo incorreto.",
        "Defina X-Content-Type-Options: nosniff.",
        "CWE-16",
    ),
    "Referrer-Policy": (
        "Baixo",
        "A política de Referer pode expor URLs ou dados de navegação.",
        "Defina uma Referrer-Policy adequada, como strict-origin-when-cross-origin.",
        "CWE-200",
    ),
    "Permissions-Policy": (
        "Baixo",
        "Funcionalidades do navegador podem ficar habilitadas sem necessidade.",
        "Restrinja explicitamente recursos do navegador que a aplicação não usa.",
        "CWE-16",
    ),
}


def analyze(
    response_headers: Mapping[str, str], final_url: str, is_https: bool
) -> list[Finding]:
    values = {key.lower(): value for key, value in response_headers.items()}
    findings = []
    for header, (severity, impact, recommendation, cwe) in RECOMMENDED_HEADERS.items():
        if header == "Strict-Transport-Security" and not is_https:
            continue
        if not values.get(header.lower(), "").strip():
            findings.append(
                finding(
                    f"Cabeçalho {header} ausente.",
                    f"Resposta de {final_url} não incluiu {header}.",
                    severity,
                    impact,
                    recommendation,
                    cwe=(cwe,),
                )
            )

    observed = ", ".join(sorted(response_headers.keys())) or "(nenhum)"
    inventory_note = finding(
        "Inventário de cabeçalhos de resposta realizado.",
        f"{final_url}; cabeçalhos observados: {observed}",
        "Informativo",
        "A presença de um cabeçalho não comprova que sua política seja segura.",
        "Revise os valores das políticas no contexto da aplicação.",
        category="inventory",
    )
    return [inventory_note, *findings]
