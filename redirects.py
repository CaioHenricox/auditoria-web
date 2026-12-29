from collections.abc import Sequence
from urllib.parse import urlparse

from analysis_utils import finding
from models import Finding


def analyze(
    initial_url: str,
    final_url: str,
    history: Sequence[tuple[str, int, str | None]],
    final_status: int,
) -> tuple[list[Finding], list[dict[str, object]]]:
    findings = []
    chain = [
        {"url": url, "status_code": status, "location": location}
        for url, status, location in history
    ]
    chain.append({"url": final_url, "status_code": final_status, "location": None})
    visited = [hop["url"] for hop in chain]
    if len(visited) != len(set(visited)):
        findings.append(
            finding(
                "Possível loop de redirecionamento observado.",
                "A cadeia contém uma URL repetida: " + " -> ".join(visited),
                "Médio",
                "Clientes podem repetir navegações ou terminar com erro.",
                "Remova ciclos e valide a configuração de redirecionamento.",
                category="redirect",
            )
        )
    initial_scheme = urlparse(initial_url).scheme.lower()
    final_scheme = urlparse(final_url).scheme.lower()
    if initial_scheme == "http" and final_scheme == "https":
        findings.append(
            finding(
                "Redirecionamento HTTP para HTTPS observado.",
                f"{initial_url} -> {final_url}",
                "Informativo",
                "A navegação terminou em HTTPS, embora a primeira requisição tenha usado HTTP.",
                "Considere HSTS após confirmar que todo o hostname e subdomínios funcionam por HTTPS.",
                category="redirect",
            )
        )
    if initial_scheme == "https" and final_scheme == "http":
        findings.append(
            finding(
                "Redirecionamento terminou em HTTP após HTTPS.",
                f"{initial_url} -> {final_url}",
                "Alto",
                "A URL final não protege a comunicação contra interceptação.",
                "Mantenha a navegação em HTTPS e remova o redirecionamento para HTTP.",
                cwe=("CWE-319",),
                cvss=7.4,
                category="redirect",
            )
        )
    for hop in history:
        url, status, location = hop
        if status in {301, 302, 307, 308}:
            findings.append(
                finding(
                    f"Redirecionamento HTTP {status} observado.",
                    f"{url} -> {location or '(Location ausente)'}",
                    "Informativo",
                    "O status determina persistência ou preservação do método em clientes.",
                    "Confirme que destino e semântica do redirecionamento são intencionais.",
                    category="redirect",
                )
            )
    return findings, chain
