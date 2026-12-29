from collections.abc import Mapping

from analysis_utils import finding
from models import Finding


def analyze(response_headers: Mapping[str, str], target: str) -> list[Finding]:
    headers = {key.lower(): value.strip() for key, value in response_headers.items()}
    findings = []
    origin = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if origin == "*":
        findings.append(
            finding(
                "CORS aceita qualquer origem.",
                f"{target}: Access-Control-Allow-Origin: *; credentials={credentials}",
                "Médio",
                "Conteúdo não credenciado pode ser lido por qualquer origem; credentials wildcard não é aceito pelo navegador.",
                "Restrinja a origens confiáveis e valide dinamicamente o cabeçalho Origin.",
                cwe=("CWE-942",),
                cvss=5.3,
                category="cors",
            )
        )
    elif origin == "null":
        findings.append(
            finding(
                "CORS aceita a origem null.",
                f"{target}: Access-Control-Allow-Origin: null",
                "Médio",
                "Documentos isolados ou contextos opacos podem receber acesso cross-origin.",
                "Evite permitir null; use uma lista explícita de origens confiáveis.",
                cwe=("CWE-942",),
                category="cors",
            )
        )
    if credentials and not origin:
        findings.append(
            finding(
                "CORS permite credenciais sem declarar uma origem.",
                f"{target}: Access-Control-Allow-Credentials: true; Access-Control-Allow-Origin ausente.",
                "Informativo",
                "A política pode não funcionar como pretendido e dificulta a revisão.",
                "Configure a origem permitida e credenciais conscientemente.",
                category="cors",
            )
        )
    if origin and origin not in {"*", "null"} and credentials:
        findings.append(
            finding(
                "CORS permite credenciais para uma origem específica.",
                f"{target}: Access-Control-Allow-Origin: {origin}; Access-Control-Allow-Credentials: true.",
                "Informativo",
                "A origem permitida poderá ler respostas com credenciais do usuário.",
                "Confirme que a origem é controlada e que a resposta não expõe dados além do necessário.",
                cwe=("CWE-942",),
                category="cors",
            )
        )
    for name in (
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-max-age",
    ):
        if name in headers:
            findings.append(
                finding(
                    f"Política CORS declara {name.removeprefix('access-control-')}.",
                    f"{target}: {name}: {headers[name]}",
                    "Informativo",
                    "Métodos e cabeçalhos listados definem o alcance do acesso cross-origin.",
                    "Limite os valores ao mínimo necessário e revise-os periodicamente.",
                    category="cors",
                )
            )
    return findings
