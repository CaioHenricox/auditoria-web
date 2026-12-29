from collections.abc import Mapping

from analysis_utils import finding
from models import Finding


def analyze(response_headers: Mapping[str, str], target: str) -> list[Finding]:
    headers = {key.lower(): value.strip() for key, value in response_headers.items()}
    findings = []
    content_type = headers.get("content-type", "")
    if not content_type:
        findings.append(
            finding(
                "Content-Type ausente.",
                f"A resposta de {target} não declarou Content-Type.",
                "Baixo",
                "Clientes podem inferir o tipo de dados de formas diferentes.",
                "Defina Content-Type de acordo com a representação retornada.",
                cwe=("CWE-436",),
                category="content",
            )
        )
    elif "charset=" not in content_type.lower() and content_type.lower().startswith("text/"):
        findings.append(
            finding(
                "Content-Type textual sem charset explícito.",
                f"{target}: Content-Type: {content_type}",
                "Informativo",
                "A codificação pode ser interpretada de maneira inconsistente.",
                "Declare charset quando a codificação da representação exigir.",
                category="content",
            )
        )
    x_content_type_options = headers.get("x-content-type-options", "").lower()
    if x_content_type_options and x_content_type_options != "nosniff":
        findings.append(
            finding(
                "X-Content-Type-Options não está definido como nosniff.",
                f"{target}: X-Content-Type-Options: {headers.get('x-content-type-options', '(ausente)')}",
                "Médio",
                "O navegador pode tentar inferir o tipo do conteúdo.",
                "Defina X-Content-Type-Options: nosniff.",
                cwe=("CWE-16",),
                category="content",
            )
        )
    transfer = headers.get("transfer-encoding", "")
    content_length = headers.get("content-length", "")
    content_encoding = headers.get("content-encoding", "")
    findings.append(
        finding(
            "Metadados de transporte e tamanho coletados.",
            (
                f"{target}: Content-Length={content_length or 'não informado'}; "
                f"Content-Encoding={content_encoding or 'nenhuma'}; "
                f"Transfer-Encoding={transfer or 'não informado'}"
            ),
            "Informativo",
            "Esses metadados descrevem tamanho anunciado e codificação/transferência; não validam o corpo integral.",
            "Revise compressão e tamanho conforme os limites operacionais da aplicação.",
            category="content",
        )
    )
    return findings
