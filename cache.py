from collections.abc import Mapping
from email.utils import parsedate_to_datetime

from analysis_utils import finding
from models import Finding


def analyze(response_headers: Mapping[str, str], target: str) -> list[Finding]:
    headers = {key.lower(): value.strip() for key, value in response_headers.items()}
    findings = []
    cache_control = headers.get("cache-control", "")
    pragma = headers.get("pragma", "")
    expires = headers.get("expires", "")
    etag = headers.get("etag", "")
    last_modified = headers.get("last-modified", "")
    directives = {
        item.partition("=")[0].strip().lower()
        for item in cache_control.split(",")
        if item.strip()
    }
    if "public" in directives:
        findings.append(
            finding(
                "Cache-Control permite cache público.",
                f"{target}: Cache-Control: {cache_control}",
                "Baixo",
                "Caches compartilhados podem armazenar a resposta.",
                "Confirme que a resposta não contém dados específicos do usuário; use private/no-store se necessário.",
                cwe=("CWE-524",),
                category="cache",
            )
        )
    if "no-store" not in directives and "no-cache" not in directives and not pragma and not expires:
        findings.append(
            finding(
                "Resposta sem diretiva explícita de controle de cache.",
                f"{target}: Cache-Control, Pragma e Expires não indicam restrição de armazenamento.",
                "Informativo",
                "O comportamento de cache pode depender de heurísticas intermediárias.",
                "Defina uma política deliberada, especialmente para respostas autenticadas.",
                cwe=("CWE-524",),
                category="cache",
            )
        )
    if pragma.lower() == "no-cache" and "no-cache" not in directives:
        findings.append(
            finding(
                "Pragma: no-cache sem Cache-Control equivalente.",
                f"{target}: Pragma: {pragma}; Cache-Control: {cache_control or '(ausente)'}",
                "Baixo",
                "Pragma é uma diretiva legada e pode não controlar caches HTTP modernos.",
                "Declare as diretivas desejadas em Cache-Control.",
                category="cache",
            )
        )
    if expires:
        try:
            parsedate_to_datetime(expires)
        except (TypeError, ValueError, OverflowError):
            findings.append(
                finding(
                    "Cabeçalho Expires não contém uma data HTTP reconhecível.",
                    f"{target}: Expires: {expires}",
                    "Baixo",
                    "Clientes podem ignorar uma data de expiração inválida.",
                    "Envie uma data HTTP válida ou controle a expiração em Cache-Control.",
                    category="cache",
                )
            )
    if etag or last_modified:
        findings.append(
            finding(
                "Resposta oferece validadores de cache.",
                f"{target}: ETag: {etag or '(ausente)'}; Last-Modified: {last_modified or '(ausente)'}",
                "Informativo",
                "Validadores podem permitir revalidação condicional da representação.",
                "Confirme que validadores não revelam informação sensível nem cruzam usuários.",
                category="cache",
            )
        )
    return findings
