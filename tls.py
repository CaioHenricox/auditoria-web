import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from analysis_utils import finding
from models import Finding


def inspect_response(response: Any, final_url: str) -> dict[str, object]:
    parsed = urlparse(final_url)
    result: dict[str, object] = {
        "https": parsed.scheme.lower() == "https",
        "certificate_verified": None,
        "certificate_chain_length": None,
        "certificate_subject": None,
        "certificate_issuer": None,
        "certificate_expires_at": None,
        "certificate_days_remaining": None,
        "certificate_signature_algorithm": "indisponível via API TLS padrão",
        "negotiated_protocol": None,
        "negotiated_cipher": None,
        "supported_protocols": "não enumerados; sem sondagens ativas",
    }
    if parsed.scheme.lower() != "https":
        result["note"] = "A URL final não usa HTTPS."
        return result

    raw = getattr(response, "raw", None)
    connection = getattr(raw, "_connection", None)
    sock = getattr(connection, "sock", None)
    if sock is None:
        result["note"] = "Socket TLS não exposto pelo transporte; validação padrão requests mantida."
        result["certificate_verified"] = True
        return result

    result["certificate_verified"] = True
    result["negotiated_protocol"] = sock.version()
    cipher = sock.cipher()
    result["negotiated_cipher"] = cipher[0] if cipher else None
    certificate = sock.getpeercert()
    if certificate:
        subject = certificate.get("subject", ())
        issuer = certificate.get("issuer", ())
        result["certificate_subject"] = subject
        result["certificate_issuer"] = issuer
        not_after = certificate.get("notAfter")
        if not_after:
            expires_timestamp = ssl.cert_time_to_seconds(not_after)
            expires = datetime.fromtimestamp(expires_timestamp, timezone.utc)
            result["certificate_expires_at"] = expires.isoformat()
            days = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
            result["certificate_days_remaining"] = round(days, 1)
    chain_method = getattr(sock, "get_verified_chain", None)
    if callable(chain_method):
        chain = chain_method()
        result["certificate_chain_length"] = len(chain)
    return result


def analyze(
    tls_info: dict[str, object], headers: dict[str, str], target: str
) -> list[Finding]:
    findings = []
    if not tls_info.get("https"):
        return [
            finding(
                "A resposta final não usa HTTPS.",
                str(target),
                "Médio",
                "Dados de aplicação podem trafegar sem confidencialidade ou integridade TLS.",
                "Disponibilize HTTPS e redirecione HTTP para HTTPS.",
                cwe=("CWE-319",),
                cvss=7.4,
                category="tls",
            )
        ]
    days = tls_info.get("certificate_days_remaining")
    if isinstance(days, (int, float)) and days < 0:
        findings.append(
            finding(
                "Certificado TLS expirado.",
                f"{target}: data de expiração: {tls_info.get('certificate_expires_at')}",
                "Alto",
                "Clientes podem rejeitar a conexão e a identidade do servidor não é validada.",
                "Renove e implante um certificado válido para o hostname.",
                cwe=("CWE-295",),
                cvss=7.4,
                category="tls",
            )
        )
    elif isinstance(days, (int, float)) and days < 30:
        findings.append(
            finding(
                "Certificado TLS expira em menos de 30 dias.",
                f"{target}: dias restantes observados: {days}",
                "Baixo",
                "Uma renovação tardia pode causar indisponibilidade.",
                "Planeje a renovação automatizada antes da expiração.",
                category="tls",
            )
        )

    hsts = {key.lower(): value for key, value in headers.items()}.get(
        "strict-transport-security", ""
    )
    if hsts:
        import re

        match = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if not match or int(match.group(1)) < 31_536_000:
            findings.append(
                finding(
                    "HSTS ausente de max-age verificável ou com duração curta.",
                    f"{target}: Strict-Transport-Security: {hsts}",
                    "Médio",
                    "A proteção persistente contra downgrade pode ter duração reduzida.",
                    "Use max-age de pelo menos um ano após validar o impacto nos subdomínios.",
                    cwe=("CWE-319",),
                    category="tls",
                )
            )
    return findings
