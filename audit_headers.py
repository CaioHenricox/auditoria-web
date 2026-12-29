import re
import sys
from dataclasses import asdict, dataclass, field
from urllib.parse import urljoin, urlparse

import requests

import cache as cache_analyzer
import content as content_analyzer
import cookies as cookie_analyzer
import csp as csp_analyzer
import cors as cors_analyzer
import fingerprint as fingerprint_analyzer
import headers as header_analyzer
import methods as methods_analyzer
import redirects as redirect_analyzer
import risk as risk_analyzer
import tls as tls_analyzer
from models import Finding as DetailedFinding

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

HEADER_EXPLANATIONS = {
    "Content-Security-Policy": (
        "Sem CSP, o navegador recebe menos limites para scripts e outros recursos."
    ),
    "Strict-Transport-Security": (
        "Sem HSTS, visitas futuras podem não ser forçadas a usar HTTPS."
    ),
    "X-Content-Type-Options": (
        "Sem nosniff, o navegador pode interpretar arquivos com tipo incorreto."
    ),
    "Referrer-Policy": (
        "Sem política explícita, URLs podem revelar mais informação no Referer."
    ),
    "Permissions-Policy": (
        "Sem política explícita, recursos do navegador ficam menos restritos."
    ),
}

SENSITIVE_PATHS = [
    "/.env",
    "/.git/HEAD",
    "/robots.txt",
    "/openapi.json",
]
HIGH_PRIORITY_PATHS = {"/.env", "/.git/HEAD"}
GENERIC_HTML_MAX_BYTES = 65_536
BODY_PREVIEW_BYTES = 512
SEVERITY_ORDER = {"Alto": 0, "Médio": 1, "Baixo": 2}
POSTURE_HEADERS = (
    "Server",
    "X-Powered-By",
    "Access-Control-Allow-Origin",
    "Access-Control-Allow-Credentials",
    "Cache-Control",
)


@dataclass(frozen=True)
class PathAudit:
    path: str
    target: str
    status_code: int | None
    content_type: str = ""
    content_length: int | None = None
    preview_bytes_read: int = 0
    safe_excerpt: str = ""
    generic_html: bool = False
    error: str | None = None


@dataclass(frozen=True)
class Finding:
    severity: str
    target: str
    issue: str
    recommendation: str


@dataclass(frozen=True)
class AuditReport:
    target_url: str
    final_url: str | None
    status_code: int | None
    transport: dict[str, object]
    headers: dict[str, str | None]
    cookies: list[dict[str, object]]
    path_audits: list[PathAudit]
    findings: list[Finding]
    errors: list[str]
    scope_warning: str | None
    level: str
    next_action: str
    module_findings: list[DetailedFinding] = field(default_factory=list)
    modules: dict[str, object] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        legacy_findings = [
            {
                **asdict(finding),
                "description": finding.issue,
                "evidence": finding.target,
                "impact": "O impacto depende da exposição e do contexto de aplicação.",
                "owasp": ["OWASP Top 10:2021 A05 - Security Misconfiguration"],
                "cwe": [],
                "cvss_estimate": None,
                "category": "legacy",
            }
            for finding in self.findings
        ]
        all_findings = legacy_findings + [
            finding.to_dict() for finding in self.module_findings
        ]
        all_findings.sort(
            key=lambda item: {
                "Crítico": 0,
                "Alto": 1,
                "Médio": 2,
                "Baixo": 3,
                "Informativo": 4,
            }.get(str(item.get("severity", "Informativo")), 5)
        )
        return {
            "target_url": self.target_url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "transport": self.transport,
            "headers": self.headers,
            "cookies": self.cookies,
            "paths": [asdict(result) for result in self.path_audits],
            "findings": all_findings,
            "errors": self.errors,
            "scope_warning": self.scope_warning,
            "modules": self.modules,
            "risk": risk_analyzer.calculate(all_findings),
            "summary": {
                "level": risk_analyzer.calculate(all_findings)["level"],
                "next_action": self.next_action,
            },
        }


def _looks_like_generic_html(
    content_type: str, content_length: int | None, preview: bytes
) -> bool:
    sample = preview.lstrip().lower()
    is_html = (
        "text/html" in content_type.lower()
        or "application/xhtml+xml" in content_type.lower()
        or sample.startswith((b"<!doctype html", b"<html"))
    )
    if not is_html:
        return False

    generic_markers = (
        b"404 not found",
        b"page not found",
        b"access denied",
        b"default page",
        b"welcome to nginx",
        b"it works",
    )
    has_generic_marker = any(marker in sample for marker in generic_markers)
    return (
        content_length is None
        or content_length <= GENERIC_HTML_MAX_BYTES
        or has_generic_marker
    )


def _safe_excerpt(path: str, preview: bytes) -> str:
    if path in HIGH_PRIORITY_PATHS:
        return "(omitido por segurança)"
    if path == "/openapi.json":
        return "(omitido; documentação pode conter detalhes de API)"
    if not preview:
        return "(sem trecho de resposta)"

    text = preview.decode("utf-8", errors="replace")
    text = "".join(
        character
        for character in text
        if character.isprintable() or character in "\t\n\r"
    )
    text = " ".join(text.split())
    text = re.sub(
        r"(?i)\b(password|passwd|secret|token|api[_-]?key|authorization)"
        r"\b\s*([:=])\s*([^\s,;\"']+)",
        r"\1\2[redigido]",
        text,
    )
    return text[:160] or "(sem texto imprimível)"


def _audit_path(path: str, base_url: str, timeout: float) -> PathAudit:
    target = urljoin(base_url, path)
    response = None
    try:
        response = requests.get(
            target,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
            verify=True,
        )
        content_type = response.headers.get("Content-Type", "")
        raw_length = response.headers.get("Content-Length")
        try:
            content_length = int(raw_length) if raw_length is not None else None
        except ValueError:
            content_length = None

        preview = (
            next(response.iter_content(chunk_size=BODY_PREVIEW_BYTES), b"")
            if response.status_code == 200
            else b""
        )
        generic_html = _looks_like_generic_html(
            content_type, content_length, preview
        )
        return PathAudit(
            path=path,
            target=target,
            status_code=response.status_code,
            content_type=content_type,
            content_length=content_length,
            preview_bytes_read=len(preview),
            safe_excerpt=_safe_excerpt(path, preview),
            generic_html=generic_html,
        )
    except requests.RequestException as exc:
        return PathAudit(
            path=path,
            target=target,
            status_code=None,
            error=str(exc),
        )
    finally:
        if response is not None:
            response.close()


def _path_findings(path_audits: list[PathAudit]) -> list[Finding]:
    findings = []
    for result in path_audits:
        if result.error:
            severity = "Médio" if result.path in HIGH_PRIORITY_PATHS else "Baixo"
            findings.append(
                Finding(
                    severity,
                    result.target,
                    f"Não foi possível verificar {result.path}: {result.error}",
                    "Verifique conectividade e timeout; repita apenas no alvo autorizado.",
                )
            )
        elif result.status_code == 200 and result.path in HIGH_PRIORITY_PATHS:
            if result.generic_html:
                findings.append(
                    Finding(
                        "Médio",
                        result.target,
                        "HTTP 200 em caminho prioritário, mas a resposta parece HTML genérico.",
                        "Confirme manualmente se é uma página de erro e se nenhum arquivo sensível é servido.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "Alto",
                        result.target,
                        f"HTTP 200 em caminho prioritário {result.path}; possível exposição.",
                        "Confirme manualmente sem divulgar o conteúdo e bloqueie o acesso se houver dados.",
                    )
                )
    return findings


def _make_report(
    target_url: str,
    final_url: str | None,
    status_code: int | None,
    transport: dict[str, object],
    headers: dict[str, str | None],
    cookies: list[dict[str, object]],
    path_audits: list[PathAudit],
    findings: list[Finding],
    errors: list[str],
    scope_warning: str | None,
    module_findings: list[DetailedFinding] | None = None,
    modules: dict[str, object] | None = None,
) -> AuditReport:
    detailed = sorted(
        module_findings or [],
        key=lambda item: {
            "Crítico": 0,
            "Alto": 1,
            "Médio": 2,
            "Baixo": 3,
            "Informativo": 4,
        }.get(item.severity, 5),
    )
    sorted_findings = sorted(
        findings, key=lambda finding: SEVERITY_ORDER[finding.severity]
    )
    all_severities = [finding.severity for finding in sorted_findings]
    all_severities.extend(finding.severity for finding in detailed)
    severities = set(all_severities)
    if "Crítico" in severities or "Alto" in severities:
        level = "Atenção"
    elif "Médio" in severities:
        level = "Moderado"
    else:
        level = "Baixo"

    high_priority = [item for item in detailed if item.severity in {"Crítico", "Alto"}]
    if high_priority:
        next_action = high_priority[0].recommendation
    elif sorted_findings:
        next_action = sorted_findings[0].recommendation
    elif detailed and detailed[0].severity != "Informativo":
        next_action = detailed[0].recommendation
    else:
        next_action = "Manter os controles e repetir a auditoria periodicamente."
    return AuditReport(
        target_url=target_url,
        final_url=final_url,
        status_code=status_code,
        transport=transport,
        headers=headers,
        cookies=cookies,
        path_audits=path_audits,
        findings=sorted_findings,
        errors=errors,
        scope_warning=scope_warning,
        level=level,
        next_action=next_action,
        module_findings=detailed,
        modules=modules or {},
    )


def _print_report(report: AuditReport) -> None:
    risk = risk_analyzer.calculate(report.to_dict()["findings"])
    print("=== Resumo Executivo ===")
    print(
        f"Nível geral: {risk['level']} — score heurístico {risk['score']}/100 "
        "(não é CVSS nem certificação)"
    )
    print(f"Próxima ação: {report.next_action}\n")
    print(
        "Triagem de caminhos: `/.env` e `/.git/HEAD` exigem revisão prioritária; "
        "`/robots.txt` e `/openapi.json` costumam ser públicos ou documentação."
    )
    all_issues = [finding.issue for finding in report.findings]
    all_issues.extend(finding.description for finding in report.module_findings)
    for issue_text in all_issues:
        issue = issue_text.lower()
        if "ausente" in issue or "hsts curto" in issue:
            print(f"- {issue_text}")
    print()

    print("=== Pontos fracos e melhorias ===")
    if not report.findings and not report.module_findings:
        print("Nenhum ponto fraco identificado nesta verificação.")
    for finding in report.findings:
        print(f"[{finding.severity}] {finding.target}")
        print(f"  Ponto fraco: {finding.issue}")
        print(f"  Ação recomendada: {finding.recommendation}")
    for finding in report.module_findings:
        print(f"[{finding.severity}] {finding.description}")
        print(f"  Evidência: {finding.evidence}")
        print(f"  Impacto: {finding.impact}")
        print(f"  Ação recomendada: {finding.recommendation}")
        references = [*finding.owasp, *finding.cwe]
        if references:
            print(f"  Referências: {', '.join(references)}")

    print("\n=== TLS e Certificado ===")
    if report.transport.get("certificate_verified") is True:
        print(
            "[OK] HTTPS ativo; validação de certificado e hostname aprovada "
            "pelo requests (verify=True)."
        )
        tls_details = report.modules.get("tls", {})
        if isinstance(tls_details, dict):
            print(
                "  Negociado: protocolo={}; cipher={}; cadeia={}; expira={}".format(
                    tls_details.get("negotiated_protocol") or "indisponível",
                    tls_details.get("negotiated_cipher") or "indisponível",
                    tls_details.get("certificate_chain_length") or "indisponível",
                    tls_details.get("certificate_expires_at") or "indisponível",
                )
            )
            print(
                "  Protocolos suportados não são sondados; apenas o protocolo "
                "negociado nesta conexão é observado."
            )
    elif report.transport.get("tls_error"):
        print(f"[ERRO] Validação TLS/certificado falhou: {report.transport['tls_error']}")
    elif report.transport.get("final_scheme") is None:
        print("[N/A] Não foi possível estabelecer uma resposta final para avaliar TLS.")
    else:
        print("[ATENÇÃO] A URL final não usa HTTPS; certificado não aplicável.")

    if report.final_url:
        print(f"\nAlvo final: {report.final_url} (HTTP {report.status_code})")
    for error in report.errors:
        print(f"[ERRO] {error}")
    if report.scope_warning:
        print(f"[AVISO] {report.scope_warning}")

    print("\n=== Cabeçalhos de Segurança ===")
    is_https = report.transport.get("tls_active") is True
    for header in SECURITY_HEADERS:
        value = report.headers.get(header)
        if header == "Strict-Transport-Security" and not is_https:
            print(f"[N/A] {header}: aplicável somente em HTTPS")
        elif value and value.strip():
            print(f"[PRESENTE] {header}: {value}")
        else:
            print(f"[AUSENTE] {header}: {HEADER_EXPLANATIONS[header]}")

    print("\n=== Outros Cabeçalhos de Postura ===")
    for header in POSTURE_HEADERS:
        print(f"{header}: {report.headers.get(header) or 'não informado'}")

    print("\n=== Cadeia de Redirecionamentos ===")
    chain = report.modules.get("redirects", [])
    if isinstance(chain, list) and chain:
        for hop in chain:
            if isinstance(hop, dict):
                print(
                    f"HTTP {hop.get('status_code')} {hop.get('url')}"
                    + (f" -> {hop.get('location')}" if hop.get("location") else "")
                )
    else:
        print("Nenhum salto de redirecionamento observado.")

    print("\n=== Métodos HTTP (HEAD/OPTIONS) ===")
    method_info = report.modules.get("methods", {})
    if isinstance(method_info, dict):
        print(
            f"HEAD={method_info.get('head_status', 'não consultado')}; "
            f"OPTIONS={method_info.get('options_status', 'não consultado')}; "
            f"anunciados={method_info.get('advertised_methods', [])}"
        )

    print("\n=== Cookies ===")
    if not report.cookies:
        print("Nenhum cabeçalho Set-Cookie recebido.")
    else:
        for cookie in report.cookies:
            missing = cookie["missing_flags"]
            assert isinstance(missing, list)
            statuses = {
                flag: "AUSENTE" if flag in missing else "OK"
                for flag in ("HttpOnly", "Secure", "SameSite")
            }
            same_site_value = cookie["same_site_value"]
            same_site = (
                f"OK ({same_site_value or 'sem valor'})"
                if statuses["SameSite"] == "OK"
                else "AUSENTE"
            )
            print(
                f"{cookie['name']}: HttpOnly={statuses['HttpOnly']}; "
                f"Secure={statuses['Secure']}; SameSite={same_site}"
            )

    print("\n=== Triagem de Caminhos Comuns ===")
    if report.scope_warning:
        print("Caminhos adicionais não consultados devido ao limite de hostname.")
    else:
        for result in report.path_audits:
            if result.error:
                print(f"[ERRO] {result.target}: {result.error}")
                continue

            if result.path in HIGH_PRIORITY_PATHS:
                category = "PRIORIDADE DE CHECAGEM MANUAL"
            elif result.path == "/robots.txt":
                category = "INFORMATIVO (muitas vezes público)"
            else:
                category = "DOCUMENTAÇÃO (muitas vezes pública)"

            if result.status_code == 200 and result.generic_html:
                status_message = (
                    f"[{category}] HTTP 200: {result.target} — resposta parece "
                    "HTML genérico; confirme manualmente."
                )
            elif result.status_code == 200 and result.path in HIGH_PRIORITY_PATHS:
                status_message = (
                    f"[POSSÍVEL EXPOSIÇÃO — {category}] HTTP 200: {result.target}; "
                    "revise manualmente o conteúdo."
                )
            elif result.status_code in (401, 403):
                status_message = (
                    f"[PROTEGIDO/ESCOPO RESTRITO — {category}] "
                    f"HTTP {result.status_code}: {result.target}"
                )
            else:
                status_message = f"[{category}] HTTP {result.status_code}: {result.target}"

            size = (
                f"{result.content_length} bytes"
                if result.content_length is not None
                else f"total não informado; até {result.preview_bytes_read} bytes lidos"
            )
            print(status_message)
            print(
                f"  Content-Type: {result.content_type or 'não informado'}; "
                f"tamanho: {size}"
            )
            print(f"  Trecho seguro: {result.safe_excerpt}")


def _error_report(
    target_url: str,
    message: str,
    severity: str,
    issue: str,
    recommendation: str,
    transport: dict[str, object] | None = None,
) -> dict[str, object]:
    report = _make_report(
        target_url=target_url,
        final_url=None,
        status_code=None,
        transport=transport or {},
        headers={header: None for header in (*SECURITY_HEADERS, *POSTURE_HEADERS)},
        cookies=[],
        path_audits=[],
        findings=[Finding(severity, target_url, issue, recommendation)],
        errors=[message],
        scope_warning=None,
    )
    _print_report(report)
    return report.to_dict()


def _audit_url_impl(base_url: str, timeout: float = 8.0) -> dict[str, object]:
    try:
        initial_url = urlparse(base_url)
    except ValueError as exc:
        message = f"URL inválida: {exc}"
        return _error_report(
            base_url,
            message,
            "Médio",
            message,
            "Informe uma URL absoluta válida com esquema http:// ou https://.",
        )

    if initial_url.scheme.lower() not in ("http", "https") or not initial_url.hostname:
        message = "Informe uma URL absoluta com esquema http:// ou https://."
        return _error_report(
            base_url,
            message,
            "Médio",
            message,
            "Informe uma URL absoluta válida com esquema http:// ou https://.",
        )

    try:
        response = requests.get(
            base_url,
            timeout=timeout,
            allow_redirects=True,
            stream=True,
            verify=True,
        )
    except requests.exceptions.TooManyRedirects as exc:
        message = f"Limite de redirecionamentos excedido para {base_url}: {exc}"
        return _error_report(
            base_url,
            message,
            "Médio",
            "A cadeia excedeu o limite de redirecionamentos do cliente; possível loop.",
            "Revise a configuração da cadeia e remova ciclos de redirecionamento.",
            {
                "initial_scheme": initial_url.scheme.lower(),
                "final_scheme": None,
                "tls_active": False,
                "certificate_verified": None,
            },
        )
    except requests.exceptions.SSLError as exc:
        message = f"Não foi possível validar TLS/certificado para {base_url}: {exc}"
        return _error_report(
            base_url,
            message,
            "Alto",
            "A conexão TLS ou o certificado não passou pela validação padrão.",
            "Corrija certificado, hostname e cadeia de confiança; não desative verify.",
            {
                "initial_scheme": initial_url.scheme.lower(),
                "final_scheme": None,
                "tls_active": False,
                "certificate_verified": False,
                "tls_error": str(exc),
            },
        )
    except requests.RequestException as exc:
        message = f"Não foi possível consultar {base_url}: {exc}"
        return _error_report(
            base_url,
            message,
            "Médio",
            "A auditoria inicial não pôde ser concluída.",
            "Verifique conectividade e timeout e repita a auditoria no alvo autorizado.",
            {
                "initial_scheme": initial_url.scheme.lower(),
                "final_scheme": None,
                "tls_active": False,
                "certificate_verified": None,
            },
        )

    try:
        final_url = response.url
        status_code = response.status_code
        response_headers = response.headers.copy()
        set_cookie_headers = response.raw.headers.getlist("Set-Cookie")
        final_parsed = urlparse(final_url)
        is_https = final_parsed.scheme.lower() == "https"
        try:
            tls_info = tls_analyzer.inspect_response(response, final_url)
        except (OSError, ValueError, requests.exceptions.SSLError) as exc:
            tls_info = {
                "https": is_https,
                "certificate_verified": True if is_https else None,
                "inspection_error": str(exc),
                "supported_protocols": "não enumerados; sem sondagens ativas",
            }
        redirect_history = [
            (
                item.url,
                item.status_code,
                item.headers.get("Location"),
            )
            for item in response.history
        ]
        headers_dict = dict(response_headers.items())
        body_preview = b""
        content_type = response_headers.get("Content-Type", "").lower()
        if status_code == 200 and (
            "text/html" in content_type or "application/xhtml+xml" in content_type
        ):
            body_preview = next(response.iter_content(chunk_size=4096), b"")
    except requests.RequestException as exc:
        message = f"Não foi possível analisar a resposta de {base_url}: {exc}"
        return _error_report(
            base_url,
            message,
            "Médio",
            "A resposta HTTP foi interrompida antes da análise completa.",
            "Verifique a estabilidade da conexão e repita a auditoria autorizada.",
        )
    finally:
        response.close()

    cookie_findings, cookie_data = cookie_analyzer.analyze(
        set_cookie_headers, final_url
    )

    scope_warning = None
    path_audits = []
    redirect_hostnames = [
        urlparse(item[0]).hostname for item in redirect_history
    ]
    if (
        final_parsed.hostname != initial_url.hostname
        or any(hostname != initial_url.hostname for hostname in redirect_hostnames)
    ):
        scope_warning = (
            "O hostname mudou após o redirecionamento "
            f"({initial_url.hostname} -> {final_parsed.hostname}, considerando "
            "toda a cadeia); verificações adicionais não foram consultadas."
        )
    else:
        path_audits = [
            _audit_path(path, final_url, timeout) for path in SENSITIVE_PATHS
        ]

    module_findings: list[DetailedFinding] = []
    header_findings = header_analyzer.analyze(headers_dict, final_url, is_https)
    csp_findings, csp_directives = csp_analyzer.analyze(headers_dict, final_url)
    cors_findings = cors_analyzer.analyze(headers_dict, final_url)
    cache_findings = cache_analyzer.analyze(headers_dict, final_url)
    content_findings = content_analyzer.analyze(headers_dict, final_url)
    tls_findings = tls_analyzer.analyze(tls_info, headers_dict, final_url)
    redirect_findings, redirect_chain = redirect_analyzer.analyze(
        base_url, final_url, redirect_history, status_code
    )
    fingerprint_findings, fingerprints = fingerprint_analyzer.analyze(
        headers_dict, final_url, body_preview
    )
    module_findings.extend(header_findings)
    module_findings.extend(csp_findings)
    module_findings.extend(cors_findings)
    module_findings.extend(cache_findings)
    module_findings.extend(content_findings)
    module_findings.extend(tls_findings)
    module_findings.extend(redirect_findings)
    module_findings.extend(fingerprint_findings)
    module_findings.extend(cookie_findings)

    method_observations: dict[str, object] = {"skipped": "hostname fora do escopo"}
    if not scope_warning:
        method_findings, method_observations = methods_analyzer.probe(
            final_url, initial_url.hostname or "", timeout
        )
        module_findings.extend(method_findings)

    findings = _path_findings(path_audits)
    if scope_warning:
        findings.append(
            Finding(
                "Médio",
                final_url,
                "O escopo de caminhos adicionais foi limitado após mudança de hostname.",
                "Revise o redirecionamento; audite o hostname final separadamente somente se autorizado.",
            )
        )

    transport: dict[str, object] = {
        "initial_scheme": initial_url.scheme.lower(),
        "final_scheme": final_parsed.scheme.lower(),
        "tls_active": is_https,
        "certificate_verified": True if is_https else None,
        "certificate_validation": (
            "validada pelo requests com verify=True"
            if is_https
            else "não aplicável à URL final HTTP"
        ),
        "hsts_evaluated": is_https,
    }
    modules: dict[str, object] = {
        "tls": tls_info,
        "redirects": redirect_chain,
        "methods": method_observations,
        "csp": {
            directive: list(values) for directive, values in csp_directives.items()
        },
        "fingerprint": fingerprints,
        "content_preview_bytes_read": len(body_preview),
        "protocol_enumeration": "não executada; somente negociação passiva",
        "scope": "hostname da cadeia deve permanecer igual ao inicial",
    }
    report_headers = {
        name: (
            "[redigido; detalhes analisados na seção cookies]"
            if name.lower() == "set-cookie"
            else value
        )
        for name, value in headers_dict.items()
    }
    report = _make_report(
        target_url=base_url,
        final_url=final_url,
        status_code=status_code,
        transport=transport,
        headers=report_headers,
        cookies=cookie_data,
        path_audits=path_audits,
        findings=findings,
        errors=[],
        scope_warning=scope_warning,
        module_findings=module_findings,
        modules=modules,
    )
    _print_report(report)
    return report.to_dict()


def audit_url(base_url: str, timeout: float = 8.0) -> dict[str, object]:
    from architecture import AuditEngine

    return AuditEngine().audit(base_url, timeout)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python audit_headers.py https://exemplo-staging.local")
        sys.exit(1)
    audit_url(sys.argv[1])
