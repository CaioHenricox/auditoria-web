from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie

from analysis_utils import finding
from models import Finding


def _parse_cookie(raw: str) -> tuple[str, dict[str, str | bool]]:
    cookie = SimpleCookie()
    try:
        cookie.load(raw)
    except (CookieError, TypeError, ValueError):
        return raw.split(";", 1)[0].partition("=")[0].strip() or "(sem nome)", {}
    if not cookie:
        return raw.split(";", 1)[0].partition("=")[0].strip() or "(sem nome)", {}
    name, morsel = next(iter(cookie.items()))
    attributes: dict[str, str | bool] = {
        "secure": bool(morsel["secure"]),
        "httponly": bool(morsel["httponly"]),
        "samesite": morsel["samesite"].lower(),
        "path": morsel["path"],
        "domain": morsel["domain"],
        "expires": morsel["expires"],
        "max-age": morsel["max-age"],
    }
    return name, attributes


def analyze(
    set_cookie_headers: Sequence[str], target: str
) -> tuple[list[Finding], list[dict[str, object]]]:
    parsed = [_parse_cookie(header) for header in set_cookie_headers]
    counts = Counter(name for name, _ in parsed)
    findings: list[Finding] = []
    records: list[dict[str, object]] = []
    for _, (name, attrs) in zip(set_cookie_headers, parsed):
        secure = attrs.get("secure") is True
        http_only = attrs.get("httponly") is True
        same_site = str(attrs.get("samesite", "")).lower()
        path = attrs.get("path")
        domain = attrs.get("domain")
        expires = attrs.get("expires")
        max_age = attrs.get("max-age")
        persistent = False
        deletion_cookie = False
        if max_age:
            try:
                max_age_seconds = int(str(max_age))
                persistent = max_age_seconds > 0
                deletion_cookie = max_age_seconds <= 0
            except ValueError:
                persistent = True
        elif expires:
            try:
                expiry = parsedate_to_datetime(str(expires))
                if expiry.tzinfo is None:
                    expiry = expiry.replace(tzinfo=timezone.utc)
                deletion_cookie = expiry <= datetime.now(timezone.utc)
                persistent = not deletion_cookie
            except (TypeError, ValueError, OverflowError):
                persistent = True
        issues: list[str] = []
        sensitive = any(token in name.lower() for token in ("session", "auth", "token", "sid"))
        target_cookie = f"{target} (cookie {name})"

        if not secure:
            findings.append(
                finding(
                    f"Cookie {name} não define Secure.",
                    f"{target_cookie}: Set-Cookie não contém o atributo Secure.",
                    "Alto" if sensitive else "Médio",
                    "O cookie pode ser enviado sem TLS em acessos HTTP.",
                    "Defina Secure e mantenha toda a aplicação em HTTPS.",
                    cwe=("CWE-614",),
                    cvss=6.1 if sensitive else 4.3,
                    category="cookie",
                )
            )
            issues.append("Secure ausente")
        if not http_only:
            findings.append(
                finding(
                    f"Cookie {name} não define HttpOnly.",
                    f"{target_cookie}: Set-Cookie não contém o atributo HttpOnly.",
                    "Alto" if sensitive else "Médio",
                    "Scripts executados na origem podem ler o valor do cookie.",
                    "Defina HttpOnly para cookies que não precisem ser lidos por JavaScript.",
                    cwe=("CWE-1004",),
                    cvss=6.1 if sensitive else 4.3,
                    category="cookie",
                )
            )
            issues.append("HttpOnly ausente")
        if not same_site:
            findings.append(
                finding(
                    f"Cookie {name} não define SameSite.",
                    f"{target_cookie}: o atributo SameSite está ausente em Set-Cookie.",
                    "Médio",
                    "O navegador pode incluir o cookie em contextos cross-site.",
                    "Escolha SameSite=Lax ou Strict conforme o fluxo legítimo.",
                    cwe=("CWE-352",),
                    cvss=4.3,
                    category="cookie",
                )
            )
            issues.append("SameSite ausente")
        elif same_site not in {"lax", "strict", "none"}:
            findings.append(
                finding(
                    f"Cookie {name} usa valor SameSite não reconhecido.",
                    f"{target_cookie}: SameSite={same_site}",
                    "Baixo",
                    "Clientes podem tratar a política de cookie de forma inconsistente.",
                    "Use Lax, Strict ou None; None exige Secure.",
                    category="cookie",
                )
            )
        if same_site == "none" and not secure:
            findings.append(
                finding(
                    f"Cookie {name} usa SameSite=None sem Secure.",
                    f"{target_cookie}: Set-Cookie contém SameSite=None e não contém Secure.",
                    "Alto",
                    "Navegadores modernos podem rejeitar o cookie ou transportá-lo sem a proteção esperada.",
                    "Adicione Secure e use HTTPS em todas as páginas.",
                    cwe=("CWE-614", "CWE-352"),
                    cvss=6.1,
                    category="cookie",
                )
            )
        if name.startswith("__Secure-") and not secure:
            findings.append(
                finding(
                    f"Cookie {name} viola o prefixo __Secure-.",
                    f"{target_cookie}: o nome usa __Secure-, mas Secure não está definido.",
                    "Alto",
                    "O navegador pode rejeitar o cookie; o prefixo não garante a segurança pretendida.",
                    "Defina Secure e use HTTPS.",
                    category="cookie",
                )
            )
        if name.startswith("__Host-"):
            missing = []
            if not secure:
                missing.append("Secure")
            if str(path) != "/":
                missing.append("Path=/")
            if domain:
                missing.append("ausência de Domain")
            if missing:
                findings.append(
                    finding(
                        f"Cookie {name} viola requisitos do prefixo __Host-.",
                        f"{target_cookie}: requisitos não atendidos: {', '.join(missing)}.",
                        "Alto",
                        "O navegador pode rejeitar o cookie ou ele não terá o escopo esperado.",
                        "Use Secure, Path=/ e não defina Domain para cookies __Host-.",
                        category="cookie",
                    )
                )
        if persistent:
            issues.append("persistente")
        elif deletion_cookie:
            issues.append("expiração/remoção")
        else:
            issues.append("sessão")
        if counts[name] > 1:
            findings.append(
                finding(
                    f"Cookie duplicado: {name}.",
                    f"{target_cookie}: foram observados {counts[name]} cabeçalhos Set-Cookie com esse nome.",
                    "Baixo",
                    "Cookies homônimos com Path/Domain diferentes podem gerar comportamento ambíguo.",
                    "Revise os escopos Path/Domain e remova definições duplicadas não intencionais.",
                    category="cookie",
                )
            )
        records.append(
            {
                "name": name,
                "secure": secure,
                "httponly": http_only,
                "samesite": same_site or None,
                "same_site_value": same_site or None,
                "missing_flags": [
                    flag
                    for flag, present in (
                        ("HttpOnly", http_only),
                        ("Secure", secure),
                        ("SameSite", bool(same_site)),
                    )
                    if not present
                ],
                "flags": {
                    "HttpOnly": http_only,
                    "Secure": secure,
                    "SameSite": bool(same_site),
                },
                "persistent": persistent,
                "session_cookie": not persistent,
                "duplicate": counts[name] > 1,
                "deletion_cookie": deletion_cookie,
                "issues": issues,
            }
        )
    return findings, records
