from collections.abc import Mapping

from analysis_utils import finding
from models import Finding

DIRECTIVES = {
    "default-src",
    "script-src",
    "style-src",
    "object-src",
    "base-uri",
    "frame-ancestors",
    "report-to",
    "report-uri",
    "upgrade-insecure-requests",
}
KNOWN_DIRECTIVES = DIRECTIVES | {
    "script-src-elem",
    "script-src-attr",
    "style-src-elem",
    "style-src-attr",
    "img-src",
    "connect-src",
    "font-src",
    "media-src",
    "frame-src",
    "child-src",
    "worker-src",
    "manifest-src",
    "form-action",
    "sandbox",
    "block-all-mixed-content",
    "trusted-types",
    "require-trusted-types-for",
    "navigate-to",
    "plugin-types",
    "prefetch-src",
    "report-uri",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "require-sri-for",
    "require-trusted-types-for",
    "trusted-types",
    "webrtc",
}


def parse_with_diagnostics(
    policy: str,
) -> tuple[dict[str, tuple[str, ...]], list[str]]:
    directives: dict[str, tuple[str, ...]] = {}
    diagnostics = []
    for section in policy.split(";"):
        tokens = section.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name in directives:
            diagnostics.append(f"Diretiva duplicada ignorada: {name}.")
            continue
        directives[name] = tuple(tokens[1:])
        if name not in KNOWN_DIRECTIVES:
            diagnostics.append(f"Diretiva não reconhecida: {name}.")
    return directives, diagnostics


def parse(policy: str) -> dict[str, tuple[str, ...]]:
    return parse_with_diagnostics(policy)[0]


def analyze(response_headers: Mapping[str, str], target: str) -> tuple[list[Finding], dict[str, tuple[str, ...]]]:
    policy = response_headers.get("Content-Security-Policy", "")
    if not policy:
        return [], {}
    directives, diagnostics = parse_with_diagnostics(policy)
    findings: list[Finding] = []
    def add(description: str, evidence: str, severity: str, impact: str, recommendation: str, cwe: tuple[str, ...] = ()) -> None:
        findings.append(
            finding(
                description,
                f"{target}: {evidence}",
                severity,
                impact,
                recommendation,
                cwe=cwe,
                category="csp",
            )
        )

    for diagnostic in diagnostics:
        add(
            diagnostic,
            policy,
            "Baixo",
            "Clientes ignoram diretivas duplicadas ou não reconhecidas, podendo divergir da intenção da política.",
            "Remova duplicatas e valide diretivas suportadas pelos navegadores alvo.",
        )
    for directive in ("default-src", "script-src", "style-src", "object-src", "base-uri", "frame-ancestors"):
        if directive not in directives:
            add(
                f"CSP sem {directive}.",
                f"A política não contém a diretiva {directive}.",
                "Médio" if directive in {"default-src", "object-src", "base-uri", "frame-ancestors"} else "Baixo",
                f"A política não define explicitamente o comportamento de {directive}.",
                f"Defina {directive} explicitamente de acordo com os recursos legítimos.",
                ("CWE-693",),
            )

    for directive, sources in directives.items():
        for source in sources:
            normalized = source.strip("'").lower()
            if normalized == "*" or normalized.startswith("*."):
                add(
                    f"CSP permite wildcard em {directive}.",
                    f"{directive} contém a fonte {source}.",
                    "Médio",
                    "A política permite carregar recursos de uma gama muito ampla de origens.",
                    "Substitua o wildcard por origens explicitamente confiáveis.",
                )
            if normalized in {"unsafe-inline", "unsafe-eval"}:
                add(
                    f"CSP permite {normalized}.",
                    f"{directive} contém '{normalized}'.",
                    "Alto" if normalized == "unsafe-eval" else "Médio",
                    "A diretiva reduz a proteção CSP contra execução/injeção de scripts.",
                    "Prefira nonces ou hashes; remova a diretiva insegura quando possível.",
                    ("CWE-693",),
                )

    if "'none'" not in {value.lower() for value in directives.get("object-src", ())}:
        if "object-src" in directives:
            add(
                "CSP permite conteúdo de object-src.",
                f"object-src { ' '.join(directives['object-src']) }",
                "Baixo",
                "Conteúdo de plugin pode aumentar a superfície de execução no navegador.",
                "Defina object-src 'none' se a aplicação não precisar de plugins.",
            )
    if "report-to" not in directives and "report-uri" not in directives:
        add(
            "CSP não declara destino de relatórios.",
            "Ausentes as diretivas report-to e report-uri.",
            "Informativo",
            "Violações CSP não serão reportadas por essas diretivas.",
            "Considere adicionar report-to ou report-uri e monitorar os relatórios.",
        )
    if "upgrade-insecure-requests" not in directives:
        add(
            "CSP não inclui upgrade-insecure-requests.",
            "Diretiva ausente.",
            "Informativo",
            "Referências HTTP na página não serão atualizadas por essa diretiva.",
            "Considere upgrade-insecure-requests após validar recursos legados.",
        )
    return findings, directives
