from collections.abc import Mapping
from html.parser import HTMLParser

from analysis_utils import finding
from models import Finding


class _GeneratorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.generators: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        values = {key.lower(): value or "" for key, value in attrs}
        if values.get("name", "").lower() == "generator":
            self.generators.append(values.get("content", ""))


def analyze(
    response_headers: Mapping[str, str], target: str, body_preview: bytes = b""
) -> tuple[list[Finding], list[str]]:
    headers = {key.lower(): value.strip() for key, value in response_headers.items()}
    signals = []
    for name in ("server", "x-powered-by", "via", "x-cache", "cf-ray", "x-cdn"):
        value = headers.get(name)
        if value:
            signals.append(f"{name}: {value}")
    parser = _GeneratorParser()
    if body_preview:
        try:
            parser.feed(body_preview.decode("utf-8", errors="replace"))
        except (ValueError, AssertionError):
            pass
    signals.extend(f"meta generator: {value}" for value in parser.generators if value)

    lower_signals = " ".join(signals).lower()
    technology_hints = []
    for marker, label in (
        ("cloudflare", "possível CDN/proxy Cloudflare"),
        ("cf-ray", "possível rede Cloudflare"),
        ("x-amz-cf-id", "possível Amazon CloudFront"),
        ("x-akamai", "possível CDN Akamai"),
        ("akamai", "possível CDN/proxy Akamai"),
        ("x-served-by", "possível CDN Fastly"),
        ("x-iinfo", "possível proxy/WAF Imperva"),
        ("x-sucuri", "possível proxy/WAF Sucuri"),
        ("via:", "proxy intermediário indicado por Via"),
    ):
        if marker in lower_signals and label not in technology_hints:
            technology_hints.append(label)
    signals.extend(technology_hints)

    findings = []
    if signals:
        findings.append(
            finding(
                "Sinais públicos de tecnologia foram observados.",
                f"{target}: " + "; ".join(signals),
                "Informativo",
                "Banners podem ajudar a identificar componentes e versões divulgadas.",
                "Remova versões desnecessárias dos banners; não exponha dados internos.",
                cwe=("CWE-200",),
                category="fingerprint",
            )
        )
    return findings, signals
