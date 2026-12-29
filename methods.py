from collections.abc import Mapping
from urllib.parse import urlparse

import requests

from analysis_utils import finding
from models import Finding


def probe(
    target: str,
    expected_hostname: str,
    timeout: float,
) -> tuple[list[Finding], dict[str, object]]:
    parsed = urlparse(target)
    if parsed.hostname != expected_hostname:
        return [], {"skipped": "hostname final difere do hostname inicial"}

    observations: dict[str, object] = {"skipped": None, "head_status": None, "options_status": None, "advertised_methods": []}
    findings: list[Finding] = []
    for method in ("HEAD", "OPTIONS"):
        response = None
        try:
            response = requests.request(
                method,
                target,
                timeout=timeout,
                allow_redirects=False,
                stream=True,
                verify=True,
            )
            observations[f"{method.lower()}_status"] = response.status_code
            headers: Mapping[str, str] = response.headers
            if method == "OPTIONS":
                advertised = headers.get("Allow", "")
                cors_methods = headers.get("Access-Control-Allow-Methods", "")
                methods = sorted(
                    {
                        item.strip().upper()
                        for value in (advertised, cors_methods)
                        for item in value.split(",")
                        if item.strip()
                    }
                )
                observations["advertised_methods"] = methods
                if "TRACE" in methods:
                    findings.append(
                        finding(
                            "TRACE está anunciado pelo servidor.",
                            f"{target}: OPTIONS anunciou métodos: {', '.join(methods)}. TRACE não foi enviado.",
                            "Médio",
                            "TRACE habilitado pode expor comportamento de diagnóstico desnecessário.",
                            "Desabilite TRACE no servidor se não houver necessidade operacional.",
                            cwe=("CWE-693",),
                            category="methods",
                        )
                    )
                findings.append(
                    finding(
                        "Métodos HTTP anunciados observados via OPTIONS.",
                        f"{target}: " + (", ".join(methods) or "Nenhum método informado em Allow/CORS."),
                        "Informativo",
                        "A lista publicada não garante que todos os métodos aceitem solicitações.",
                        "Mantenha apenas métodos necessários; nenhuma operação destrutiva foi executada.",
                        category="methods",
                    )
                )
        except requests.RequestException as exc:
            findings.append(
                finding(
                    f"Não foi possível concluir a requisição {method}.",
                    f"{target} ({method}): {exc}",
                    "Informativo",
                    "Os métodos disponíveis permanecem desconhecidos.",
                    "Revise conectividade e políticas do servidor; nenhum outro método será tentado.",
                    category="methods",
                )
            )
        finally:
            if response is not None:
                response.close()
    return findings, observations
