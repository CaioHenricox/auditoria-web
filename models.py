from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    description: str
    evidence: str
    severity: str
    impact: str
    recommendation: str
    owasp: tuple[str, ...] = ()
    cwe: tuple[str, ...] = ()
    cvss_estimate: float | None = None
    category: str = "configuration"

    def to_dict(self) -> dict[str, object]:
        return asdict(self)
