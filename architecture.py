from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from typing import Any

logger = logging.getLogger("audit_headers")


def safe_target(url: str) -> str:
    parsed = urlparse(url)
    host = parsed.hostname or "(host inválido)"
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}"


class HistoryStore:
    def __init__(self, path: Path | None = None, limit: int = 30) -> None:
        default_dir = Path.home() / "AppData" / "Roaming" / "AuditoriaHTTP"
        self.path = path or default_dir / "history.json"
        self.limit = limit
        self._lock = threading.Lock()

    def list(self) -> list[dict[str, object]]:
        if not self.path.exists():
            return []
        with self._lock:
            with self.path.open("r", encoding="utf-8") as source:
                records = json.load(source)
        if not isinstance(records, list):
            raise ValueError("O arquivo de histórico não contém uma lista JSON.")
        return [item for item in records if isinstance(item, dict)]

    def add(self, report: dict[str, Any]) -> list[dict[str, object]]:
        entry: dict[str, object] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": safe_target(str(report.get("target_url", ""))),
            "risk": report.get("risk", {}).get("level", "—"),
            "score": report.get("risk", {}).get("score", 0),
            "finding_count": len(report.get("findings", [])),
        }
        with self._lock:
            records: list[dict[str, object]] = []
            if self.path.exists():
                with self.path.open("r", encoding="utf-8") as source:
                    loaded = json.load(source)
                if isinstance(loaded, list):
                    records = [item for item in loaded if isinstance(item, dict)]
                else:
                    raise ValueError("O arquivo de histórico não contém uma lista JSON.")
            records.insert(0, entry)
            records = records[: self.limit]
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("w", encoding="utf-8") as output:
                json.dump(records, output, ensure_ascii=False, indent=2)
        return records


class AuditEngine:
    def __init__(self, history: HistoryStore | None = None) -> None:
        self.history = history or HistoryStore()
        if not logging.getLogger().handlers:
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s %(levelname)s %(name)s %(message)s",
            )

    def audit(self, url: str, timeout: float = 8.0) -> dict[str, Any]:
        from audit_headers import _audit_url_impl

        report = _audit_url_impl(url, timeout)
        target = safe_target(url)
        try:
            report["history"] = self.history.add(report)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            logger.error("Could not persist audit history for %s: %s", target, exc)
            report["history"] = []
            report["history_error"] = str(exc)
        risk = report.get("risk", {})
        logger.info(
            "Audit complete target=%s risk=%s findings=%s",
            target,
            risk.get("level", "unknown") if isinstance(risk, dict) else "unknown",
            len(report.get("findings", [])),
        )
        return report

    def recent_history(self) -> list[dict[str, object]]:
        return self.history.list()
