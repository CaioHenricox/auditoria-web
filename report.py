import csv
import html
import json
from io import StringIO
from typing import Any


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2) + "\n"


def to_csv(report: dict[str, Any]) -> str:
    output = StringIO(newline="")
    fields = (
        "severity",
        "description",
        "evidence",
        "impact",
        "recommendation",
        "owasp",
        "cwe",
        "cvss_estimate",
        "category",
    )
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for item in report.get("findings", []):
        row = {field: item.get(field, "") for field in fields}
        writer.writerow(
            {
                **row,
                "owasp": "; ".join(item.get("owasp", [])),
                "cwe": "; ".join(item.get("cwe", [])),
            }
        )
    return output.getvalue()


def to_html(report: dict[str, Any]) -> str:
    rows = []
    for item in report.get("findings", []):
        values = [
            item.get("severity", ""),
            item.get("description", ""),
            item.get("evidence", ""),
            item.get("impact", ""),
            item.get("recommendation", ""),
            ", ".join(item.get("owasp", [])),
            ", ".join(item.get("cwe", [])),
            item.get("cvss_estimate", ""),
        ]
        rows.append(
            "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in values) + "</tr>"
        )
    target = html.escape(str(report.get("target_url", "")))
    risk = html.escape(str(report.get("risk", {}).get("level", "—")))
    return (
        "<!doctype html><html lang=\"pt\"><meta charset=\"utf-8\">"
        "<title>Relatório de auditoria HTTP</title>"
        "<style>body{font:14px Segoe UI,sans-serif;margin:2rem;color:#17221a}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #bdc9bf;"
        "padding:.5rem;text-align:left;vertical-align:top}th{background:#e6f3e9}</style>"
        f"<h1>Auditoria HTTP</h1><p>Alvo: {target}</p><p>Nível heurístico: {risk}</p>"
        "<table><thead><tr><th>Severidade</th><th>Descrição</th><th>Evidência</th>"
        "<th>Impacto</th><th>Recomendação</th><th>OWASP</th><th>CWE</th>"
        "<th>CVSS aprox.</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></html>"
    )


def to_pdf(report: dict[str, Any]) -> bytes:
    lines = [
        "HTTP Defensive Audit",
        f"Target: {report.get('target_url', '')}",
        f"Risk: {report.get('risk', {}).get('level', 'N/A')}",
        "",
    ]
    for item in report.get("findings", []):
        lines.extend(
            [
                f"[{item.get('severity', '')}] {item.get('description', '')}",
                f"Evidence: {item.get('evidence', '')}",
                f"Impact: {item.get('impact', '')}",
                f"Fix: {item.get('recommendation', '')}",
                f"References: {', '.join(item.get('owasp', []))}; {', '.join(item.get('cwe', []))}",
                f"CVSS approximate: {item.get('cvss_estimate', 'not estimated')}",
                "",
            ]
        )
    encoded_lines = [
        line.encode("latin-1", errors="replace").decode("latin-1")
        for line in lines
    ]
    pages = [encoded_lines[index : index + 48] for index in range(0, len(encoded_lines), 48)] or [[]]
    objects: list[bytes] = []
    page_ids = []
    for page_lines in pages:
        page_id = len(objects) + 4
        stream_id = page_id + 1
        page_ids.append(page_id)
        text_commands = ["BT", "/F1 9 Tf", "48 790 Td", "12 TL"]
        for line in page_lines:
            safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            text_commands.append(f"({safe}) Tj T*")
        text_commands.append("ET")
        stream = "\n".join(text_commands).encode("latin-1", errors="replace")
        objects.extend(
            [
                (
                    f"{page_id} 0 obj << /Type /Page /Parent 2 0 R "
                    f"/MediaBox [0 0 612 842] /Resources << /Font << /F1 3 0 R >> >> "
                    f"/Contents {stream_id} 0 R >> endobj"
                ).encode("latin-1"),
                f"{stream_id} 0 obj << /Length {len(stream)} >> stream\n".encode("latin-1")
                + stream
                + b"\nendstream endobj",
            ]
        )
    base = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj",
        (
            "2 0 obj << /Type /Pages /Kids ["
            + " ".join(f"{page_id} 0 R" for page_id in page_ids)
            + f"] /Count {len(page_ids)} >> endobj"
        ).encode("latin-1"),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj",
    ]
    objects = base + objects
    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(output))
        output.extend(obj + b"\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(output)


def write(path: str, report: dict[str, Any], format_name: str) -> None:
    exporters = {
        "json": (to_json, "w", "utf-8"),
        "csv": (to_csv, "w", "utf-8"),
        "html": (to_html, "w", "utf-8"),
        "pdf": (to_pdf, "wb", None),
    }
    if format_name not in exporters:
        raise ValueError(f"Formato não suportado: {format_name}")
    exporter, mode, encoding = exporters[format_name]
    if encoding is None:
        with open(path, mode) as output:
            output.write(exporter(report))
    else:
        with open(path, mode, encoding=encoding, newline="") as output:
            output.write(exporter(report))
