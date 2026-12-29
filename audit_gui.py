import json
import math
import queue
import re
import threading
from contextlib import redirect_stdout
from io import StringIO
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

import audit_headers
import requests
import report as report_writer
from architecture import AuditEngine

DEFAULT_URL = "http://127.0.0.1:8000"
DEFAULT_TIMEOUT = "8.0"

COLORS = {
    "background": "#090C0A",
    "card": "#111714",
    "input": "#161F1A",
    "border": "#23332A",
    "neon": "#00E65B",
    "button_text": "#06110A",
    "text": "#D9E5DC",
    "muted": "#8FA197",
    "warning": "#F4C76A",
    "protected": "#79BFFF",
    "exposure": "#FF7474",
}


class AuditApplication:
    def __init__(self) -> None:
        self.root = tk.Tk()

    def run(self) -> None:
        _build_window(self.root)


def _build_window(root: tk.Tk) -> None:
    root.title("Auditoria HTTP")
    root.geometry("1024x720")
    root.minsize(760, 560)
    root.configure(background=COLORS["background"])
    root.columnconfigure(0, weight=1)
    root.rowconfigure(0, weight=1)

    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(
        ".",
        background=COLORS["background"],
        foreground=COLORS["text"],
        font=("Segoe UI", 10),
    )
    style.configure("App.TFrame", background=COLORS["background"])
    style.configure(
        "Card.TFrame",
        background=COLORS["card"],
        bordercolor=COLORS["border"],
        borderwidth=1,
        relief="solid",
    )
    style.configure("Card.TLabel", background=COLORS["card"], foreground=COLORS["text"])
    style.configure(
        "Muted.Card.TLabel",
        background=COLORS["card"],
        foreground=COLORS["muted"],
    )
    style.configure(
        "Title.Card.TLabel",
        background=COLORS["card"],
        foreground=COLORS["neon"],
        font=("Segoe UI", 21, "bold"),
    )
    style.configure(
        "Section.Card.TLabel",
        background=COLORS["card"],
        foreground=COLORS["text"],
        font=("Segoe UI", 10, "bold"),
    )
    style.configure(
        "Warning.Card.TLabel",
        background=COLORS["card"],
        foreground=COLORS["warning"],
    )
    style.configure(
        "Dark.TEntry",
        fieldbackground=COLORS["input"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["border"],
        darkcolor=COLORS["border"],
        padding=8,
    )
    style.configure(
        "Neon.TButton",
        background=COLORS["neon"],
        foreground=COLORS["button_text"],
        bordercolor=COLORS["neon"],
        padding=(16, 9),
        font=("Segoe UI", 10, "bold"),
    )
    style.map(
        "Neon.TButton",
        background=[
            ("disabled", COLORS["border"]),
            ("active", "#25F477"),
        ],
        foreground=[
            ("disabled", COLORS["muted"]),
            ("!disabled", COLORS["button_text"]),
        ],
    )
    style.configure(
        "Action.TButton",
        background=COLORS["input"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        padding=(12, 8),
    )
    style.map("Action.TButton", background=[("active", COLORS["border"])])
    style.configure(
        "Risk.Neutral.TLabel",
        background=COLORS["border"],
        foreground=COLORS["muted"],
        padding=(12, 6),
        font=("Segoe UI", 9, "bold"),
    )
    style.configure(
        "Risk.Low.TLabel",
        background="#123D23",
        foreground=COLORS["neon"],
        padding=(12, 6),
        font=("Segoe UI", 9, "bold"),
    )
    style.configure(
        "Risk.Moderate.TLabel",
        background="#453718",
        foreground=COLORS["warning"],
        padding=(12, 6),
        font=("Segoe UI", 9, "bold"),
    )
    style.configure(
        "Risk.Attention.TLabel",
        background="#4A2020",
        foreground=COLORS["exposure"],
        padding=(12, 6),
        font=("Segoe UI", 9, "bold"),
    )
    style.configure(
        "Status.TLabel",
        background=COLORS["background"],
        foreground=COLORS["muted"],
        font=("Segoe UI", 9, "bold"),
    )
    style.configure(
        "Dark.Treeview",
        background=COLORS["input"],
        fieldbackground=COLORS["input"],
        foreground=COLORS["text"],
        rowheight=28,
        bordercolor=COLORS["border"],
    )
    style.configure(
        "Dark.Treeview.Heading",
        background=COLORS["card"],
        foreground=COLORS["neon"],
        font=("Segoe UI", 9, "bold"),
    )
    style.map(
        "Dark.Treeview",
        background=[("selected", "#28543A")],
        foreground=[("selected", COLORS["text"])],
    )

    app = ttk.Frame(root, style="App.TFrame", padding=20)
    app.grid(row=0, column=0, sticky="nsew")
    app.columnconfigure(0, weight=1)
    app.rowconfigure(2, weight=1)

    header = ttk.Frame(app, style="Card.TFrame", padding=(20, 18))
    header.grid(row=0, column=0, sticky="ew", pady=(0, 12))
    header.columnconfigure(0, weight=1)

    ttk.Label(
        header,
        text="Auditoria HTTP",
        style="Title.Card.TLabel",
    ).grid(row=0, column=0, sticky="w")
    ttk.Label(
        header,
        text="TLS, cabeçalhos, CSP, CORS, cookies, cache e métodos seguros",
        style="Muted.Card.TLabel",
    ).grid(row=1, column=0, sticky="w", pady=(4, 10))
    ttk.Label(
        header,
        text="AVISO DE ESCOPO: use apenas em alvos próprios, locais ou autorizados.",
        style="Warning.Card.TLabel",
        wraplength=720,
    ).grid(row=2, column=0, sticky="w")

    status_text = tk.StringVar(value="Pronto")
    risk_text = tk.StringVar(value="RISCO • —")
    risk_label = ttk.Label(
        header,
        textvariable=risk_text,
        style="Risk.Neutral.TLabel",
    )
    risk_label.grid(row=0, column=1, rowspan=2, sticky="ne", padx=(12, 0))

    inputs = ttk.Frame(app, style="Card.TFrame", padding=16)
    inputs.grid(row=1, column=0, sticky="ew", pady=(0, 12))
    inputs.columnconfigure(1, weight=1)

    ttk.Label(inputs, text="URL", style="Card.TLabel").grid(
        row=0, column=0, sticky="w", padx=(0, 8)
    )
    url_entry = ttk.Entry(inputs, style="Dark.TEntry")
    url_entry.insert(0, DEFAULT_URL)
    url_entry.grid(row=0, column=1, sticky="ew", padx=(0, 16))

    ttk.Label(inputs, text="Timeout (s)", style="Card.TLabel").grid(
        row=0, column=2, sticky="w", padx=(0, 8)
    )
    timeout_entry = ttk.Entry(inputs, style="Dark.TEntry", width=8)
    timeout_entry.insert(0, DEFAULT_TIMEOUT)
    timeout_entry.grid(row=0, column=3, sticky="w", padx=(0, 16))

    results: queue.Queue[tuple[str, dict[str, object] | None]] = queue.Queue()
    last_report: dict[str, object] | None = None

    report_card = ttk.Frame(app, style="Card.TFrame", padding=12)
    report_card.grid(row=2, column=0, sticky="nsew", pady=(0, 12))
    report_card.columnconfigure(0, weight=1)
    report_card.rowconfigure(1, weight=1)
    ttk.Label(
        report_card,
        text="RELATÓRIO",
        style="Section.Card.TLabel",
    ).grid(row=0, column=0, sticky="w", pady=(0, 8))

    notebook = ttk.Notebook(report_card)
    notebook.grid(row=1, column=0, sticky="nsew")
    summary_tab = ttk.Frame(notebook, style="Card.TFrame", padding=6)
    findings_tab = ttk.Frame(notebook, style="Card.TFrame", padding=8)
    history_tab = ttk.Frame(notebook, style="Card.TFrame", padding=8)
    notebook.add(summary_tab, text="Resumo")
    notebook.add(findings_tab, text="Achados")
    notebook.add(history_tab, text="Histórico")

    report = ScrolledText(
        summary_tab,
        wrap=tk.WORD,
        state="disabled",
        bg=COLORS["input"],
        fg=COLORS["text"],
        insertbackground=COLORS["neon"],
        selectbackground="#28543A",
        selectforeground=COLORS["text"],
        font=("Consolas", 10),
        padx=12,
        pady=12,
        relief="solid",
        borderwidth=1,
        highlightthickness=1,
        highlightbackground=COLORS["border"],
        highlightcolor=COLORS["neon"],
    )
    report.pack(fill="both", expand=True)
    report.vbar.configure(
        bg=COLORS["card"],
        activebackground=COLORS["border"],
        troughcolor=COLORS["background"],
        relief="flat",
        borderwidth=0,
        highlightthickness=0,
    )
    report.tag_configure("ok", foreground=COLORS["neon"], font=("Consolas", 10, "bold"))
    report.tag_configure(
        "missing",
        foreground=COLORS["warning"],
        font=("Consolas", 10, "bold"),
    )
    report.tag_configure(
        "protected",
        foreground=COLORS["protected"],
        font=("Consolas", 10, "bold"),
    )
    report.tag_configure(
        "exposure",
        foreground=COLORS["exposure"],
        font=("Consolas", 10, "bold"),
    )
    report.tag_configure(
        "severity_medium",
        foreground=COLORS["warning"],
        font=("Consolas", 10, "bold"),
    )
    report.tag_configure(
        "severity_low",
        foreground=COLORS["neon"],
        font=("Consolas", 10, "bold"),
    )

    findings_tab.columnconfigure(0, weight=1)
    findings_tab.rowconfigure(1, weight=1)
    filter_bar = ttk.Frame(findings_tab, style="Card.TFrame")
    filter_bar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
    filter_bar.columnconfigure(1, weight=1)
    ttk.Label(filter_bar, text="Pesquisar", style="Card.TLabel").grid(
        row=0, column=0, sticky="w", padx=(0, 8)
    )
    search_text = tk.StringVar()
    search_entry = ttk.Entry(filter_bar, textvariable=search_text, style="Dark.TEntry")
    search_entry.grid(row=0, column=1, sticky="ew", padx=(0, 10))
    severity_filter = tk.StringVar(value="Todas")
    severity_combo = ttk.Combobox(
        filter_bar,
        textvariable=severity_filter,
        values=("Todas", "Crítico", "Alto", "Médio", "Baixo", "Informativo"),
        state="readonly",
        width=14,
    )
    severity_combo.grid(row=0, column=2, sticky="e")
    findings_table = ttk.Treeview(
        findings_tab,
        columns=("severity", "category", "description", "evidence", "action"),
        show="headings",
        style="Dark.Treeview",
    )
    for column, label, width in (
        ("severity", "Severidade", 100),
        ("category", "Categoria", 110),
        ("description", "Descrição", 300),
        ("evidence", "Evidência", 260),
        ("action", "Recomendação", 300),
    ):
        findings_table.heading(column, text=label)
        findings_table.column(column, width=width, minwidth=80, stretch=True)
    findings_scroll = ttk.Scrollbar(
        findings_tab, orient="vertical", command=findings_table.yview
    )
    findings_table.configure(yscrollcommand=findings_scroll.set)
    findings_table.grid(row=1, column=0, sticky="nsew")
    findings_scroll.grid(row=1, column=1, sticky="ns")
    findings_table.tag_configure("critical", foreground=COLORS["exposure"])
    findings_table.tag_configure("high", foreground=COLORS["exposure"])
    findings_table.tag_configure("medium", foreground=COLORS["warning"])
    findings_table.tag_configure("low", foreground=COLORS["neon"])
    findings_table.tag_configure("info", foreground=COLORS["muted"])

    history_tab.columnconfigure(0, weight=1)
    history_tab.rowconfigure(0, weight=1)
    history_table = ttk.Treeview(
        history_tab,
        columns=("timestamp", "target", "risk", "score", "count"),
        show="headings",
        style="Dark.Treeview",
    )
    for column, label, width in (
        ("timestamp", "Data/hora UTC", 190),
        ("target", "Hostname", 260),
        ("risk", "Nível", 100),
        ("score", "Score", 80),
        ("count", "Achados", 90),
    ):
        history_table.heading(column, text=label)
        history_table.column(column, width=width, minwidth=70, stretch=True)
    history_scroll = ttk.Scrollbar(
        history_tab, orient="vertical", command=history_table.yview
    )
    history_table.configure(yscrollcommand=history_scroll.set)
    history_table.grid(row=0, column=0, sticky="nsew")
    history_scroll.grid(row=0, column=1, sticky="ns")

    def update_risk_badge(text: str) -> None:
        match = re.search(
            r"^Nível geral:\s*(Baixo|Moderado|Atenção)",
            text,
            re.MULTILINE,
        )
        if not match:
            risk_text.set("RISCO • —")
            risk_label.configure(style="Risk.Neutral.TLabel")
            return

        level = match.group(1)
        styles = {
            "Baixo": "Risk.Low.TLabel",
            "Moderado": "Risk.Moderate.TLabel",
            "Atenção": "Risk.Attention.TLabel",
        }
        risk_text.set(f"RISCO • {level.upper()}")
        risk_label.configure(style=styles[level])

    def refresh_findings() -> None:
        for item in findings_table.get_children():
            findings_table.delete(item)
        if last_report is None:
            return
        query = search_text.get().strip().casefold()
        selected_severity = severity_filter.get()
        for item in last_report.get("findings", []):
            if not isinstance(item, dict):
                continue
            severity = str(item.get("severity", "Informativo"))
            searchable = " ".join(
                str(item.get(key, ""))
                for key in ("description", "evidence", "impact", "recommendation", "category")
            ).casefold()
            if selected_severity != "Todas" and severity != selected_severity:
                continue
            if query and query not in searchable:
                continue
            icon = {
                "Crítico": "●",
                "Alto": "●",
                "Médio": "◆",
                "Baixo": "○",
                "Informativo": "ℹ",
            }.get(severity, "•")
            tag = {
                "Crítico": "critical",
                "Alto": "high",
                "Médio": "medium",
                "Baixo": "low",
            }.get(severity, "info")
            findings_table.insert(
                "",
                tk.END,
                values=(
                    f"{icon} {severity}",
                    item.get("category", ""),
                    item.get("description", ""),
                    item.get("evidence", ""),
                    item.get("recommendation", ""),
                ),
                tags=(tag,),
            )

    def refresh_history(records: list[dict[str, object]]) -> None:
        for item in history_table.get_children():
            history_table.delete(item)
        for record in records:
            history_table.insert(
                "",
                tk.END,
                values=(
                    record.get("timestamp", ""),
                    record.get("target", ""),
                    record.get("risk", ""),
                    record.get("score", ""),
                    record.get("finding_count", ""),
                ),
            )

    def show_result(text: str) -> None:
        report.configure(state="normal")
        report.delete("1.0", tk.END)
        for line in text.splitlines(keepends=True):
            start = report.index("end-1c")
            report.insert(tk.END, line)
            line_start = line.lstrip()
            tag = None
            if line_start.startswith("[OK]"):
                tag = "ok"
            elif line_start.startswith("[AUSENTE]"):
                tag = "missing"
            elif line_start.startswith("[PROTEGIDO/ESCOPO RESTRITO"):
                tag = "protected"
            elif line_start.startswith("[POSSÍVEL EXPOSIÇÃO"):
                tag = "exposure"
            elif line_start.startswith("[Alto]"):
                tag = "exposure"
            elif line_start.startswith("[Médio]"):
                tag = "severity_medium"
            elif line_start.startswith("[Baixo]"):
                tag = "severity_low"
            if tag:
                report.tag_add(tag, start, "end-1c")
        report.configure(state="disabled")
        update_risk_badge(text)
        refresh_findings()
        history_records = last_report.get("history", []) if last_report else []
        if isinstance(history_records, list):
            refresh_history([item for item in history_records if isinstance(item, dict)])

    def clear_report() -> None:
        nonlocal last_report
        last_report = None
        export_button.configure(state="disabled")
        show_result("")
        status_text.set("Pronto")

    def poll_result() -> None:
        nonlocal last_report
        try:
            text, last_report = results.get_nowait()
        except queue.Empty:
            root.after(100, poll_result)
            return

        show_result(text)
        export_button.configure(
            state="normal" if last_report is not None else "disabled"
        )
        audit_button.configure(state="normal")
        progress.stop()
        status_text.set("Concluído")

    def start_audit() -> None:
        nonlocal last_report
        url = url_entry.get().strip()
        if not url:
            show_result("[ERRO] Informe uma URL.")
            status_text.set("Pronto")
            return

        try:
            timeout = float(timeout_entry.get())
        except ValueError:
            show_result("[ERRO] Timeout deve ser um número positivo.")
            status_text.set("Pronto")
            return

        if not math.isfinite(timeout) or timeout <= 0:
            show_result("[ERRO] Timeout deve ser um número positivo.")
            status_text.set("Pronto")
            return

        audit_button.configure(state="disabled")
        export_button.configure(state="disabled")
        last_report = None
        status_text.set("A auditar...")
        progress.start(12)
        show_result("Auditoria em andamento...")

        def run_audit() -> None:
            output = StringIO()
            report_data = None
            try:
                with redirect_stdout(output):
                    report_data = audit_headers.audit_url(url, timeout)
                if isinstance(report_data, dict) and report_data.get("history_error"):
                    output.write(
                        f"[AVISO] Relatório concluído, mas o histórico não foi salvo: "
                        f"{report_data['history_error']}\n"
                    )
            except (ValueError, OSError, requests.RequestException) as exc:
                output.write(f"[ERRO] Auditoria não concluída: {exc}\n")
            finally:
                results.put((output.getvalue(), report_data))

        threading.Thread(target=run_audit, daemon=True).start()
        root.after(100, poll_result)

    def copy_result() -> None:
        root.clipboard_clear()
        root.clipboard_append(report.get("1.0", "end-1c"))

    def export_json() -> None:
        if last_report is None:
            return
        format_name = export_format.get().lower()
        extensions = {
            "json": ("Ficheiro JSON", "*.json"),
            "csv": ("Ficheiro CSV", "*.csv"),
            "html": ("Ficheiro HTML", "*.html"),
            "pdf": ("Ficheiro PDF", "*.pdf"),
        }
        destination = filedialog.asksaveasfilename(
            title=f"Exportar relatório {format_name.upper()}",
            defaultextension=f".{format_name}",
            initialfile=f"audit-report.{format_name}",
            filetypes=[extensions[format_name], ("Todos os ficheiros", "*.*")],
        )
        if not destination:
            return
        try:
            report_writer.write(destination, last_report, format_name)
        except (OSError, ValueError) as exc:
            messagebox.showerror(
                "Falha ao exportar JSON",
                f"Não foi possível guardar o relatório:\n{exc}",
                parent=root,
            )
            return
        messagebox.showinfo(
            "Relatório exportado",
            f"Relatório {format_name.upper()} guardado em:\n{destination}",
            parent=root,
        )

    audit_button = ttk.Button(
        inputs,
        text="Auditar",
        style="Neon.TButton",
        command=start_audit,
    )
    audit_button.grid(row=0, column=4, sticky="ew")

    actions = ttk.Frame(app, style="App.TFrame")
    actions.grid(row=3, column=0, sticky="ew")
    ttk.Button(
        actions,
        text="Copiar",
        style="Action.TButton",
        command=copy_result,
    ).pack(side="left")
    export_format = tk.StringVar(value="JSON")
    ttk.Combobox(
        actions,
        textvariable=export_format,
        values=("JSON", "CSV", "HTML", "PDF"),
        state="readonly",
        width=8,
    ).pack(side="left", padx=(8, 0))
    export_button = ttk.Button(
        actions,
        text="Exportar",
        style="Action.TButton",
        command=export_json,
        state="disabled",
    )
    export_button.pack(side="left", padx=(8, 0))
    ttk.Button(
        actions,
        text="Limpar",
        style="Action.TButton",
        command=clear_report,
    ).pack(side="left", padx=(8, 0))
    ttk.Label(
        actions,
        textvariable=status_text,
        style="Status.TLabel",
    ).pack(side="right", padx=(0, 4))
    progress = ttk.Progressbar(actions, mode="indeterminate", length=120)
    progress.pack(side="right", padx=(0, 12))
    search_text.trace_add("write", lambda *_: refresh_findings())
    severity_combo.bind(
        "<<ComboboxSelected>>",
        lambda event: refresh_findings() if event.widget is severity_combo else None,
    )

    history_engine = AuditEngine()
    try:
        refresh_history(history_engine.recent_history())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        status_text.set("Histórico indisponível")
        messagebox.showerror(
            "Falha ao ler histórico",
            f"Não foi possível carregar o histórico:\n{exc}",
            parent=root,
        )

    root.mainloop()


def main() -> None:
    AuditApplication().run()


if __name__ == "__main__":
    main()
