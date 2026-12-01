"""Project Cleaner workspace for the NEXARIS Workbench.

Presentation layer only: the actual cleanup rules live in tools.project_cleaner.
All filesystem work is executed in a QThread so the Workbench stays responsive.
"""
from __future__ import annotations

from pathlib import Path

from tools import project_cleaner


class CleanerWorker:
    """Placeholder namespace for type documentation; runtime class is built with Qt."""


def build_cleaner_page(QtCore, QtWidgets, root: Path, parent=None):
    class Worker(QtCore.QThread):
        result = QtCore.Signal(object)

        def __init__(self, root_path, deep=False, apply=False, parent=None):
            super().__init__(parent)
            self.root_path = Path(root_path)
            self.deep = deep
            self.apply = apply

        def run(self):
            try:
                items = project_cleaner.collect(self.root_path, self.deep)
                total = sum(project_cleaner.size_of(p) for p in items)
                removed = 0
                errors = []
                if self.apply:
                    project_cleaner.write_manifest(self.root_path, self.deep, items, total, dry_run=False)
                    for p in items:
                        try:
                            if p.is_dir():
                                import shutil
                                shutil.rmtree(p)
                            else:
                                p.unlink()
                            removed += 1
                        except Exception as exc:
                            errors.append(f"{p}: {exc}")
                else:
                    project_cleaner.write_manifest(self.root_path, self.deep, items, total, dry_run=True)
                self.result.emit({
                    "ok": not errors,
                    "deep": self.deep,
                    "apply": self.apply,
                    "items": items,
                    "total": total,
                    "removed": removed,
                    "errors": errors,
                })
            except Exception as exc:
                self.result.emit({"ok": False, "error": str(exc), "items": [], "total": 0, "removed": 0, "errors": []})

    page = QtWidgets.QWidget(parent)
    layout = QtWidgets.QVBoxLayout(page)
    layout.setContentsMargins(20, 16, 20, 16)
    layout.setSpacing(10)

    title = QtWidgets.QLabel("ОЧИСТКА ПРОЕКТА")
    title.setObjectName("pageTitle")
    layout.addWidget(title)
    subtitle = QtWidgets.QLabel(
        "Поиск и удаление временных файлов NEXARIS без изменения исходников, тестов, правил, баз данных и PCAP-доказательств."
    )
    subtitle.setObjectName("pageSubtitle")
    subtitle.setWordWrap(True)
    layout.addWidget(subtitle)

    card = QtWidgets.QFrame()
    card.setObjectName("panelCard")
    card_layout = QtWidgets.QVBoxLayout(card)

    state = QtWidgets.QLabel("ГОТОВ — ОЧИСТКА НЕ ВЫПОЛНЯЕТСЯ")
    state.setObjectName("topStatus")
    card_layout.addWidget(state)

    root_label = QtWidgets.QLabel(f"PROJECT ROOT  //  {root}")
    root_label.setObjectName("panelHint")
    root_label.setWordWrap(True)
    card_layout.addWidget(root_label)

    summary = QtWidgets.QLabel("SAFE: not scanned   //   DEEP: not scanned")
    summary.setObjectName("panelTitle")
    card_layout.addWidget(summary)

    table = QtWidgets.QTableWidget(0, 3)
    table.setHorizontalHeaderLabels(["CATEGORY", "ITEMS", "SIZE"])
    table.horizontalHeader().setStretchLastSection(True)
    table.horizontalHeader().setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Stretch)
    table.setAlternatingRowColors(True)
    table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
    card_layout.addWidget(table, 1)

    details = QtWidgets.QTextEdit()
    details.setReadOnly(True)
    details.setMaximumHeight(150)
    details.setPlaceholderText("Здесь появятся результаты сканирования очистки.")
    card_layout.addWidget(details)

    buttons = QtWidgets.QHBoxLayout()
    safe_scan = QtWidgets.QPushButton("СКАНИРОВАТЬ БЕЗОПАСНО")
    safe_scan.setObjectName("secondary")
    safe_apply = QtWidgets.QPushButton("БЕЗОПАСНАЯ ОЧИСТКА")
    safe_apply.setObjectName("primary")
    deep_scan = QtWidgets.QPushButton("ГЛУБОКОЕ СКАНИРОВАНИЕ")
    deep_scan.setObjectName("secondary")
    deep_apply = QtWidgets.QPushButton("ГЛУБОКАЯ ОЧИСТКА")
    deep_apply.setObjectName("primary")
    buttons.addWidget(safe_scan)
    buttons.addWidget(safe_apply)
    buttons.addSpacing(12)
    buttons.addWidget(deep_scan)
    buttons.addWidget(deep_apply)
    buttons.addStretch()
    card_layout.addLayout(buttons)
    layout.addWidget(card, 1)

    note = QtWidgets.QLabel(
        "SAFE removes disposable caches only. DEEP additionally targets .venv/venv/build/dist. "
        "Глубокая очистка может удалить данные и требует подтверждения."
    )
    note.setObjectName("panelHint")
    note.setWordWrap(True)
    layout.addWidget(note)

    workers = []

    def classify(items):
        groups = {"КЭШ ПРОЕКТА": [], "КЭШ VENV": [], "КЭШ СБОРКИ": [], "ПРОЧЕЕ": []}
        for p in items:
            rel = p.relative_to(root)
            parts = rel.parts
            if parts and parts[0] in {".venv", "venv"}:
                groups["КЭШ VENV"].append(p)
            elif parts and parts[0] in {"build", "dist"}:
                groups["КЭШ СБОРКИ"].append(p)
            else:
                groups["КЭШ ПРОЕКТА"].append(p)
        return groups

    def fmt_bytes(n):
        if n < 1024:
            return f"{n} B"
        if n < 1024 * 1024:
            return f"{n / 1024:.1f} KB"
        if n < 1024 * 1024 * 1024:
            return f"{n / 1024 / 1024:.2f} MB"
        return f"{n / 1024 / 1024 / 1024:.2f} GB"

    def render(result):
        if not result.get("ok"):
            state.setText("● CLEANUP ERROR")
            details.setPlainText(result.get("error") or "\n".join(result.get("errors", [])))
            return
        groups = classify(result["items"])
        table.setRowCount(0)
        for name, values in groups.items():
            row = table.rowCount()
            table.insertRow(row)
            table.setItem(row, 0, QtWidgets.QTableWidgetItem(name))
            table.setItem(row, 1, QtWidgets.QTableWidgetItem(str(len(values))))
            table.setItem(row, 2, QtWidgets.QTableWidgetItem(fmt_bytes(sum(project_cleaner.size_of(p) for p in values))))
        mode = "DEEP" if result["deep"] else "SAFE"
        action = "CLEANED" if result["apply"] else "SCAN COMPLETE"
        state.setText(f"● {mode} {action}  //  {result['removed']} removed  //  {fmt_bytes(result['total'])}")
        summary.setText(f"{mode}: {len(result['items'])} candidates  //  {fmt_bytes(result['total'])}")
        lines = [str(p.relative_to(root)) for p in result["items"][:80]]
        if len(result["items"]) > 80:
            lines.append(f"... and {len(result['items']) - 80} more")
        details.setPlainText("\n".join(lines) if lines else "Nothing to clean.")

    def run_scan(deep=False, apply=False):
        if apply:
            mode = "DEEP" if deep else "SAFE"
            if mode == "DEEP":
                answer = QtWidgets.QMessageBox.warning(
                    page, "Глубокая очистка",
                    "Глубокая очистка can delete .venv/venv/build/dist.\n\n"
                    "The application may need its Python environment rebuilt afterward. Continue?",
                    QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
                    QtWidgets.QMessageBox.StandardButton.No,
                )
                if answer != QtWidgets.QMessageBox.StandardButton.Yes:
                    return
            else:
                answer = QtWidgets.QMessageBox.question(
                    page, "Безопасная очистка", "Удалить временный кэш сейчас?",
                    QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
                    QtWidgets.QMessageBox.StandardButton.No,
                )
                if answer != QtWidgets.QMessageBox.StandardButton.Yes:
                    return
        for b in (safe_scan, safe_apply, deep_scan, deep_apply):
            b.setEnabled(False)
        state.setText("○ SCANNING / CLEANING IN BACKGROUND…")
        worker = Worker(root, deep, apply, page)
        workers.append(worker)
        def done(result):
            render(result)
            for b in (safe_scan, safe_apply, deep_scan, deep_apply):
                b.setEnabled(True)
            try:
                workers.remove(worker)
            except ValueError:
                pass
            worker.deleteLater()
        worker.result.connect(done)
        worker.start()

    safe_scan.clicked.connect(lambda: run_scan(False, False))
    safe_apply.clicked.connect(lambda: run_scan(False, True))
    deep_scan.clicked.connect(lambda: run_scan(True, False))
    deep_apply.clicked.connect(lambda: run_scan(True, True))

    page._cleaner_workers = workers
    return page
