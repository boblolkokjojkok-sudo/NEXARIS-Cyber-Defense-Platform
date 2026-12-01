"""NEXARIS Workbench localization.

UI labels are translated here; internal page IDs, API fields and security
protocol names remain stable and are never localized.
"""
from __future__ import annotations

from typing import Dict


_RU_TO_EN: Dict[str, str] = {
    "Файл": "File", "Инструменты": "Tools", "Вид": "View", "Помощь": "Help",
    "Запустить сетевой анализатор": "Start Network Analyzer", "Открыть Web SOC": "Open Web SOC", "Выход": "Exit",
    "Очистка проекта": "Project Cleaner", "Обзор": "Dashboard", "Сетевая безопасность": "Network Security",
    "Сетевая карта": "Network Map", "Соединения": "Connections", "Узлы": "Hosts",
    "Обнаружение": "Detection", "События безопасности": "Security Events", "Оповещения": "Alerts",
    "Инциденты": "Incidents", "Риск": "Risk", "Расследование": "Investigation", "Дела": "Cases",
    "Обозреватель пакетов": "Packet Explorer", "Временная шкала": "Timeline", "Форензика": "Forensics",
    "Доказательства": "Evidence", "Реагирование": "Response", "Безопасность узлов": "Host Security",
    "Процессы": "Processes", "Лаборатория безопасности": "Security Lab", "Отчёты": "Reports",
    "Экспорт": "Export", "Настройки": "Settings", "Сетевые": "Network", "Обнаружение угроз": "Detection",
    "Расследование и доказательства": "Investigation & Evidence", "Реагирование": "Response",
    "Узлы и процессы": "Hosts & Processes", "Отчётность": "Reporting", "Интерфейс": "Interface",
    "Язык": "Language", "Русский": "Russian", "Английский": "English",
    "Применить": "Apply", "Требуется перезапуск": "Restart required",
    "Для применения нового языка перезапустите NEXARIS.": "Restart NEXARIS to apply the new language.",
}


def current_language() -> str:
    try:
        from PySide6.QtCore import QSettings
        value = str(QSettings("NEXARIS", "Workbench").value("language", "ru") or "ru").lower()
        return "en" if value.startswith("en") else "ru"
    except Exception:
        return "ru"


def set_language(language: str) -> None:
    language = "en" if str(language).lower().startswith("en") else "ru"
    from PySide6.QtCore import QSettings
    settings = QSettings("NEXARIS", "Workbench")
    settings.setValue("language", language)
    settings.sync()


def tr(text: str, language: str | None = None) -> str:
    """Translate a UI string while leaving technical identifiers untouched."""
    lang = language or current_language()
    if lang == "ru":
        return text
    return _RU_TO_EN.get(text, text)


def page_label(internal_name: str, language: str | None = None) -> str:
    return tr(internal_name, language)
