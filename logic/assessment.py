"""
Оценка защищённости: превращает список находок в понятный человеку вердикт.

Считает интегральный балл (0–100), категории, сильные стороны,
главные проблемы и рекомендации «что делать в первую очередь».
Ничего не читает из сети и не зависит от веб-слоя.
"""
from __future__ import annotations

import math

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Сколько баллов снимается за одну находку
PENALTY = {"critical": 22, "high": 12, "medium": 5, "low": 2}

# Множитель в зависимости от результата динамической проверки
VERDICT_MULT = {"confirmed": 1.0, "refuted": 0.2, "not_tested": 0.85}

CATEGORY_META = {
    "config": {"title": "Конфигурация сервера", "icon": "fa-server", "hint": "заголовки безопасности, CORS, cookie"},
    "code": {"title": "Качество кода", "icon": "fa-code", "hint": "опасные вызовы, XSS, секреты"},
    "deps": {"title": "Зависимости", "icon": "fa-boxes-stacked", "hint": "уязвимые библиотеки"},
    "logic": {"title": "Бизнес-логика", "icon": "fa-sitemap", "hint": "контроль доступа, IDOR, BOLA"},
}

GRADE_COLORS = {
    "A": "#10b981",
    "B": "#22d3ee",
    "C": "#eab308",
    "D": "#f97316",
    "E": "#ef4444",
}

CATEGORY_KEYWORDS = {
    "logic": (
        "логическ", "bola", "idor", "контрол", "control", "авторизац", "auth",
        "привилег", "mass assignment", "missing", "доступ",
    ),
    "deps": ("зависимост", "библиотек", "cve", "ghsa"),
    "config": ("csp", "стс", "hsts", "cors", "cookie", "заголов", "x-frame", "referrer", "permissions-policy"),
}


def _categorize(vuln: dict) -> str:
    rule = str(vuln.get("rule") or "").lower()
    name = str(vuln.get("name") or "").lower()
    cve = str(vuln.get("cve_id") or "").upper()

    haystack = f"{rule} {name}"
    if any(token in haystack for token in CATEGORY_KEYWORDS["logic"]):
        return "logic"
    if cve.startswith(("CVE-", "GHSA-")) or "зависимост" in haystack:
        return "deps"
    if any(token in haystack for token in CATEGORY_KEYWORDS["config"]):
        return "config"
    return "code"


def _verdict_multiplier(vuln: dict) -> float:
    verification = vuln.get("verification") or {}
    status = verification.get("status") if isinstance(verification, dict) else None
    if not status and isinstance(vuln.get("verified"), str):
        status = vuln.get("verified")
    return VERDICT_MULT.get(status or "", 1.0)


def _severity(vuln: dict) -> str:
    severity = str(vuln.get("severity") or "medium").lower()
    return severity if severity in SEVERITY_ORDER else "medium"


def _grade_for(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "Система защищена хорошо"
    if score >= 75:
        return "B", "Система защищена в целом неплохо"
    if score >= 60:
        return "C", "Защита средняя: есть заметные слабые места"
    if score >= 40:
        return "D", "Защита слабая: проблемы нужно закрывать срочно"
    return "E", "Система практически не защищена"


def build_assessment(vulnerabilities: list[dict], target: str = "", code_files: int | None = None) -> dict:
    """
    Возвращает структуру для отчёта:

        score, grade, grade_label, grade_color, verdict,
        counts, categories, top_issues, strengths, next_steps, headline
    """
    vulnerabilities = vulnerabilities or []

    # В архиве нечего анализировать: только картинки/документация
    if code_files is not None and code_files == 0 and not vulnerabilities:
        return _empty_assessment(target)

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    categories = {
        key: {"key": key, "count": 0, "worst": None, "weight": 0, **CATEGORY_META[key]}
        for key in CATEGORY_META
    }

    penalty = 0.0
    confirmed = 0
    refuted = 0
    not_tested = 0
    scored: list[tuple[float, dict]] = []

    for vuln in vulnerabilities:
        severity = _severity(vuln)
        counts[severity] += 1

        category = _categorize(vuln)
        bucket = categories[category]
        bucket["count"] += 1
        if bucket["worst"] is None or SEVERITY_ORDER[severity] > SEVERITY_ORDER[bucket["worst"]]:
            bucket["worst"] = severity

        multiplier = _verdict_multiplier(vuln)
        weight = PENALTY[severity] * multiplier
        penalty += weight
        bucket["weight"] += weight

        verification = vuln.get("verification") or {}
        status = verification.get("status") if isinstance(verification, dict) else None
        if status == "confirmed":
            confirmed += 1
        elif status == "refuted":
            refuted += 1
        elif status == "not_tested":
            not_tested += 1

        scored.append((SEVERITY_ORDER[severity] + (0.5 if status == "confirmed" else 0), vuln))

    # Экспоненциальное затухание: одна критическая находка — ~76, пять — ~20.
    score = max(0, min(100, int(round(100 * math.exp(-penalty / 80.0)))))
    grade, grade_label = _grade_for(score)

    # Категории: локальный балл 100 − собственный штраф
    for bucket in categories.values():
        bucket["score"] = max(0, min(100, int(round(100 - bucket["weight"]))))
        bucket["ok"] = bucket["count"] == 0

    # Главные проблемы — сначала тяжёлые и подтверждённые
    scored.sort(key=lambda item: item[0], reverse=True)
    top_issues = []
    for _, vuln in scored:
        if len(top_issues) >= 3:
            break
        verification = vuln.get("verification") or {}
        status = verification.get("status") if isinstance(verification, dict) else None
        top_issues.append({
            "name": vuln.get("name"),
            "severity": _severity(vuln),
            "category": _categorize(vuln),
            "why": _why_it_matters(vuln, status),
            "fix": vuln.get("recommendation") or "Проверьте рекомендации в карточке уязвимости.",
            "status": status,
        })

    # Сильные стороны
    strengths = []
    for bucket in categories.values():
        if bucket["count"] == 0:
            strengths.append(f"{bucket['title']}: проблем не найдено")

    headline = _build_headline(score, grade, counts, confirmed, refuted, target)
    next_steps = _build_next_steps(categories, counts)

    return {
        "no_code": False,
        "files_scanned": code_files,
        "score": score,
        "penalty": round(penalty, 1),
        "grade": grade,
        "grade_label": grade_label,
        "grade_color": GRADE_COLORS.get(grade, "#eab308"),
        "verdict": grade_label,
        "headline": headline,
        "counts": counts,
        "total": len(vulnerabilities),
        "confirmed": confirmed,
        "refuted": refuted,
        "not_tested": not_tested,
        "categories": [categories[key] for key in ("logic", "code", "config", "deps")],
        "top_issues": top_issues,
        "strengths": strengths,
        "next_steps": next_steps,
        "has_critical": counts["critical"] > 0,
    }


def _empty_assessment(target: str) -> dict:
    """Оценка для архива, в котором нет кода: честно говорим, что проверять нечего."""
    categories = [
        {"key": key, "count": 0, "worst": None, "weight": 0, "score": 100, "ok": True, **CATEGORY_META[key]}
        for key in ("logic", "code", "config", "deps")
    ]
    return {
        "no_code": True,
        "files_scanned": 0,
        "score": 0,
        "penalty": 0,
        "grade": "—",
        "grade_label": "Нечего анализировать",
        "grade_color": "#62666d",
        "verdict": "В архиве нет исходного кода",
        "headline": (
            f"В архиве «{target}» не найдено ни одного файла с кодом: только документация и изображения. "
            "Сканировать нечего, поэтому оценка не выставляется. "
            "Загрузите архив с исходниками проекта (.py, .js, .ts, .html, package.json, requirements.txt)."
        ),
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "total": 0,
        "confirmed": 0,
        "refuted": 0,
        "not_tested": 0,
        "categories": categories,
        "top_issues": [],
        "strengths": [],
        "next_steps": [
            "Проверьте, что скачали архив с исходным кодом, а не с документацией или скриншотами.",
            "Для OWASP Juice Shop нужен репозиторий juice-shop/juice-shop (папка с server.ts, routes/, package.json).",
            "После загрузки правильного архива повторите сканирование.",
        ],
        "has_critical": False,
    }


def _build_headline(score: int, grade: str, counts: dict, confirmed: int, refuted: int, target: str) -> str:
    what = f"Проверен объект «{target}». " if target else ""
    if counts["critical"]:
        return (
            f"{what}Обнаружены критические проблемы ({counts['critical']}), "
            "которые нужно устранять немедленно."
        )
    if counts["high"]:
        return f"{what}Есть серьёзные проблемы ({counts['high']}) — устраните их в ближайшее время."
    if counts["medium"] or counts["low"]:
        return f"{what}Критических проблем нет, но есть замечания ({counts['medium'] + counts['low']}) — их стоит закрыть."
    return f"{what}Проблем не найдено. Это не гарантирует полную защиту, но хороший знак."


def _why_it_matters(vuln: dict, status: str | None) -> str:
    severity = _severity(vuln)
    if status == "confirmed":
        return "Подтверждено реальной атакой в песочнице: защита действительно отсутствует."
    if status == "refuted":
        return "Статический анализ подозревал проблему, но реальная атака не удалась — защита сработала."
    if status == "not_tested":
        return "Требует ручной проверки: автоматически подтвердить или опровергнуть не удалось."
    if severity == "critical":
        return "Может привести к полному контролю над приложением или утечке данных."
    if severity == "high":
        return "Может привести к утечке данных или обходу защиты."
    return "Снижает общий уровень защищённости."


def _build_next_steps(categories: list[dict], counts: dict) -> list[str]:
    steps: list[str] = []
    if counts["critical"]:
        steps.append("Сначала закройте критические находки: именно они дают злоумышленнику прямой доступ к данным.")
    if "logic" in categories and categories["logic"]["count"]:
        steps.append("Проверьте контроль доступа: для каждой операции должна быть проверка роли и владельца объекта.")
    if categories["deps"]["count"]:
        steps.append("Обновите уязвимые зависимости до актуальных версий.")
    if categories["config"]["count"]:
        steps.append("Настройте заголовки безопасности: CSP, HSTS, X-Frame-Options, флаги cookie.")
    if not steps:
        steps.append("Поддерживайте регулярные сканирования: один удачный анализ не гарантирует защиту навсегда.")
    return steps
