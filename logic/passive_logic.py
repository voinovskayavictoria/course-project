"""
Пассивный анализ бизнес-логики для HTML/JS-режимов.

Никаких запросов к серверу: только разбор кода страницы.
Ищем эндпоинты в JS/HTML и помечаем потенциально опасные:
    * административные разделы, доступные из клиентского кода;
    * операции изменения/удаления, вызываемые напрямую.
"""
from __future__ import annotations

from logic.dynamic_verifier import extract_endpoints_from_html

LOGIC_RULE_NAME = "Логические уязвимости"
MAX_FINDINGS = 8
DANGEROUS_METHODS = {"DELETE", "PUT", "PATCH"}


def analyze_html_logic(html_code: str, limit: int = MAX_FINDINGS) -> list[dict]:
    """Возвращает находки по бизнес-логике, найденные в HTML/JS коде."""
    if not html_code:
        return []

    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    try:
        endpoints = extract_endpoints_from_html(html_code)
    except Exception:
        return []

    for endpoint in endpoints:
        key = (endpoint.method.upper(), endpoint.path)
        if key in seen:
            continue
        seen.add(key)

        if endpoint.is_admin and not endpoint.is_public:
            findings.append({
                "name": f"Потенциальный доступ к админ-разделу: {endpoint.path}",
                "description": (
                    f"В клиентском коде найден административный эндпоинт '{endpoint.path}' "
                    f"(источник: {endpoint.source}). Серверная часть не проверялась: "
                    "атаки в этом режиме не выполняются. Если эндпоинт не закрыт проверкой роли, "
                    "любой посетитель получит доступ к функциям администратора."
                ),
                "severity": "high",
                "recommendation": (
                    f"Убедитесь, что '{endpoint.path}' на сервере защищён проверкой роли "
                    "(например, `if not current_user.is_admin: abort(403)`)."
                ),
                "code_snippet": f"{endpoint.method} {endpoint.path}",
                "rule": LOGIC_RULE_NAME,
            })
        elif endpoint.method.upper() in DANGEROUS_METHODS:
            findings.append({
                "name": f"Опасная операция из клиентского кода: {endpoint.method} {endpoint.path}",
                "description": (
                    f"Из браузера вызывается операция '{endpoint.method} {endpoint.path}'. "
                    "Если сервер не проверяет владельца объекта, возможна подмена идентификатора (IDOR)."
                ),
                "severity": "medium",
                "recommendation": (
                    "Проверяйте на сервере, что объект принадлежит текущему пользователю, "
                    "и не полагайтесь на идентификаторы из клиентского кода."
                ),
                "code_snippet": f"{endpoint.method} {endpoint.path}",
                "rule": LOGIC_RULE_NAME,
            })

        if len(findings) >= limit:
            break

    return findings
