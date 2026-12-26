"""
Главный модуль анализа бизнес-логики.

Объединяет работу четырёх модулей:
    1. route_extractor  — извлекает маршруты из кода
    2. state_builder    — строит граф состояний и находит аномалии
    3. mutation_engine  — генерирует сценарии атак с curl-командами
    4. verifier         — проверяет по коду, есть ли защита

Возвращает список findings в формате, совместимом с проектом:
    {name, description, severity, recommendation, code_snippet, rule,
     verification, scenario}

Полный конвейер доступен через analyze_logic_full() — он дополнительно
отдаёт граф состояний и сценарии для песочницы.
"""
from __future__ import annotations

from pathlib import Path

from logic.app_model import build_app_model
from logic.llm_semantics import label_routes
from logic.patches import attach_patches
from logic.route_extractor import extract_routes_from_project
from logic.state_builder import build_state_graph
from logic.mutation_engine import generate_scenarios
from logic.verifier import verify_scenarios


# Имя правила — используется в фильтре enabled_rules
LOGIC_RULE_NAME = "Логические уязвимости"

# Статус проверки до запуска песочницы
STATIC_ONLY = "static_only"

# Сколько логических находок показывать: один и тот же маршрут может
# встретиться в нескольких файлах и в собранных бандлах.
MAX_LOGIC_FINDINGS = 40


def analyze_logic(
    project_root: str,
    max_depth: int | None = None,
    enabled_rules: set[str] | None = None,
    base_url: str = "https://target.example.com",
    use_llm: bool = True,
) -> list[dict]:
    """Только статический анализ: список находок в формате проекта."""
    return analyze_logic_full(project_root, max_depth=max_depth, enabled_rules=enabled_rules,
                              base_url=base_url, use_llm=use_llm)["findings"]


def analyze_logic_full(
    project_root: str,
    max_depth: int | None = None,
    enabled_rules: set[str] | None = None,
    base_url: str = "https://target.example.com",
    use_llm: bool = True,
) -> dict:
    """
    Полный конвейер: маршруты → граф → сценарии → верификация → находки.

    Возвращает:
        {
          "findings": [...],   # находки в формате проекта
          "routes": [...],     # извлечённые маршруты
          "graph": {...},      # граф состояний и аномалии
          "scenarios": [...],  # объекты Scenario для песочницы
        }
    """
    empty = {"findings": [], "routes": [], "graph": {}, "model": {}, "scenarios": []}

    # Если включён фильтр и в нём нет правила "Логические уязвимости" — выходим
    if enabled_rules is not None:
        rules_lower = {str(r).strip().lower() for r in enabled_rules if str(r).strip()}
        if LOGIC_RULE_NAME.lower() not in rules_lower:
            return empty

    root = Path(project_root)
    if not root.exists() or not root.is_dir():
        return empty

    # --- Шаг 1. Извлекаем маршруты ---
    try:
        routes = extract_routes_from_project(str(root), max_depth=max_depth)
    except Exception:
        return empty

    if not routes:
        return empty

    # --- Шаг 2. Строим граф состояний ---
    try:
        graph = build_state_graph(routes)
    except Exception:
        return empty

    anomalies = graph.get("anomalies", [])

    # --- Шаг 3. Генерируем сценарии атак ---
    scenarios = []
    if anomalies:
        try:
            scenarios = generate_scenarios(anomalies, base_url=base_url)
        except Exception:
            return {"findings": [], "routes": [r.to_dict() for r in routes], "graph": graph, "scenarios": []}

    # --- Шаг 4. Верифицируем сценарии по коду ---
    verifications = []
    if scenarios:
        try:
            verifications = verify_scenarios(scenarios, project_root=str(root))
        except Exception:
            verifications = []

    verification_by_key = {(v.get("path"), v.get("method")): v for v in verifications}

    # --- Шаг 5. Преобразуем подтверждённые уязвимости в findings ---
    findings: list[dict] = []
    for scenario in scenarios:
        verification = verification_by_key.get((scenario.path, scenario.method), {})
        if not verification.get("verified"):
            continue

        findings.append({
            "name": f"{scenario.attack_type} — {scenario.method} {scenario.path}",
            "description": _build_description(scenario, verification),
            "severity": scenario.severity,
            "recommendation": _build_recommendation(scenario.attack_type),
            "code_snippet": _build_code_snippet(scenario, verification),
            "rule": LOGIC_RULE_NAME,
            "verification": {
                "status": STATIC_ONLY,
                "reason": verification.get("verification_reason", ""),
                "function_source": verification.get("function_source", ""),
            },
            "scenario": scenario.to_dict(),
        })

    # Один и тот же маршрут может быть объявлен в нескольких файлах
    # (исходники + собранные бандлы) — оставляем по одной находке на маршрут.
    unique: dict[str, dict] = {}
    for finding in findings:
        unique.setdefault(finding["name"], finding)

    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    deduped = sorted(
        unique.values(),
        key=lambda item: severity_rank.get(str(item.get("severity", "")).lower(), 0),
        reverse=True,
    )

    # Семантическая разметка маршрутов через LLM (если доступна)
    semantics = {}
    if use_llm:
        try:
            semantics = label_routes(routes)
        except Exception:
            semantics = {}

    try:
        model = build_app_model(routes, project_root=str(root), semantics=semantics)
    except Exception:
        model = {}

    final_findings = deduped[:MAX_LOGIC_FINDINGS]
    try:
        attach_patches(final_findings)
    except Exception:
        pass

    return {
        "findings": final_findings,
        "routes": [r.to_dict() for r in routes],
        "graph": graph,
        "model": model,
        "semantics": semantics,
        "scenarios": scenarios,
    }


# ============================================================
# Формирование текста находок
# ============================================================

def _build_description(scenario, verification) -> str:
    """Формирует понятное описание находки."""
    parts = [f"[{scenario.attack_type}]"]

    if scenario.reason:
        parts.append(scenario.reason)

    if verification.get("verification_reason"):
        parts.append(verification["verification_reason"])

    parts.append(f"Файл: {scenario.file}, строка {scenario.line}.")

    if scenario.test_params:
        params_text = ", ".join(f"{k}={v}" for k, v in scenario.test_params.items())
        parts.append(f"Тестовые параметры: {params_text}.")

    return " ".join(parts)


def _build_recommendation(attack_type: str) -> str:
    """Формирует понятную рекомендацию по типу атаки."""
    at = (attack_type or "").lower()

    if "bola" in at:
        return (
            "Добавьте проверку роли пользователя в обработчике: например, "
            "`if not current_user.is_admin: abort(403)`. "
            "Также убедитесь, что эндпоинт закрыт middleware авторизации."
        )

    if "idor" in at:
        return (
            "Добавьте проверку принадлежности объекта пользователю: например, "
            "`if order.user_id != current_user.id: abort(403)`. "
            "Не доверяйте идентификаторам из запроса — всегда сверяйте с текущим пользователем."
        )

    if "missing authentication" in at:
        return (
            "Закройте эндпоинт авторизацией: добавьте декоратор "
            "`@login_required` или middleware проверки токена/сессии."
        )

    if "broken access control" in at:
        return (
            "Проверьте права доступа перед выполнением операции: "
            "явно сверяйте роль пользователя и владельца ресурса."
        )

    return "Проверьте контроль доступа к эндпоинту."


def _build_code_snippet(scenario, verification) -> str:
    """Формирует code_snippet: curl-команды или исходник функции."""
    if scenario.curl_examples:
        lines = ["# Проверочные запросы:"]
        lines.extend(scenario.curl_examples[:3])  # не больше трёх примеров
        return "\n".join(lines)

    function_source = verification.get("function_source", "")
    if function_source:
        return function_source[:500]

    return ""
