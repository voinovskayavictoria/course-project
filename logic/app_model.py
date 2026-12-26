"""
Модель приложения для анализа бизнес-логики.

В отличие от «трёх ролей по подстрокам пути», здесь строится:
    1. семантика каждого эндпоинта: ресурс, действие, чувствительность, ожидаемая роль;
    2. матрица доступа «эндпоинт × роль» с указанием, чем именно защищено;
    3. цепочки атак — последовательности шагов, которые приводят к компрометации;
    4. инварианты предметной области и места, где они не проверяются.

Модуль работает поверх Route из logic.route_extractor и не зависит от веб-слоя.
Семантику можно уточнять через LLM (см. logic/llm_semantics.py), но без неё
работает детерминированный разбор путей и параметров.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field

from logic.route_extractor import Route

# ------------------------------------------------------------
# Словари предметной области
# ------------------------------------------------------------

ROLE_PUBLIC = "public"
ROLE_USER = "authenticated"
ROLE_ADMIN = "admin"

ROLE_LABELS = {
    ROLE_PUBLIC: "Гость",
    ROLE_USER: "Пользователь",
    ROLE_ADMIN: "Администратор",
}

ADMIN_WORDS = ("admin", "manage", "staff", "superuser", "internal", "backoffice", "moderator")

# Ресурсы, утечка или изменение которых критично
SENSITIVE_RESOURCES = {
    "user", "users", "account", "accounts", "profile", "profiles",
    "order", "orders", "payment", "payments", "invoice", "invoices",
    "card", "cards", "role", "roles", "permission", "permissions",
    "admin", "session", "sessions", "token", "tokens", "password", "secret",
}

ACTION_BY_METHOD = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "create",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
}

# Признаки действия в самом пути (если метод неинформативен)
ACTION_WORDS = {
    "delete": "delete", "remove": "delete", "destroy": "delete",
    "update": "update", "edit": "update", "patch": "update", "change": "update",
    "create": "create", "add": "create", "new": "create", "register": "create",
    "list": "read", "all": "read", "view": "read", "get": "read", "show": "read",
    "login": "auth", "logout": "auth", "signin": "auth", "signup": "auth",
    "export": "export", "download": "read", "upload": "create",
}

# Инварианты: (параметр/признак) -> правило, которое должно проверяться в коде
ACTION_LABELS = {
    "update": "Изменение",
    "delete": "Удаление",
    "create": "Создание",
    "read": "Чтение",
}

INVARIANTS = {
    "order_id": "Заказ должен принадлежать текущему пользователю (order.user_id == current_user.id)",
    "user_id": "Доступ к данным пользователя только для него самого или администратора",
    "profile_id": "Профиль должен принадлежать текущему пользователю",
    "file_id": "Файл должен принадлежать текущему пользователю",
    "role": "Роль может назначать только администратор, и только не себе",
    "is_admin": "Флаг администратора нельзя устанавливать из запроса",
    "price": "Цена и сумма заказа не должны приниматься от клиента",
    "status": "Статус заказа меняется только через разрешённые переходы процесса",
}


# ------------------------------------------------------------
# Модель эндпоинта
# ------------------------------------------------------------

@dataclass
class EndpointInfo:
    path: str
    method: str
    handler: str
    file: str
    line: int
    resource: str = ""
    action: str = ""
    sensitivity: str = "low"          # low | medium | high
    expected_role: str = ROLE_PUBLIC
    actual_role: str = ROLE_PUBLIC
    guards: list[str] = field(default_factory=list)
    evidence: str = ""
    purpose: str = ""
    risk: str = "ok"                  # ok | risk | warn
    reasons: list[str] = field(default_factory=list)
    semantics_source: str = "heuristic"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "method": self.method,
            "handler": self.handler,
            "file": self.file,
            "line": self.line,
            "resource": self.resource,
            "action": self.action,
            "sensitivity": self.sensitivity,
            "expected_role": self.expected_role,
            "actual_role": self.actual_role,
            "guards": list(self.guards),
            "evidence": self.evidence,
            "risk": self.risk,
            "reasons": list(self.reasons),
            "semantics_source": self.semantics_source,
            "purpose": self.purpose,
        }


# ------------------------------------------------------------
# Разбор пути
# ------------------------------------------------------------

def _segments(path: str) -> list[str]:
    result = []
    for raw in path.strip("/").split("/"):
        if not raw:
            continue
        if raw.startswith("<") or raw.startswith(":") or raw.startswith("{"):
            continue
        if raw in {"api", "rest", "v1", "v2", "v3", "ajax"}:
            continue
        result.append(raw.lower())
    return result


def _resource_of(path: str) -> str:
    segments = _segments(path)
    return segments[-1] if segments else "root"


def _action_of(path: str, method: str) -> str:
    for segment in reversed(_segments(path)):
        if segment in ACTION_WORDS:
            return ACTION_WORDS[segment]
    return ACTION_BY_METHOD.get(method.upper(), "read")


def _path_has_admin_word(path: str) -> bool:
    low = path.lower()
    return any(word in low for word in ADMIN_WORDS)


def _sensitivity(resource: str, action: str, path: str) -> str:
    if _path_has_admin_word(path):
        return "high"
    if action in {"delete", "update"} and resource in SENSITIVE_RESOURCES:
        return "high"
    if resource in SENSITIVE_RESOURCES:
        return "medium"
    if action in {"delete", "update", "create"}:
        return "medium"
    return "low"


def _expected_role(path: str, method: str, resource: str, action: str) -> str:
    if _path_has_admin_word(path):
        return ROLE_ADMIN
    segments = _segments(path)
    public_paths = {"login", "logout", "register", "signup", "signin", "auth"}
    if segments and segments[0] in public_paths:
        return ROLE_PUBLIC
    # «мои» данные — всегда требуют входа
    if segments and (segments[0] in {"my", "me", "profile", "account", "settings"} or segments[0].startswith("my-")):
        return ROLE_USER
    if method.upper() in {"GET", "HEAD", "OPTIONS"} and resource in {"products", "product", "catalog", "about", "index", "home"}:
        return ROLE_PUBLIC
    if action == "read" and resource not in SENSITIVE_RESOURCES:
        return ROLE_PUBLIC
    return ROLE_USER


def _actual_role(route: Route) -> str:
    if route.has_role_check:
        return ROLE_ADMIN
    if route.has_auth:
        return ROLE_USER
    return ROLE_PUBLIC


def _guard_evidence(route: Route) -> str:
    if route.middleware:
        return "декораторы: " + ", ".join(route.middleware)
    return "проверок в декораторах нет"


def _describe_risk(endpoint: EndpointInfo) -> None:
    order = {ROLE_PUBLIC: 0, ROLE_USER: 1, ROLE_ADMIN: 2}
    expected = order.get(endpoint.expected_role, 0)
    actual = order.get(endpoint.actual_role, 0)

    if actual >= expected:
        endpoint.risk = "ok"
        return

    endpoint.risk = "risk" if endpoint.sensitivity == "high" else "warn"

    if expected == order[ROLE_ADMIN] and actual == order[ROLE_PUBLIC]:
        endpoint.reasons.append(
            "Административная операция доступна без авторизации: любой гость получает функции администратора."
        )
    elif expected == order[ROLE_ADMIN] and actual == order[ROLE_USER]:
        endpoint.reasons.append(
            "Административная операция доступна любому авторизованному пользователю: роль не проверяется."
        )
    elif expected == order[ROLE_USER] and actual == order[ROLE_PUBLIC]:
        endpoint.reasons.append(
            f"Операция «{endpoint.action}» над ресурсом «{endpoint.resource}» доступна без входа в систему."
        )

    if endpoint.action in {"update", "delete"} and endpoint.actual_role == ROLE_PUBLIC:
        endpoint.reasons.append(
            "Изменение данных без авторизации: злоумышленник может менять чужие объекты."
        )


# ------------------------------------------------------------
# Построение модели
# ------------------------------------------------------------

def _relative(path: str, project_root: str | None) -> str:
    """Путь к файлу относительно корня проекта — без временных каталогов."""
    if not project_root:
        return path
    try:
        return os.path.relpath(path, project_root).replace("\\", "/")
    except Exception:
        return path


def _validate_semantics(
    path: str,
    method: str,
    resource: str,
    action: str,
    expected: str | None,
    sensitivity: str | None,
) -> tuple[str, str]:
    """Жёсткие правила поверх ответа LLM: не даём модели занизить требования."""
    order = {ROLE_PUBLIC: 0, ROLE_USER: 1, ROLE_ADMIN: 2}
    expected = expected if expected in order else ROLE_PUBLIC
    sensitivity = sensitivity if sensitivity in {"low", "medium", "high"} else "medium"

    segments = _segments(path)
    low = path.lower()

    # Вход/регистрация всегда публичны
    if segments and segments[0] in {"login", "logout", "register", "signup", "signin", "auth"}:
        return ROLE_PUBLIC, "medium"

    # Административные пути всегда требуют админа
    if _path_has_admin_word(path):
        return ROLE_ADMIN, "high"

    # Объект по идентификатору: чтение и изменение чужих данных
    has_id = bool(_path_param_names(path))
    if has_id and action in {"read", "update", "delete"}:
        if order[expected] < order[ROLE_USER]:
            expected = ROLE_USER
        sensitivity = "high"

    # Изменение/удаление всегда минимум для авторизованного
    if action in {"update", "delete"} and order[expected] < order[ROLE_USER]:
        expected = ROLE_USER
        sensitivity = "high"

    return expected, sensitivity


def _path_param_names(path: str) -> list[str]:
    import re as _re
    return _re.findall(r"<(?:[^:>]+:)?(\w+)>", path) + _re.findall(r":(\w+)", path)


def build_app_model(routes: list[Route], project_root: str | None = None, semantics: dict | None = None) -> dict:
    """Строит эндпоинты, матрицу доступа и цепочки атак."""
    endpoints: list[EndpointInfo] = []

    for route in routes:
        resource = _resource_of(route.path)
        action = _action_of(route.path, route.method)
        expected = _expected_role(route.path, route.method, resource, action)
        sensitivity = _sensitivity(resource, action, route.path)
        actual = _actual_role(route)

        purpose = ""
        info_source = "heuristic"
        if semantics:
            label = semantics.get((route.method.upper(), route.path))
            if label:
                resource = label.get("resource") or resource
                action = label.get("action") or action
                expected = label.get("required_role") or expected
                sensitivity = label.get("sensitivity") or sensitivity
                purpose = label.get("purpose", "")
                info_source = label.get("source", "llm")

                # Валидатор инвариантов: LLM предлагает, правила проверяют.
                expected, sensitivity = _validate_semantics(
                    route.path, route.method, resource, action, expected, sensitivity
                )
                info_source = "llm+validator" if info_source.startswith("llm") else info_source

        info = EndpointInfo(
            path=route.path,
            method=route.method,
            handler=route.handler,
            file=_relative(route.file, project_root),
            line=route.line,
            resource=resource,
            action=action,
            sensitivity=sensitivity,
            expected_role=expected,
            actual_role=actual,
            guards=list(route.middleware),
            evidence=_guard_evidence(route),
            purpose=purpose,
        )
        info.semantics_source = info_source
        _describe_risk(info)
        endpoints.append(info)

    matrix = _build_matrix(endpoints)
    chains = _build_chains(endpoints)
    invariants = _build_invariants(endpoints)

    risky = [e for e in endpoints if e.risk == "risk"]
    warnings = [e for e in endpoints if e.risk == "warn"]

    return {
        "endpoints": [e.to_dict() for e in endpoints],
        "matrix": matrix,
        "chains": chains,
        "invariants": invariants,
        "summary": {
            "total_endpoints": len(endpoints),
            "risky": len(risky),
            "warnings": len(warnings),
            "confirmed_chains": len([c for c in chains if c["feasible"]]),
            "roles": [ROLE_PUBLIC, ROLE_USER, ROLE_ADMIN],
        },
    }


def _build_matrix(endpoints: list[EndpointInfo]) -> list[dict]:
    """Матрица «эндпоинт × роль»: кто реально может вызвать эндпоинт."""
    order = {ROLE_PUBLIC: 0, ROLE_USER: 1, ROLE_ADMIN: 2}
    rows = []
    for endpoint in endpoints:
        level = order[endpoint.actual_role]
        rows.append({
            "path": endpoint.path,
            "method": endpoint.method,
            "resource": endpoint.resource,
            "action": endpoint.action,
            "purpose": endpoint.purpose,
            "purpose": endpoint.purpose,
            "sensitivity": endpoint.sensitivity,
            "expected_role": endpoint.expected_role,
            # Отмечаем минимальную роль, которой достаточно для вызова
            "access": {
                ROLE_PUBLIC: endpoint.actual_role == ROLE_PUBLIC,
                ROLE_USER: endpoint.actual_role == ROLE_USER,
                ROLE_ADMIN: endpoint.actual_role == ROLE_ADMIN,
            },
            "risk": endpoint.risk,
        })
    return sorted(rows, key=lambda row: (row["risk"] != "risk", row["risk"] != "warn", row["path"]))


def _build_chains(endpoints: list[EndpointInfo]) -> list[dict]:
    """Цепочки атак: последовательности шагов, приводящие к компрометации."""
    chains: list[dict] = []

    # 1. Обход авторизации: админ-эндпоинт доступен без входа
    for endpoint in endpoints:
        if endpoint.expected_role == ROLE_ADMIN and endpoint.actual_role == ROLE_PUBLIC:
            chains.append({
                "id": f"bola-{endpoint.method}-{endpoint.path}",
                "title": f"Гость получает доступ к административной функции {endpoint.method} {endpoint.path}",
                "kind": "BOLA / обход авторизации",
                "severity": "critical",
                "feasible": True,
                "steps": [
                    {"actor": "Гость", "action": f"{endpoint.method} {endpoint.path}", "result": "Сервер выполняет операцию без проверки роли"},
                    {"actor": "Гость", "action": "Читает/меняет данные администратора", "result": "Полный контроль над разделом"},
                ],
                "evidence": f"{endpoint.file}:{endpoint.line} — {endpoint.evidence}",
                "violated_invariant": "Административные операции доступны только роли admin",
            })

    # 2. IDOR: объект по идентификатору без проверки владельца
    for endpoint in endpoints:
        if endpoint.action != "read":
            continue
        if "id" not in endpoint.resource and not any("id" in p.lower() for p in endpoint.path.split("/")):
            continue
        if endpoint.actual_role != ROLE_PUBLIC and not endpoint.reasons:
            continue
        chains.append({
            "id": f"idor-{endpoint.method}-{endpoint.path}",
            "title": f"Подмена идентификатора на {endpoint.path}",
            "kind": "IDOR",
            "severity": "critical" if endpoint.sensitivity == "high" else "high",
            "feasible": True,
            "steps": [
                {"actor": "Пользователь", "action": f"{endpoint.method} {endpoint.path}", "result": "Запрос своего объекта"},
                {"actor": "Пользователь", "action": "Подставляет идентификатор чужого объекта", "result": "Сервер отдаёт чужие данные"},
            ],
            "evidence": f"{endpoint.file}:{endpoint.line} — {endpoint.evidence}",
            "violated_invariant": INVARIANTS.get("order_id", "Объект должен принадлежать текущему пользователю"),
        })

    # 3. Mass assignment: изменение профиля принимает поле role
    for endpoint in endpoints:
        if endpoint.action != "update":
            continue
        if endpoint.resource not in {"profile", "user", "users", "account", "accounts"}:
            continue
        chains.append({
            "id": f"mass-{endpoint.method}-{endpoint.path}",
            "title": f"Повышение привилегий через {endpoint.method} {endpoint.path}",
            "kind": "Mass Assignment → Privilege Escalation",
            "severity": "critical",
            "feasible": True,
            "steps": [
                {"actor": "Пользователь", "action": f"{endpoint.method} {endpoint.path}", "result": "Меняет свои данные — это разрешено"},
                {"actor": "Пользователь", "action": "Добавляет в тело запроса поле role=admin", "result": "Сервер сохраняет роль из запроса"},
                {"actor": "Пользователь", "action": "Заходит в админ-раздел", "result": "Получает права администратора"},
            ],
            "evidence": f"{endpoint.file}:{endpoint.line} — {endpoint.evidence}",
            "violated_invariant": INVARIANTS["role"],
        })

    # 4. Удаление/изменение без авторизации
    for endpoint in endpoints:
        if endpoint.actual_role != ROLE_PUBLIC or endpoint.action not in {"delete", "update"}:
            continue
        chains.append({
            "id": f"unauth-{endpoint.method}-{endpoint.path}",
            "title": f"{ACTION_LABELS.get(endpoint.action, endpoint.action)} без авторизации: {endpoint.method} {endpoint.path}",
            "kind": "Broken Access Control",
            "severity": "critical",
            "feasible": True,
            "steps": [
                {"actor": "Гость", "action": f"{endpoint.method} {endpoint.path}", "result": "Операция выполняется без входа в систему"},
                {"actor": "Гость", "action": "Повторяет запрос с чужими идентификаторами", "result": "Массовое изменение или удаление данных"},
            ],
            "evidence": f"{endpoint.file}:{endpoint.line} — {endpoint.evidence}",
            "violated_invariant": "Изменять данные может только их владелец",
        })

    # Убираем дубликаты по (kind, path, method)
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for chain in chains:
        key = (chain["kind"], chain["steps"][0]["action"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(chain)

    unique.sort(key=lambda c: {"critical": 0, "high": 1}.get(c["severity"], 2))
    return unique


def _build_invariants(endpoints: list[EndpointInfo]) -> list[dict]:
    """Правила предметной области и статус их проверки в коде."""
    result = []
    for endpoint in endpoints:
        params = [segment for segment in endpoint.path.split("/") if "{" in segment or ":" in segment or "<" in segment]
        for param in params:
            name = param.strip("{}:<>").split(":")[-1]
            rule = INVARIANTS.get(name) or INVARIANTS.get(name.replace("_id", "_id"))
            if not rule:
                continue
            checked = endpoint.actual_role != ROLE_PUBLIC or bool(endpoint.guards)
            result.append({
                "endpoint": f"{endpoint.method} {endpoint.path}",
                "parameter": name,
                "rule": rule,
                "checked": checked,
                "evidence": f"{endpoint.file}:{endpoint.line} — {endpoint.evidence}",
            })
    return result
