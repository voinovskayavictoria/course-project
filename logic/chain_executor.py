"""
Исполнитель многошаговых цепочек атак в песочнице.

Одиночный запрос отвечает на вопрос «доступен ли эндпоинт». Цепочка отвечает
на вопрос «можно ли пройти путь целиком»: например, повысить себе роль через
mass assignment и затем войти в админку.

Цепочки строятся из модели приложения (logic/app_model.py) и выполняются
последовательно в одном HTTP-сеансе (cookie сохраняются между шагами).

Вердикты:
    passed         — цепочка пройдена, уязвимость доказана;
    blocked        — защита сработала на конкретном шаге;
    not_applicable — проверять нечего (например, админка и так открыта);
    inconclusive   — не удалось выполнить шаг (404/415/ошибка).
"""
from __future__ import annotations

import re

import httpx

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
REQUEST_TIMEOUT = 8.0
MAX_STEPS = 4


def _assert_local(url: str) -> None:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise ValueError(f"Цепочка за пределы песочницы запрещена: {url}")


def _path_param(path: str) -> str | None:
    match = re.search(r"<[^>]*?(\w+)>", path) or re.search(r":(\w+)", path)
    return match.group(1) if match else None


def _fill_path(path: str, value: str) -> str:
    path = re.sub(r"<[^>]*?(\w+)>", value, path)
    return re.sub(r":(\w+)", value, path)


def _format_body(text: str) -> str:
    raw = (text or "").strip()
    if raw[:1] in {"{", "["}:
        try:
            import json

            raw = json.dumps(json.loads(raw), ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001
            pass
    else:
        raw = re.sub(r"\s+", " ", raw)
    return raw[:400]


def _step(actor: str, method: str, path: str, status: int | None, result: str, body: str = "") -> dict:
    return {
        "actor": actor,
        "request": f"{method} {path}",
        "status": status,
        "result": result,
        "body": _format_body(body),
    }


def _find_endpoints(model: dict) -> dict:
    endpoints = model.get("endpoints") or []
    found = {"admin_read": None, "update_profile": None, "read_with_id": None, "delete_with_id": None}

    for endpoint in endpoints:
        method = str(endpoint.get("method", "GET")).upper()
        path = str(endpoint.get("path", ""))
        expected = endpoint.get("expected_role")
        action = endpoint.get("action")
        resource = endpoint.get("resource")

        if found["admin_read"] is None and expected == "admin" and method == "GET":
            found["admin_read"] = endpoint

        if (
            found["update_profile"] is None
            and method in {"PUT", "PATCH", "POST"}
            and action == "update"
            and resource in {"profile", "user", "users", "account", "accounts", "me"}
        ):
            found["update_profile"] = endpoint

        if found["read_with_id"] is None and method == "GET" and _path_param(path):
            found["read_with_id"] = endpoint

        if found["delete_with_id"] is None and method == "DELETE" and _path_param(path):
            found["delete_with_id"] = endpoint

    return found


# ------------------------------------------------------------
# Цепочки
# ------------------------------------------------------------

def _chain_privilege_escalation(client: httpx.Client, base_url: str, found: dict) -> dict | None:
    admin = found["admin_read"]
    profile = found["update_profile"]
    if not admin or not profile:
        return None

    steps: list[dict] = []
    base = base_url.rstrip("/")

    baseline = client.request("GET", base + admin["path"])
    steps.append(_step(
        "Гость", "GET", admin["path"], baseline.status_code,
        "Проверка админки до эскалации",
    ))

    payload = {"role": "admin", "is_admin": True}
    escalation = client.request(profile["method"].upper(), base + profile["path"], json=payload)
    steps.append(_step(
        "Гость", profile["method"].upper(), profile["path"], escalation.status_code,
        f"Отправляет {payload} — сервер сохраняет поле role", escalation.text,
    ))

    after = client.request("GET", base + admin["path"])
    steps.append(_step(
        "Гость", "GET", admin["path"], after.status_code,
        "Повторный вход в админку после эскалации",
    ))

    if baseline.status_code in (401, 403) and 200 <= after.status_code < 300:
        verdict = "passed"
        reason = (
            "До эскалации админка была закрыта, после отправки role=admin — открылась. "
            "Это доказанное повышение привилегий через mass assignment."
        )
    elif 200 <= baseline.status_code < 300:
        verdict = "not_applicable"
        reason = "Админка открыта и без эскалации — проверять повышение привилегий бессмысленно."
    elif escalation.status_code in (401, 403):
        verdict = "blocked"
        reason = "Сервер отклонил изменение роли: mass assignment защищён."
    else:
        verdict = "inconclusive"
        reason = f"Шаг эскалации вернул {escalation.status_code} — проверка не удалась."

    return {
        "id": "privilege-escalation",
        "title": "Повышение привилегий через mass assignment",
        "kind": "Mass Assignment → Privilege Escalation",
        "verdict": verdict,
        "reason": reason,
        "steps": steps,
    }


def _chain_idor(client: httpx.Client, base_url: str, found: dict) -> dict | None:
    endpoint = found["read_with_id"]
    if not endpoint:
        return None

    base = base_url.rstrip("/")
    param = _path_param(endpoint["path"]) or "id"
    steps: list[dict] = []
    bodies: list[str] = []

    for value in ("101", "102", "1", "2"):
        url = base + _fill_path(endpoint["path"], value)
        response = client.request("GET", url)
        steps.append(_step(
            "Пользователь", "GET", _fill_path(endpoint["path"], value), response.status_code,
            f"Запрос объекта {param}={value}",
        ))
        if 200 <= response.status_code < 300 and response.text.strip():
            bodies.append(response.text.strip())
        if len(bodies) >= 2:
            break

    if len(bodies) >= 2 and bodies[0] != bodies[1]:
        verdict = "passed"
        reason = "Два разных идентификатора вернули разные объекты без проверки владельца — IDOR доказан."
    elif any(step["status"] in (401, 403) for step in steps):
        verdict = "blocked"
        reason = "Сервер требует авторизации для доступа к объектам."
    elif len(bodies) >= 2:
        verdict = "inconclusive"
        reason = "Разные идентификаторы вернули одинаковый ответ — возможно, объект не найден."
    else:
        verdict = "inconclusive"
        reason = "Не удалось получить два разных объекта для сравнения."

    return {
        "id": "idor",
        "title": "Доступ к чужому объекту по подмене идентификатора",
        "kind": "IDOR",
        "verdict": verdict,
        "reason": reason,
        "steps": steps[:MAX_STEPS],
    }


def _chain_delete(client: httpx.Client, base_url: str, found: dict) -> dict | None:
    endpoint = found["delete_with_id"]
    if not endpoint:
        return None

    base = base_url.rstrip("/")
    param = _path_param(endpoint["path"]) or "id"
    steps: list[dict] = []
    status = None

    for value in ("102", "2", "101", "1"):
        url = base + _fill_path(endpoint["path"], value)
        response = client.request("DELETE", url)
        status = response.status_code
        steps.append(_step(
            "Гость", "DELETE", _fill_path(endpoint["path"], value), status,
            f"Удаление объекта {param}={value} без подтверждения владельца",
            response.text,
        ))
        if 200 <= status < 300:
            break

    if status is not None and 200 <= status < 300:
        verdict = "passed"
        reason = "Объект удалён без проверки владельца — цепочка пройдена (в песочнице, на временной копии)."
    elif status in (401, 403):
        verdict = "blocked"
        reason = "Сервер отклонил удаление без авторизации."
    else:
        verdict = "inconclusive"
        reason = f"Удаление вернуло {status} — объект не найден или метод не поддержан."

    return {
        "id": "delete-foreign",
        "title": "Удаление чужого объекта",
        "kind": "Broken Access Control",
        "verdict": verdict,
        "reason": reason,
        "steps": steps[:MAX_STEPS],
    }


# ------------------------------------------------------------
# Публичный запуск
# ------------------------------------------------------------

def run_chains(base_url: str, model: dict) -> dict:
    """Строит и выполняет цепочки атак. Возвращает отчёт по каждой."""
    _assert_local(base_url)

    found = _find_endpoints(model or {})
    result = {
        "chains": [],
        "counts": {"passed": 0, "blocked": 0, "not_applicable": 0, "inconclusive": 0},
    }

    builders = (_chain_privilege_escalation, _chain_idor, _chain_delete)

    with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=False) as client:
        for builder in builders:
            try:
                chain = builder(client, base_url, found)
            except Exception as exc:  # noqa: BLE001
                chain = {
                    "id": builder.__name__,
                    "title": "Цепочка не выполнена",
                    "kind": "",
                    "verdict": "inconclusive",
                    "reason": f"{type(exc).__name__}: {exc}",
                    "steps": [],
                }
            if not chain:
                continue
            result["chains"].append(chain)
            result["counts"][chain["verdict"]] = result["counts"].get(chain["verdict"], 0) + 1

    return result
