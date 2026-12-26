"""
Исполнитель реальных атак для песочницы ZIP-проектов.

Работает ТОЛЬКО с локально запущенным экземпляром приложения
(127.0.0.1 / localhost). Никаких запросов во внешнюю сеть.

Для каждой найденной статическим анализом аномалии формируется
настоящий HTTP-запрос (без авторизации) и фиксируется ответ сервера.

Вердикты:
    confirmed  — уязвимость подтверждена (сервер дал доступ без проверки);
    refuted    — опровергнута (сервер требует авторизацию);
    not_tested — проверить не удалось (нужны учётки, объект не найден, ошибка).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}

REQUEST_TIMEOUT = 8.0
MAX_BODY_CHARS = 700
MAX_PROBES = 60

# Значения-кандидаты для path-параметров: среди них могут быть существующие объекты
ID_CANDIDATES = ("1", "2", "100", "101", "102", "9999")

LOGIN_REDIRECT_HINTS = ("login", "signin", "sign-in", "auth", "sso", "cas/login")

# Признаки «чувствительных» путей, доступ без входа к которым точно является дырой
SENSITIVE_PATH_HINTS = (
    "admin", "manage", "staff", "internal", "order", "profile", "user",
    "account", "invoice", "payment", "settings", "delete", "edit", "update",
)

PATH_PARAM_RE = re.compile(r"<(?:[^:>]+:)?(\w+)>")
EXPRESS_PARAM_RE = re.compile(r":(\w+)")


@dataclass
class Probe:
    path: str
    method: str
    attack_type: str
    severity: str
    verdict: str = "not_tested"
    reason: str = ""
    status_code: int | None = None
    request_line: str = ""
    attempts: int = 0
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "method": self.method,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "verdict": self.verdict,
            "reason": self.reason,
            "status_code": self.status_code,
            "request_line": self.request_line,
            "attempts": self.attempts,
            "evidence": self.evidence,
        }


# ============================================================
# Сборка запроса
# ============================================================

def _path_param_names(path: str) -> list[str]:
    names = PATH_PARAM_RE.findall(path) + EXPRESS_PARAM_RE.findall(path)
    return list(dict.fromkeys(names))


def _fill_path(path: str, values: dict[str, str]) -> tuple[str, dict[str, str]]:
    remaining = dict(values)

    def repl(match: re.Match) -> str:
        return str(remaining.pop(match.group(1), "1"))

    filled = PATH_PARAM_RE.sub(repl, path)
    filled = EXPRESS_PARAM_RE.sub(repl, filled)
    return filled, remaining


def build_request(base_url: str, path: str, method: str, params: dict[str, str]) -> dict:
    filled_path, remaining = _fill_path(path, params)
    url = base_url.rstrip("/") + (filled_path if filled_path.startswith("/") else "/" + filled_path)
    method = (method or "GET").upper()

    request: dict[str, Any] = {"method": method, "url": url, "params": None, "json": None}
    if method in {"POST", "PUT", "PATCH"}:
        request["json"] = remaining or {}
    elif remaining:
        request["params"] = remaining
    return request


def _assert_local(url: str) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host not in LOCAL_HOSTS:
        raise ValueError(f"Запрос за пределы песочницы запрещён: {url}")


def _short_body(text: str) -> str:
    raw = (text or "").strip()
    if raw[:1] in {"{", "["}:
        try:
            import json

            raw = json.dumps(json.loads(raw), ensure_ascii=False, indent=2)
            return raw[:MAX_BODY_CHARS]
        except Exception:  # noqa: BLE001
            pass
    raw = re.sub(r"\s+", " ", raw).strip()
    return raw[:MAX_BODY_CHARS]


# ============================================================
# Классификация
# ============================================================

def _is_sensitive_path(path: str) -> bool:
    low = path.lower()
    return any(hint in low for hint in SENSITIVE_PATH_HINTS)


def classify(scenario, status_code: int | None, headers: dict, error: str | None) -> tuple[str, str]:
    attack = (getattr(scenario, "attack_type", "") or "").lower()
    path = str(getattr(scenario, "path", "") or "")
    method = str(getattr(scenario, "method", "GET")).upper()

    if error:
        return "not_tested", f"Проверка не выполнена: {error}"
    if status_code is None:
        return "not_tested", "Проверка не выполнена: сервер не ответил"

    location = str(headers.get("location", "") or "").lower()

    if status_code in (401, 403):
        return "refuted", "Сервер отклонил запрос без авторизации — защита работает."

    if 300 <= status_code < 400 and any(hint in location for hint in LOGIN_REDIRECT_HINTS):
        return "refuted", "Сервер перенаправил на страницу входа — доступ закрыт."

    if status_code == 404:
        return "not_tested", (
            "Адрес вернул 404: возможно, у приложения другой путь "
            "или объекта с таким номером не существует."
        )

    if 200 <= status_code < 300:
        if "bola" in attack:
            return "confirmed", (
                "Административный раздел ответил успешным кодом без входа — "
                "любой пользователь получает доступ к функциям администратора."
            )
        if "idor" in attack:
            return "confirmed", (
                "Адрес вернул данные без входа — проверка прав не сработала. "
                "Для полного доказательства нужны две учётные записи."
            )
        if method in {"DELETE", "PUT", "PATCH"}:
            return "confirmed", (
                f"Операция {method} выполнена без входа — изменять данные может любой."
            )
        if _is_sensitive_path(path):
            return "confirmed", (
                "Адрес с чувствительными данными ответил без входа — данные не защищены."
            )
        return "not_tested", (
            "Адрес отвечает без входа, но, возможно, он и должен быть публичным. "
            "Проверьте вручную, требуется ли здесь авторизация."
        )

    if 500 <= status_code < 600:
        return "not_tested", f"Сервер вернул ошибку {status_code} — проверить доступ не удалось."
    if 300 <= status_code < 400:
        return "not_tested", f"Сервер перенаправил на {location or 'другой адрес'} — однозначного вывода нет."
    return "not_tested", f"Неоднозначный ответ сервера: {status_code}."


# ============================================================
# Прогон
# ============================================================

def _candidate_params(scenario) -> list[dict[str, str]]:
    """Набор вариантов параметров: для path-параметров пробуем разные id."""
    params = dict(getattr(scenario, "test_params", {}) or {})
    names = _path_param_names(str(getattr(scenario, "path", "")))
    if not names:
        return [params]

    candidates: list[dict[str, str]] = []
    for value in ID_CANDIDATES:
        variant = dict(params)
        for name in names:
            variant[name] = value
        candidates.append(variant)
    return candidates


def _attempt(client: httpx.Client, base_url: str, scenario, params: dict[str, str]) -> Probe:
    probe = Probe(
        path=str(getattr(scenario, "path", "")),
        method=str(getattr(scenario, "method", "GET")).upper(),
        attack_type=getattr(scenario, "attack_type", ""),
        severity=getattr(scenario, "severity", "medium"),
    )
    request = build_request(base_url, probe.path, probe.method, params)
    probe.request_line = request["method"] + " " + request["url"]
    if request.get("params"):
        probe.request_line += "?" + "&".join(f"{k}={v}" for k, v in request["params"].items())

    try:
        response = client.request(
            request["method"], request["url"], params=request.get("params"), json=request.get("json")
        )
        probe.status_code = response.status_code
        headers = {key.lower(): value for key, value in response.headers.items()}
        probe.verdict, probe.reason = classify(scenario, response.status_code, headers, None)
        probe.evidence = {
            "request": probe.request_line,
            "status": response.status_code,
            "content_type": headers.get("content-type", ""),
            "location": headers.get("location", ""),
            "server": headers.get("server", ""),
            "body": _short_body(response.text),
        }
    except Exception as exc:  # noqa: BLE001
        probe.verdict = "not_tested"
        probe.reason = f"Проверка не выполнена: {type(exc).__name__}"
        probe.evidence = {"request": probe.request_line, "error": str(exc)[:300]}
    return probe


def run_attacks(base_url: str, scenarios: list, max_probes: int = MAX_PROBES) -> dict:
    _assert_local(base_url)

    result = {
        "started": True,
        "base_url": base_url,
        "probes": [],
        "counts": {"confirmed": 0, "refuted": 0, "not_tested": 0},
        "error": None,
    }

    seen: set[tuple[str, str]] = set()
    plan: list = []
    for scenario in scenarios:
        key = (str(getattr(scenario, "method", "GET")).upper(), str(getattr(scenario, "path", "")))
        if key in seen or not key[1]:
            continue
        seen.add(key)
        plan.append(scenario)
        if len(plan) >= max_probes:
            break

    if not plan:
        return result

    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT, follow_redirects=False) as client:
            for scenario in plan:
                # Каждый эндпоинт проверяем в чистом сеансе: иначе PUT/POST
                # предыдущей пробы меняет состояние и «подтверждает» защищённый эндпоинт.
                client.cookies.clear()
                best: Probe | None = None
                attempts = 0
                for params in _candidate_params(scenario):
                    attempts += 1
                    probe = _attempt(client, base_url, scenario, params)
                    if best is None or _rank(probe.verdict) > _rank(best.verdict):
                        best = probe
                    if probe.verdict == "confirmed":
                        break
                if best is None:
                    continue
                best.attempts = attempts
                result["counts"][best.verdict] = result["counts"].get(best.verdict, 0) + 1
                result["probes"].append(best.to_dict())
    except Exception as exc:  # noqa: BLE001
        result["started"] = False
        result["error"] = f"{type(exc).__name__}: {exc}"

    return result


def _rank(verdict: str) -> int:
    return {"confirmed": 3, "not_tested": 2, "refuted": 1}.get(verdict, 0)


def check_server(base_url: str) -> dict:
    """Проверяет, что приложение вообще отвечает по HTTP."""
    try:
        with httpx.Client(timeout=3.0, follow_redirects=False) as client:
            response = client.get(base_url.rstrip("/") + "/")
            return {
                "reachable": True,
                "status": response.status_code,
                "server": response.headers.get("server", ""),
                "powered_by": response.headers.get("x-powered-by", ""),
            }
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "error": f"{type(exc).__name__}: {exc}"}