"""
Семантическая разметка маршрутов с помощью локальной LLM.

Эвристика в logic/app_model.py угадывает роль и ресурс по подстрокам пути.
Здесь то же делает языковая модель, читая код обработчика: она понимает,
что «/api/orders/<id>/cancel» — изменение заказа, доступное только владельцу,
а не «read про resource orders».

Один маршрут — один вопрос модели: так маленькие локальные модели не путают
пути и не копируют пример из промпта.

Работает через Ollama (по умолчанию qwen2.5:1.5b). Если модель недоступна,
возвращает пустой словарь — вызывающий код остаётся на эвристике.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

import httpx

LLM_URL = os.getenv("LOCAL_LLM_URL", "http://127.0.0.1:11434/api/generate")
LLM_MODEL = os.getenv("LOCAL_LLM_MODEL", "qwen2.5:1.5b")
REQUEST_TIMEOUT = float(os.getenv("LOCAL_LLM_TIMEOUT", "180"))
SNIPPET_BEFORE = 3
SNIPPET_AFTER = 18

CACHE_PATH = Path(os.getenv("LOGIC_LLM_CACHE", str(Path.home() / ".logicproof_llm_cache.json")))

ALLOWED_ACTIONS = {"read", "create", "update", "delete", "auth", "admin", "export", "upload"}
ALLOWED_ROLES = {"public", "authenticated", "admin"}
ALLOWED_SENSITIVITY = {"low", "medium", "high"}

PROMPT = """Ты аналитик безопасности веб-приложений. Определи свойства одного HTTP-маршрута по его коду.

Маршрут: {method} {path}
Обработчик: {handler}
Файл: {file}:{line}

Код:
{code}

Верни ТОЛЬКО JSON-объект (без пояснений и без markdown) с полями:
- purpose: что делает обработчик, КРАТКО НА РУССКОМ ЯЗЫКЕ (до 80 символов), без иероглифов;
- resource: объект, с которым работает (order, user, profile, product, session, ...);
- action: одно из read, create, update, delete, auth, admin, export, upload;
- required_role: какая роль ДОЛЖНА иметь доступ — public, authenticated или admin;
- sensitivity: low, medium или high — насколько опасна ошибка доступа.

Правила:
- /login, /register, /signup, /logout, /auth — required_role=public, action=auth, sensitivity=medium;
- всё, что содержит /admin, /manage, /staff — required_role=admin, sensitivity=high;
- маршрут с идентификатором объекта (<id>, :id), который читает или меняет данные — required_role=authenticated и sensitivity=high;
- публичный каталог товаров и главная страница — public, low.
purpose пиши только кириллицей, например "список всех пользователей для админа".

Пример формата (значения замени своими):
{{"path": "{path}", "method": "{method}", "purpose": "...", "resource": "...", "action": "...", "required_role": "...", "sensitivity": "..."}}
"""

PROMPT_VERSION = hashlib.sha1(PROMPT.encode("utf-8")).hexdigest()[:8]


# ------------------------------------------------------------
# Кэш
# ------------------------------------------------------------

def _load_cache() -> dict:
    try:
        return json.loads(CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_cache(cache: dict) -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        CACHE_PATH.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


# ------------------------------------------------------------
# Контекст
# ------------------------------------------------------------

def _snippet(route) -> str:
    try:
        path = Path(getattr(route, "file", ""))
        if not path.is_file():
            return ""
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        start = max(0, int(getattr(route, "line", 1)) - 1 - SNIPPET_BEFORE)
        chunk = lines[start:start + SNIPPET_BEFORE + SNIPPET_AFTER]
        return "\n".join(chunk)[:1400]
    except Exception:
        return ""


def _extract_object(text: str) -> dict | None:
    text = re.sub(r"```(?:json)?", "", text).strip()
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _normalize(data: dict, route) -> dict | None:
    try:
        action = str(data.get("action", "")).strip().lower()
        role = str(data.get("required_role", "")).strip().lower()
        sensitivity = str(data.get("sensitivity", "")).strip().lower()

        purpose = str(data.get("purpose", "")).strip()[:120]
        # Отбрасываем ответ не на русском (маленькие модели иногда уходят в китайский)
        if purpose and not re.search(r"[А-Яа-яЁё]", purpose):
            purpose = ""

        return {
            "path": route.path,
            "method": route.method.upper(),
            "purpose": purpose,
            "resource": str(data.get("resource", "")).strip().lower()[:32],
            "action": action if action in ALLOWED_ACTIONS else "",
            "required_role": role if role in ALLOWED_ROLES else "",
            "sensitivity": sensitivity if sensitivity in ALLOWED_SENSITIVITY else "",
            "source": "llm",
        }
    except Exception:
        return None


# ------------------------------------------------------------
# Публичная функция
# ------------------------------------------------------------

def label_routes(routes: list, use_llm: bool = True, model: str | None = None) -> dict:
    """
    Возвращает {(METHOD, path): {purpose, resource, action, required_role, sensitivity}}.

    Пустой словарь, если LLM недоступна — вызывающий код использует эвристику.
    """
    if not use_llm or not routes:
        return {}

    model = model or LLM_MODEL
    cache = _load_cache()
    labels: dict = {}
    pending: list = []

    for route in routes:
        key = (route.method.upper(), route.path)
        cache_key = hashlib.sha1(
            f"{model}|{PROMPT_VERSION}|{route.method}|{route.path}|{route.handler}".encode("utf-8")
        ).hexdigest()
        cached = cache.get(cache_key)
        if cached:
            labels[key] = {**cached, "source": "llm-cache"}
        else:
            pending.append((cache_key, route))

    if not pending:
        return labels

    try:
        with httpx.Client(timeout=REQUEST_TIMEOUT) as client:
            for cache_key, route in pending:
                prompt = PROMPT.format(
                    method=route.method.upper(),
                    path=route.path,
                    handler=route.handler,
                    file=Path(route.file).name,
                    line=route.line,
                    code=_snippet(route),
                )
                response = client.post(LLM_URL, json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.1, "num_predict": 220},
                })
                if response.status_code != 200:
                    continue

                data = _extract_object(response.json().get("response", ""))
                if not data:
                    continue

                normalized = _normalize(data, route)
                if not normalized:
                    continue

                labels[(route.method.upper(), route.path)] = normalized
                cache[cache_key] = normalized
    except Exception:
        return {}

    _save_cache(cache)
    return labels


def llm_available(timeout: float = 2.0) -> bool:
    """Быстрая проверка, что Ollama отвечает."""
    try:
        with httpx.Client(timeout=timeout) as client:
            return client.get(LLM_URL.replace("/api/generate", "/api/tags")).status_code == 200
    except Exception:
        return False
