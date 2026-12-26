"""
Модуль динамической верификации для URL и HTML-режимов.
Извлекает эндпоинты из HTML/JS, строит гипотетический граф,
отправляет безопасные проверочные запросы и анализирует ответы.
"""
from __future__ import annotations
import re
import json
import httpx
from typing import Optional
from dataclasses import dataclass, field

# Паттерны для извлечения URL из JS/HTML
FETCH_PATTERNS = [
    re.compile(r"""(?:fetch|axios\.(?:get|post|put|delete|patch))\s*\(\s*['"`](?P<url>[^'"`]+)['"`]""", re.IGNORECASE),
    re.compile(r"""(?:fetch|axios)\s*\(\s*['"`](?P<url>[^'"`]+)['"`]""", re.IGNORECASE),
    re.compile(r"""window\.location\s*(?:\.href)?\s*=\s*['"`](?P<url>[^'"`]+)['"`]""", re.IGNORECASE),
    re.compile(r"""<form[^>]+action\s*=\s*['"](?P<url>[^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""<a[^>]+href\s*=\s*['"](?P<url>[^'"]+)['"]""", re.IGNORECASE),
    re.compile(r"""\.open\s*\(\s*['"](?P<method>\w+)['"]\s*,\s*['"](?P<url>[^'"]+)['"]""", re.IGNORECASE),
]

# Паттерны путей, которые считаются административными
ADMIN_PATH_PATTERNS = [
    re.compile(r"/admin", re.IGNORECASE),
    re.compile(r"/manage", re.IGNORECASE),
    re.compile(r"/staff", re.IGNORECASE),
    re.compile(r"/dashboard", re.IGNORECASE),
    re.compile(r"/api/admin", re.IGNORECASE),
]

# Паттерны публичных путей
PUBLIC_PATH_PATTERNS = [
    re.compile(r"^/(login|logout|register|signup|signin)$", re.IGNORECASE),
    re.compile(r"^/(api/)?(login|register|signup|auth/login|auth/register)$", re.IGNORECASE),
    re.compile(r"^/(static|public|assets|favicon\.ico)", re.IGNORECASE),
    re.compile(r"^/$"),
]

@dataclass
class Endpoint:
    path: str
    method: str = "GET"
    source: str = ""  # откуда извлечён (fetch, form, link)
    is_admin: bool = False
    is_public: bool = False
    severity: str = "medium"
    description: str = ""
    code_snippet: str = ""

def extract_endpoints_from_html(html_code: str) -> list[Endpoint]:
    """Извлекает все URL из HTML/JS кода."""
    endpoints = []
    seen_paths = set()
    
    for pattern in FETCH_PATTERNS:
        for match in pattern.finditer(html_code):
            url = match.group("url")
            if not url:
                continue
            
            # Нормализуем URL (убираем домен, оставляем путь)
            if url.startswith("http"):
                # Абсолютный URL — извлекаем путь
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    path = parsed.path
                except:
                    path = url
            else:
                path = url
            
            # Убираем якоря и query-параметры для анализа
            path = path.split("?")[0].split("#")[0]
            
            if not path or path in seen_paths:
                continue
            seen_paths.add(path)
            
            # Определяем метод
            method = match.group("method") if "method" in match.groupdict() else "GET"
            if not method or method.upper() not in {"GET", "POST", "PUT", "DELETE", "PATCH"}:
                method = "GET"
            
            # Определяем источник
            source = "fetch" if "fetch" in match.group(0).lower() else "link"
            
            # Проверяем, админский ли путь
            is_admin = any(p.search(path) for p in ADMIN_PATH_PATTERNS)
            is_public = any(p.search(path) for p in PUBLIC_PATH_PATTERNS)
            
            endpoints.append(Endpoint(
                path=path,
                method=method.upper(),
                source=source,
                is_admin=is_admin,
                is_public=is_public,
            ))
    
    return endpoints

def classify_endpoint(endpoint: Endpoint) -> Optional[dict]:
    """
    Анализирует эндпоинт и возвращает finding, если он подозрительный.
    Для HTML-режима (без сервера) — только помечаем как потенциальную уязвимость.
    """
    # Админский путь без явной авторизации в клиентском коде — подозрительно
    if endpoint.is_admin and not endpoint.is_public:
        return {
            "name": f"Потенциальная уязвимость: административный эндпоинт {endpoint.path}",
            "description": (
                f"Обнаружен административный эндпоинт '{endpoint.path}' в клиентском коде. "
                f"Источник: {endpoint.source}. "
                f"Требуется проверка серверной части на наличие контроля доступа."
            ),
            "severity": "high",
            "recommendation": (
                f"Убедитесь, что эндпоинт '{endpoint.path}' защищён middleware авторизации "
                f"и проверкой роли администратора на сервере."
            ),
            "code_snippet": f"// Обнаружено в клиентском коде:\n{endpoint.source}('{endpoint.path}')",
            "rule": "Логические уязвимости",
        }
    
    # DELETE/PUT/PATCH без явной авторизации — подозрительно
    if endpoint.method in {"DELETE", "PUT", "PATCH"} and not endpoint.is_public:
        return {
            "name": f"Потенциальная уязвимость: опасный метод {endpoint.method} на {endpoint.path}",
            "description": (
                f"Обнаружен эндпоинт с методом '{endpoint.method}' на пути '{endpoint.path}'. "
                f"Источник: {endpoint.source}. "
                f"Требуется проверка наличия авторизации и проверки владения ресурсом."
            ),
            "severity": "medium",
            "recommendation": (
                f"Убедитесь, что эндпоинт '{endpoint.path}' требует авторизации и проверяет "
                f"принадлежность ресурса текущему пользователю."
            ),
            "code_snippet": f"// Обнаружено в клиентском коде:\n{endpoint.source}('{endpoint.path}')",
            "rule": "Логические уязвимости",
        }
    
    return None

async def probe_endpoint(base_url: str, endpoint: Endpoint) -> Optional[dict]:
    """
    Отправляет безопасный GET-запрос на эндпоинт и анализирует ответ.
    Возвращает finding, если уязвимость подтверждена.
    """
    # Нормализуем URL
    if endpoint.path.startswith("http"):
        url = endpoint.path
    else:
        url = f"{base_url.rstrip('/')}{endpoint.path}"
    
    try:
        async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
            response = await client.get(url)
            
            # Если получили 200 OK на админский путь — уязвимость
            if response.status_code == 200 and endpoint.is_admin:
                return {
                    "name": f"Подтверждённая уязвимость: BOLA на {endpoint.path}",
                    "description": (
                        f"Административный эндпоинт '{endpoint.path}' вернул HTTP 200 OK "
                        f"без авторизации. Это позволяет любому пользователю получить доступ "
                        f"к административному функционалу."
                    ),
                    "severity": "critical",
                    "recommendation": (
                        f"Закройте эндпоинт '{endpoint.path}' авторизацией и проверкой роли администратора."
                    ),
                    "code_snippet": f"curl -X GET '{url}'\n# Ответ: HTTP {response.status_code}",
                    "rule": "Логические уязвимости",
                }
            
            # Если получили 200 на DELETE/PUT/PATCH — подозрительно
            if response.status_code == 200 and endpoint.method in {"DELETE", "PUT", "PATCH"}:
                return {
                    "name": f"Потенциальная уязвимость: {endpoint.method} {endpoint.path} доступен",
                    "description": (
                        f"Эндпоинт '{endpoint.path}' с методом '{endpoint.method}' вернул HTTP 200 OK. "
                        f"Требуется проверка наличия авторизации и проверки владения ресурсом."
                    ),
                    "severity": "high",
                    "recommendation": (
                        f"Убедитесь, что эндпоинт '{endpoint.path}' требует авторизации и проверяет "
                        f"принадлежность ресурса текущему пользователю."
                    ),
                    "code_snippet": f"curl -X {endpoint.method} '{url}'\n# Ответ: HTTP {response.status_code}",
                    "rule": "Логические уязвимости",
                }
            
            # Если получили 401/403 — защита есть, всё ок
            if response.status_code in {401, 403}:
                return None
            
            # Другие коды — неопределённость
            return None
            
    except httpx.RequestError:
        return None
    except Exception:
        return None

async def analyze_dynamic(
    base_url: str,
    html_code: str,
    js_code: Optional[str] = None,
    enabled_rules: Optional[set[str]] = None,
) -> list[dict]:
    """
    Полный динамический анализ: извлекает эндпоинты, классифицирует,
    отправляет запросы и возвращает findings.
    """
    # Проверяем фильтр правил
    if enabled_rules is not None:
        rules_lower = {str(r).strip().lower() for r in enabled_rules if str(r).strip()}
        if "логические уязвимости" not in rules_lower:
            return []
    
    findings = []
    
    # Извлекаем эндпоинты
    endpoints = extract_endpoints_from_html(html_code)
    if js_code:
        endpoints.extend(extract_endpoints_from_html(js_code))
    
    # Классифицируем и проверяем
    for endpoint in endpoints:
        # Сначала классификация (для HTML-режима)
        finding = classify_endpoint(endpoint)
        if finding:
            findings.append(finding)
        
        # Если есть base_url — отправляем запрос
        if base_url and base_url != "https://target.example.com":
            finding = await probe_endpoint(base_url, endpoint)
            if finding:
                findings.append(finding)
    
    return findings