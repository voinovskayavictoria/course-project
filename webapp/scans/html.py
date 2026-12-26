from urllib.parse import urlparse
import httpx
from bs4 import BeautifulSoup
from fastapi import HTTPException

from logic.passive_logic import analyze_html_logic
from scanner import extract_lib_and_version
from static_checks import find_inline_vulnerabilities
from webapp.config import MAX_HTML_SIZE_BYTES
from webapp.scans.storage import apply_rule_filter, normalize_vulnerability
from webapp.state import scanner


def validate_html_size(html_code: str) -> None:
    """Проверяет, что размер HTML-кода не превышает лимит."""
    if len(html_code.encode("utf-8")) > MAX_HTML_SIZE_BYTES:
        raise HTTPException(413, f"HTML-код превышает лимит {MAX_HTML_SIZE_BYTES // 1024} KB")


def normalize_target_url(target: str) -> str:
    """Нормализует и проверяет целевой URL."""
    parsed = urlparse(target)
    if parsed.scheme not in {"http", "https"}:
        raise HTTPException(400, "URL должен начинаться с http:// или https://")
    return target


async def fetch_limited_html(target: str) -> tuple[str, httpx.Headers, httpx.URL]:
    """Безопасно скачивает HTML-страницу с ограничением по размеру."""
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(connect=10.0, read=15.0, write=10.0, pool=10.0),
        follow_redirects=True,
    ) as client:
        async with client.stream("GET", target) as resp:
            resp.raise_for_status()
            chunks = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > MAX_HTML_SIZE_BYTES:
                    raise HTTPException(413, f"Ответ превышает лимит {MAX_HTML_SIZE_BYTES // 1024} KB")
                chunks.append(chunk)
            
            html = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")
            return html, resp.headers, resp.url


def collect_html_vulnerabilities(html_code: str, enabled_rules: set[str] | None = None) -> list[dict]:
    """
    Собирает уязвимости из HTML-кода:
    1. Статические проверки (inline-скрипты, eval, onclick и т.д.)
    2. Проверка внешних библиотек через OSV (по src в <script>)
    """
    vulnerabilities = []
    
    # 1. Статический анализ HTML/JS
    static_vulns = find_inline_vulnerabilities(html_code)
    for idx, vuln in enumerate(static_vulns, start=1):
        vulnerabilities.append(normalize_vulnerability(vuln, "STATIC", idx))

    # 2. Анализ внешних зависимостей в <script src="...">
    soup = BeautifulSoup(html_code, "html.parser")
    for script in soup.find_all("script", src=True):
        src = script.get("src", "")
        lib_name, version = extract_lib_and_version(src)
        if lib_name and version:
            print(f"[HTML SCAN] Найдена библиотека: {lib_name}, версия: {version}")
            cves = scanner.search_by_product_version(lib_name, version)
            for idx, cve in enumerate(cves, start=1):
                cve["name"] = f"{lib_name} {version} — {cve['id']}"
                cve["rule"] = "Уязвимые зависимости"
                vulnerabilities.append(normalize_vulnerability(cve, "CVE", idx))

    # 3. Пассивный анализ бизнес-логики (без запросов к серверу)
    for idx, vuln in enumerate(analyze_html_logic(html_code), start=1):
        vulnerabilities.append(normalize_vulnerability(vuln, "HTMLLOGIC", idx))

    # Применяем фильтр правил, если он задан
    return apply_rule_filter(vulnerabilities, enabled_rules)