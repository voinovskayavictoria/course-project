"""
Расширенный статический анализ HTML/JS: поиск источников и стоков (taint),
бизнес-логики в разметке, CSRF, IDOR, SSRF, небезопасной десериализации,
postMessage, загрузки файлов, отладочных точек входа и утечек данных.

Правила намеренно эвристические: они дают гипотезу с указанием фрагмента,
которую аналитик или песочница могут подтвердить или опровергнуть.
"""
from __future__ import annotations

import re

# Источники пользовательских данных в браузере
SOURCE_RE = re.compile(
    r"location\.(?:search|hash|href)|document\.cookie|document\.referrer|"
    r"window\.name|\bURLSearchParams\b|e\.data|event\.data|\.get\(['\"][^'\"]+['\"]\)"
)

ASSIGN_RE = re.compile(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")

FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form>", re.S | re.I)
INPUT_RE = re.compile(r"<input\b([^>]*)>", re.I)


def _line_at(text: str, pos: int, width: int = 240) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:width]


def _finding(name, severity, description, recommendation, snippet) -> dict:
    return {
        "name": name,
        "rule": name,
        "description": description,
        "severity": severity,
        "recommendation": recommendation,
        "code_snippet": snippet,
    }


def _attrs(raw: str) -> dict:
    result = {}
    for m in re.finditer(r"""([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""", raw):
        value = m.group(2).strip("\"'")
        result[m.group(1).lower()] = value
    return result


def _scripts_text(html: str) -> str:
    return "\n".join(m.group(1) for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", html, re.S | re.I))


def _tainted_vars(js: str) -> set[str]:
    tainted: set[str] = set()
    for _ in range(3):
        for m in ASSIGN_RE.finditer(js):
            name, rhs = m.group(1), m.group(2)
            if SOURCE_RE.search(rhs) or any(re.search(rf"(?<![\w$]){re.escape(v)}(?![\w$])", rhs) for v in tainted):
                tainted.add(name)
    return tainted


def _is_tainted(expr: str, tainted: set[str]) -> bool:
    if SOURCE_RE.search(expr):
        return True
    return any(re.search(rf"(?<![\w$]){re.escape(v)}(?![\w$])", expr) for v in tainted)


def find_html_deep_vulnerabilities(html_code: str) -> list[dict]:
    results: list[dict] = []
    js = _scripts_text(html_code)
    tainted = _tainted_vars(js)

    _check_dom_xss(html_code, js, tainted, results)
    _check_prototype_pollution(js, results)
    _check_redirect_and_ssrf(js, tainted, results)
    _check_csrf(html_code, results)
    _check_business_logic(html_code, js, results)
    _check_idor(html_code, results)
    _check_payloads(html_code, results)
    _check_race(js, results)
    _check_deserialization(html_code, js, results)
    _check_weak_auth(html_code, js, results)
    _check_pii(html_code, results)
    _check_postmessage(js, results)
    _check_upload(html_code, results)
    _check_debug_endpoints(html_code, results)
    _check_clickjacking(html_code, results)
    _check_info_leak(html_code, results)
    _check_sri(html_code, results)
    _check_extra_secrets(html_code, results)
    _check_static_headers(html_code, results)
    return results


def _check_dom_xss(html_code, js, tainted, results):
    # innerHTML / outerHTML
    hits = []
    for m in re.finditer(r"\.(?:innerHTML|outerHTML)\s*=\s*([^;\n]+)", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    if hits:
        results.append(_finding(
            "DOM XSS: данные из адреса попадают в innerHTML",
            "high",
            "Значение переменной, полученной из адресной строки или cookie, записывается в innerHTML/outerHTML. "
            "Браузер разберёт такую строку как HTML и выполнит внедрённый скрипт.",
            "Экранируйте данные и вставляйте их через textContent; для HTML-фрагментов используйте проверенный "
            "санитайзер (DOMPurify) или доверенные шаблоны.",
            hits[0],
        ))

    # document.write
    hits = []
    for m in re.finditer(r"document\.write(?:ln)?\s*\(([^;]{0,400})", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    if hits:
        results.append(_finding(
            "DOM XSS: document.write получает данные из адреса",
            "high",
            "document.write вставляет строку прямо в документ. Если в строку попадает параметр адреса, "
            "внедряется произвольный HTML/JS.",
            "Замените document.write на безопасный DOM-метод (textContent) и экранируйте данные.",
            hits[0],
        ))

    # eval / Function
    hits = []
    for m in re.finditer(r"\beval\s*\(([^;]{0,300})", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    for m in re.finditer(r"new\s+Function\s*\(([^;]{0,300})", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    if hits:
        results.append(_finding(
            "Выполнение кода из пользовательских данных (eval / Function)",
            "critical",
            "В eval или new Function передаётся значение из адреса/сообщения. Это позволяет выполнить "
            "произвольный код в браузере жертвы.",
            "Уберите eval; разбирайте данные через JSON.parse и проверяйте схему, не выполняйте строки как код.",
            hits[0],
        ))

    hits = []
    for m in re.finditer(r"\bset(?:Timeout|Interval)\s*\(\s*([^,]{0,300}),", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    if hits:
        results.append(_finding(
            "DOM XSS: setTimeout/setInterval получает строку из адреса",
            "high",
            "Передача строки в setTimeout или setInterval превращает данные пользователя в исполняемый код.",
            "Передавайте в setTimeout функцию, а не строку; не подставляйте пользовательские данные в код.",
            hits[0],
        ))

    # postMessage-приёмник, вставляющий данные в DOM
    handler = re.search(r"addEventListener\s*\(\s*['\"]message['\"]\s*,(.{0,600})", js, re.S)
    if handler and "origin" not in handler.group(1):
        results.append(_finding(
            "DOM XSS: сообщение postMessage вставляется в DOM без проверки источника",
            "high",
            "Обработчик message не проверяет e.origin или e.source и записывает e.data в innerHTML. "
            "Страница, открытая в iframe, может отправить вредоносный скрипт.",
            "Проверяйте origin отправителя и вставляйте данные через textContent или санитайзер.",
            _line_at(js, handler.start()),
        ))


def _check_prototype_pollution(js, results):
    """Рекурсивное слияние объектов без защиты __proto__/constructor."""
    code = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    code = re.sub(r"^\s*//.*$", "", code, flags=re.M)
    for m in re.finditer(r"for\s*\(\s*(?:const|let|var)?\s*(\w+)\s+in\s+(\w+)\s*\)", code):
        key, source = m.group(1), m.group(2)
        tail = code[m.end():m.end() + 500]
        if not re.search(rf"\[\s*{re.escape(key)}\s*\]\s*=", tail):
            continue
        if re.search(r"__proto__|constructor|prototype", code):
            continue
        results.append(_finding(
            "Prototype pollution: рекурсивное слияние объектов без защиты __proto__",
            "high",
            "Объекты пользователя сливаются с целевым объектом без проверки ключей __proto__, constructor "
            "и prototype. Подставленный ключ меняет прототип всех объектов страницы и позволяет обойти "
            "проверки или выполнить код.",
            "При слиянии пропускайте ключи __proto__, constructor и prototype, используйте Object.create(null) "
            "или готовую безопасную функцию слияния; проверяйте входную схему.",
            _line_at(js, m.start()),
        ))
        return


def _check_redirect_and_ssrf(js, tainted, results):
    hits = []
    for m in re.finditer(r"(?:location\.href\s*=|window\.location\s*=|location\s*=\s*|"
                         r"location\.(?:assign|replace)\s*\(|window\.open\s*\()\s*([^;\n]{1,200})", js):
        if _is_tainted(m.group(1), tainted):
            hits.append(_line_at(js, m.start()))
    if hits:
        results.append(_finding(
            "Открытый редирект",
            "medium",
            "Адрес перехода берётся из параметра запроса без проверки списка разрешённых адресов. "
            "Ссылку можно использовать для фишинга от имени доверенного сайта.",
            "Проверяйте целевой адрес по белому списку или разрешайте только относительные пути.",
            hits[0],
        ))

    hits_ssrf = []
    hits_idor = []
    for m in re.finditer(r"fetch\s*\(\s*([^)]{0,260})", js):
        expr = m.group(1)
        if not _is_tainted(expr, tainted):
            continue
        line = _line_at(js, m.start())
        if re.match(r"""\s*['"][^'"]*(?:/api/|/users/|/orders/|/invoices/|/profile|/account|/)""", expr):
            hits_idor.append(line)
        else:
            hits_ssrf.append(line)
    if hits_ssrf:
        results.append(_finding(
            "SSRF: адрес запроса приходит от пользователя",
            "high",
            "Браузерный fetch получает произвольный URL из параметра запроса. Вместе с открытым API это "
            "позволяет заставить приложение обратиться к внутренним адресам и облачным метаданным.",
            "Запрещайте произвольные URL или проверяйте их по белому списку; прокси-сервер должен работать "
            "только с разрешёнными адресами.",
            hits_ssrf[0],
        ))
    if hits_idor:
        results.append(_finding(
            "Возможный IDOR: идентификатор объекта подставляется из запроса",
            "high",
            "fetch обращается к пути вида /users/<номер> и подставляет идентификатор из параметра запроса. "
            "Если сервер не проверяет владельца, пользователь получит чужие данные.",
            "Проверяйте на сервере, что объект принадлежит текущему пользователю; собственные объекты "
            "выбирайте по сессии, а не по переданному идентификатору.",
            hits_idor[0],
        ))


def _check_csrf(html_code, results):
    for form in FORM_RE.finditer(html_code):
        attrs_raw, inner = form.group(1), form.group(2)
        attrs = _attrs(attrs_raw)
        method = (attrs.get("method") or "get").lower()
        if method != "post":
            continue
        if re.search(r"csrf|token|_token|authenticity", inner, re.I):
            continue
        results.append(_finding(
            "CSRF: форма отправляет POST без анти-CSRF-токена",
            "medium",
            "В форме с method=\"POST\" нет скрытого токена или иной защиты от подделки межсайтового запроса. "
            "Сторонний сайт может от имени пользователя выполнить действие.",
            "Добавьте одноразовый CSRF-токен (например, скрытое поле csrf_token) и проверяйте его на сервере; "
            "установите cookie SameSite=Lax/Strict.",
            _line_at(html_code, form.start()),
        ))
        return


def _check_business_logic(html_code, js, results):
    suspicious_fields = []
    for m in INPUT_RE.finditer(html_code):
        attrs = _attrs(m.group(1))
        name = (attrs.get("name") or "").lower()
        if not re.search(r"price|qty|quantity|total|amount|cost|discount", name):
            continue
        value = attrs.get("value", "")
        if attrs.get("type", "").lower() == "hidden" or value.startswith("-") or re.match(r"^0[.,]\d+$", value):
            suspicious_fields.append(_line_at(html_code, m.start()))
    client_total = re.search(
        r"parseFloat\s*\([^)]*(?:price|cost)[^)]*\)\s*\*\s*parseFloat\s*\([^)]*(?:qty|quantity)[^)]*\)",
        js, re.I,
    )
    if suspicious_fields or client_total:
        results.append(_finding(
            "Бизнес-логика: цена и количество проверяются только на клиенте",
            "high",
            "В разметке есть поля цены/количества, которые клиент может менять (скрытая цена, отрицательное "
            "количество), а итоговая сумма считается скриптом и отправляется на сервер как доверенная. "
            "Это позволяет изменить стоимость заказа.",
            "Пересчитывайте цену, количество и итог на сервере по данным каталога; проверяйте, что количество "
            "положительное, а цена совпадает с ценой товара; не принимайте итог от клиента.",
            (client_total and _line_at(js, client_total.start())) or (suspicious_fields[0] if suspicious_fields else ""),
        ))


def _check_idor(html_code, results):
    links = re.findall(r"""href\s*=\s*["'][^"']*/(?:users|orders|invoices|profiles|accounts)/(\d+)[^"']*["']""", html_code, re.I)
    if len(set(links)) >= 2 or (len(links) == 1 and re.search(r"/(?:users|orders|invoices|profiles|accounts)/\d+", html_code)):
        m = re.search(r"""href\s*=\s*["'][^"']*/(?:users|orders|invoices|profiles|accounts)/\d+[^"']*["']""", html_code, re.I)
        results.append(_finding(
            "Возможный IDOR: прямые ссылки на объекты по последовательным идентификаторам",
            "medium",
            "В разметке есть ссылки на объекты по номерам (/users/1, /users/2 и т. п.). Если сервер не проверяет "
            "владельца, подстановка чужого номера отдаст чужие данные.",
            "Проверяйте принадлежность объекта текущему пользователю на сервере и не полагайтесь на скрытость "
            "идентификаторов.",
            _line_at(html_code, m.start()) if m else "",
        ))


def _check_payloads(html_code, results):
    payload_patterns = [
        (r"'\s*(?:or|OR)\s*'?1'?\s*=\s*'?1", "SQL-инъекция: ' OR '1'='1"),
        (r"UNION\s+SELECT", "SQL-инъекция: UNION SELECT"),
        (r";\s*(?:cat|ls|id|whoami)\b|\|\s*(?:cat|ls|id|whoami)\b", "Внедрение команд: cat/whoami"),
        (r"\.\./\.\./", "Обход каталогов: ../../"),
    ]
    found = []
    for pattern, label in payload_patterns:
        m = re.search(pattern, html_code, re.I)
        if m:
            found.append((label, _line_at(html_code, m.start())))
    if found:
        labels = ", ".join(label for label, _ in found)
        results.append(_finding(
            "Подозрительные тестовые векторы в разметке",
            "low",
            f"В ссылках или параметрах найдены строки, характерные для проверки инъекций ({labels}). "
            "Это не доказательство уязвимости: строки могут быть безобидными данными. Нужна проверка на сервере.",
            "Проверьте соответствующие обработчики: параметры запросов должны экранироваться, а команды "
            "формироваться без участия пользовательского ввода.",
            found[0][1],
        ))
    imds = re.search(r"169\.254\.169\.254", html_code)
    if imds:
        results.append(_finding(
            "Ссылка на сервис метаданных облака (169.254.169.254)",
            "high",
            "В разметке присутствует адрес службы метаданных облака. Если приложение по запросу пользователя "
            "обращается к нему, можно получить временные учётные данные инстанса.",
            "Запретите обращения к 169.254.169.254 и внутренним диапазонам, используйте белый список адресов "
            "для исходящих запросов.",
            _line_at(html_code, imds.start()),
        ))


def _check_race(js, results):
    for m in re.finditer(r"Promise\.all\s*\(\s*\[(.*?)\]\s*\)", js, re.S):
        block = m.group(1)
        fetches = re.findall(r"fetch\s*\(", block)
        posts = re.findall(r"method\s*:\s*['\"]POST['\"]", block, re.I)
        if len(fetches) >= 2 and len(posts) >= 2:
            results.append(_finding(
                "Состояние гонки: параллельные запросы без ключа идемпотентности",
                "medium",
                "Два и более изменяющих запроса отправляются одновременно (Promise.all). Если сервер не "
                "блокирует повтор, операция выполнится дважды (двойное списание, повторная скидка).",
                "Добавьте ключ идемпотентности и проверяйте его на сервере, а также блокируйте повторную "
                "операцию на уровне транзакции.",
                _line_at(js, m.start()),
            ))
            return


def _check_deserialization(html_code, js, results):
    hits = []
    for pattern in (r"JSON\.parse\s*\(\s*atob\s*\(", r"eval\s*\(\s*atob\s*\(", r"JSON\.parse\s*\(\s*decodeURIComponent\s*\("):
        m = re.search(pattern, js, re.I)
        if m:
            hits.append(_line_at(js, m.start()))
    java_magic = re.search(r"rO0AB[A-Za-z0-9+/=]{8,}", html_code)
    if hits or java_magic:
        results.append(_finding(
            "Небезопасная десериализация",
            "high",
            "Приложение разбирает сериализованный объект из cookie или строки адреса без проверки. "
            "Подмена полезной нагрузки может привести к выполнению кода или к смене состояния сессии.",
            "Не доверяйте сериализованным данным клиента; подписывайте их и проверяйте целостность, "
            "используйте JSON с проверкой схемы.",
            (hits[0] if hits else _line_at(html_code, java_magic.start())),
        ))


def _check_weak_auth(html_code, js, results):
    creds = re.search(r"[?&](?:user|username|login|pass|password|pwd)=", html_code, re.I)
    if creds:
        results.append(_finding(
            "Учётные данные передаются в адресе",
            "high",
            "Логин и пароль находятся в параметрах URL. Они сохраняются в журналах сервера, истории браузера "
            "и могут попасть к третьим лицам.",
            "Передавайте пароль только в теле POST-запроса по HTTPS и никогда не размещайте его в адресе.",
            _line_at(html_code, creds.start()),
        ))
    storage = re.search(r"(?:local|session)Storage\.(?:setItem|getItem)\s*\(\s*['\"][^'\"]*(?:session|token|jwt)", html_code, re.I)
    if storage:
        results.append(_finding(
            "Токен сессии хранится в localStorage",
            "medium",
            "Маркер сессии доступен любому скрипту на странице. При XSS его можно украсть и "
            "подключиться к чужому сеансу.",
            "Храните сессию в cookie с флагами HttpOnly и Secure; не кладите токены в localStorage.",
            _line_at(html_code, storage.start()),
        ))


def _check_pii(html_code, results):
    ssn = re.search(r"\b\d{3}-\d{2}-\d{4}\b", html_code)
    card = re.search(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b", html_code)
    cvv = re.search(r"\b(?:CVC|CVV)\s*[:=]?\s*\d{3}\b", html_code)
    if ssn or card or cvv:
        parts = []
        if ssn:
            parts.append("номер социального страхования")
        if card:
            parts.append("номер банковской карты")
        if cvv:
            parts.append("CVC")
        results.append(_finding(
            "Персональные данные в разметке",
            "high",
            "В HTML открыто присутствуют чувствительные данные (" + ", ".join(parts) + "). "
            "Они доступны любому посетителю страницы и попадают в кэш браузера и поисковых систем.",
            "Не выводите персональные данные в разметку; маскируйте карту и SSN и передавайте их только "
            "авторизованному пользователю по защищённому каналу.",
            _line_at(html_code, (ssn or card or cvv).start()),
        ))


def _check_postmessage(js, results):
    wildcard = re.search(r"postMessage\s*\(\s*[^,]+,\s*['\"]\*['\"]\s*\)", js)
    if wildcard:
        results.append(_finding(
            "postMessage отправляет данные любому источнику",
            "medium",
            "Сообщение отправляется с targetOrigin=\"*\". Его получит любая страница, открытая в окне, "
            "в том числе вредоносная.",
            "Указывайте точный origin получателя и проверяйте e.origin на принимающей стороне.",
            _line_at(js, wildcard.start()),
        ))


def _check_upload(html_code, results):
    upload = re.search(r"<input\b[^>]*type\s*=\s*['\"]?file[^>]*>", html_code, re.I)
    if upload and not re.search(r"accept\s*=", upload.group(0), re.I):
        results.append(_finding(
            "Загрузка файлов без ограничения типов",
            "medium",
            "Форма позволяет выбрать файл без ограничения accept, а серверных проверок из разметки не видно. "
            "Загруженный скрипт или SVG может быть исполнен на сервере или у других пользователей.",
            "Ограничьте типы и размер файлов на сервере, переименовывайте их и храните вне каталога "
            "веб-сервера; разрешите только безопасные расширения.",
            _line_at(html_code, upload.start()),
        ))


def _check_debug_endpoints(html_code, results):
    m = re.search(r"/(?:actuator/(?:env|heapdump|beans|mappings|configprops)|debug/[a-z]+|server-status|server-info|__debug__)", html_code, re.I)
    if m:
        results.append(_finding(
            "Отладочные точки входа открыты",
            "medium",
            "В разметке есть ссылки на служебные адреса вроде /actuator/heapdump, /debug/env, /server-status. "
            "Они раскрывают переменные окружения, дампы памяти и версии сервера.",
            "Отключите отладочные точки на рабочем сервере или закройте их авторизацией; проверьте "
            "конфигурацию Spring Boot Actuator и веб-сервера.",
            _line_at(html_code, m.start()),
        ))


def _check_clickjacking(html_code, results):
    clean = re.sub(r"<!--.*?-->", "", html_code, flags=re.S)
    iframe = re.search(r"<iframe\b", clean, re.I)
    if iframe and not re.search(r"<meta[^>]+http-equiv\s*=\s*['\"]?Content-Security-Policy", clean, re.I) \
            and not re.search(r"frame-ancestors", clean, re.I):
        results.append(_finding(
            "Страница допускает встраивание в iframe",
            "medium",
            "В разметке есть iframe, а защита от встраивания (X-Frame-Options или CSP frame-ancestors) "
            "не задана. Сторонний сайт может наложить прозрачную рамку и подменить клики.",
            "Установите заголовок X-Frame-Options: DENY или CSP frame-ancestors 'self' и не встраивайте "
            "чувствительные страницы без необходимости.",
            _line_at(clean, iframe.start()),
        ))


def _check_info_leak(html_code, results):
    m = re.search(r"(?:[A-Za-z]:\\[^\s<\"']+|/home/[A-Za-z0-9_./-]+|/var/www/[^\s<\"']+|"
                  r"DB_PASSWORD\s*=\s*\S+|server\.js:\d+|fs\.js:\d+|\bversion=\d[\d.]*)", html_code)
    if m:
        results.append(_finding(
            "Утечка внутренних сведений в разметке",
            "low",
            "В разметке или комментариях видны внутренние пути, имена файлов и переменные окружения. "
            "Такие сведения облегчают злоумышленнику разведку.",
            "Уберите комментарии с путями и версиями из разметки; включите общий обработчик ошибок без "
            "раскрытия стека.",
            _line_at(html_code, m.start()),
        ))


def _check_sri(html_code, results):
    for script in re.finditer(r"<script\b[^>]*\bsrc\s*=\s*['\"]https?://[^'\"]+['\"][^>]*>", html_code, re.I):
        if "integrity=" not in script.group(0).lower():
            results.append(_finding(
                "Внешний скрипт без проверки целостности (SRI)",
                "low",
                "Скрипт загружается с внешнего адреса без атрибута integrity. При компрометации CDN "
                "внедрённый код выполнится на всех страницах.",
                "Добавьте атрибуты integrity и crossorigin или разместите библиотеку локально.",
                _line_at(html_code, script.start()),
            ))
            return


def _check_extra_secrets(html_code, results):
    checks = [
        (r"AKIA[0-9A-Z]{16}", "Ключ доступа AWS в коде", "high",
         "Ключи AWS в клиентском коде позволяют получить доступ к облачным ресурсам.",
         "Отзовите ключ и перенесите его на сервер; не храните облачные ключи в браузерном коде."),
        (r"postgres(?:ql)?://[^\s'\"<>]+", "Строка подключения к базе данных с паролем", "high",
         "Строка подключения раскрывает адрес и учётные данные базы данных.",
         "Удалите строку из клиентского кода, смените пароль и храните секреты в переменных окружения."),
        (r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", "JWT-токен в коде", "medium",
         "Токен доступа попал в разметку или скрипт; его можно переиспользовать.",
         "Не публикуйте токены; выдавайте их по авторизации и храните в HttpOnly-cookie."),
    ]
    for pattern, name, severity, desc, rec in checks:
        m = re.search(pattern, html_code)
        if m:
            results.append(_finding(name, severity, desc, rec, _line_at(html_code, m.start())))


def _check_static_headers(html_code, results):
    clean = re.sub(r"<!--.*?-->", "", html_code, flags=re.S)
    if "<meta" in clean.lower() and not re.search(r"Content-Security-Policy", clean, re.I):
        results.append(_finding(
            "Политика CSP не задана",
            "low",
            "В разметке нет политики безопасности содержимого. Без CSP браузер выполняет любые внедрённые "
            "скрипты и подключает ресурсы с любых адресов.",
            "Задайте заголовок Content-Security-Policy на сервере (или meta для статических страниц) "
            "с минимально необходимым набором источников.",
            _line_at(clean, clean.lower().find("<meta")),
        ))
