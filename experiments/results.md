# Результаты эксперимента

Прогон: статический анализ (эвристика + LLM-разметка) → песочница → цепочки атак.

| Мишень | Эндпоинтов | Статика: находок | Подтверждено | Опровергнуто | Не проверено | Цепочки пройдено / заблокировано | Время, с |
|---|---|---|---|---|---|---|---|
| vuln_shop (Flask, роли + сессии) | 7 | 4 | 3 | 2 | 0 | 3 / 0 | 2.3 |
| flask_vuln (Flask, без авторизации) | 6 | 6 | 5 | 0 | 1 | 2 / 0 | 1.8 |

## Детализация

### vuln_shop (Flask, роли + сессии)

- маршрутов извлечено: 7, эндпоинтов в модели: 7
- размечено LLM: 7 из 7
- песочница: ok, время статики 0.0 с

**Находки и вердикты**

| Находка | Severity | Вердикт | Патч |
|---|---|---|---|
| Broken Access Control — PUT /api/profile | critical | confirmed | да |
| BOLA (Broken Object Level Authorization) — GET /admin/users | critical | refuted | да |
| IDOR (Insecure Direct Object Reference) — DELETE /api/order/<int:order_id> | critical | confirmed | да |
| IDOR (Insecure Direct Object Reference) — GET /api/order/<int:order_id> | high | confirmed | да |

**Цепочки**

| Цепочка | Вердикт | Шагов |
|---|---|---|
| Повышение привилегий через mass assignment | passed | 3 |
| Доступ к чужому объекту по подмене идентификатора | passed | 2 |
| Удаление чужого объекта | passed | 1 |

### flask_vuln (Flask, без авторизации)

- маршрутов извлечено: 6, эндпоинтов в модели: 6
- размечено LLM: 6 из 6
- песочница: ok, время статики 0.0 с

**Находки и вердикты**

| Находка | Severity | Вердикт | Патч |
|---|---|---|---|
| BOLA (Broken Object Level Authorization) — GET /admin/users | critical | confirmed | да |
| Broken Access Control — PUT /api/profile | critical | confirmed | да |
| IDOR (Insecure Direct Object Reference) — DELETE /api/order/<int:order_id> | critical | confirmed | да |
| Missing Authentication — GET /api/whoami | high | not_tested | да |
| Missing Authentication — GET /api/my-orders | high | confirmed | да |
| IDOR (Insecure Direct Object Reference) — GET /api/order/<int:order_id> | high | confirmed | да |

**Цепочки**

| Цепочка | Вердикт | Шагов |
|---|---|---|
| Повышение привилегий через mass assignment | not_applicable | 3 |
| Доступ к чужому объекту по подмене идентификатора | passed | 2 |
| Удаление чужого объекта | passed | 1 |
