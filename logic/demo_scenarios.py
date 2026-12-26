"""
Готовые сценарии атак для визуальной песочницы.
Каждый сценарий — это "комикс" из кадров с объяснением для НЕЗНАЮЩИХ.
"""
from __future__ import annotations
import httpx
from dataclasses import dataclass, field

SANDBOX_BASE = "http://localhost:5000"

@dataclass
class Step:
    """Один кадр комикса."""
    title: str           # "Хелен заходит в свой аккаунт"
    emoji: str           # "😐"
    action: str          # что делает Хелен (простым языком)
    request: str         # curl-команда (для тех, кому интересно)
    response: str        # что вернул сайт
    explanation: str     # почему это плохо / что это значит

@dataclass
class Scenario:
    id: str
    title: str           # "Кража чужого заказа"
    subtitle: str        # "IDOR — Insecure Direct Object Reference"
    difficulty: str      # "beginner" / "medium" / "hard"
    story: str           # вводная история простым языком
    steps: list[Step] = field(default_factory=list)
    fix: str = ""        # как исправить (простым языком)
    fix_code: str = ""   # как исправить (код)
    impact: str = ""     # что будет, если не исправить

def scenario_idor() -> Scenario:
    return Scenario(
        id="idor",
        title="🔓 Кража чужого заказа",
        subtitle="IDOR — сайт поверил номеру заказа без проверки",
        difficulty="beginner",
        story=(
            "Хелен сделала заказ №101 (наушники). "
            "Её подруга Анна сделала заказ №102 (телефон). "
            "Хелен хочет узнать, что купила Анна. "
            "Она просто меняет цифру в адресной строке — и сайт ВСЁ ей отдаёт."
        ),
        steps=[
            Step(
                title="Шаг 1. Хелен смотрит СВОЙ заказ",
                emoji="😐",
                action="Хелен открывает свою страницу заказов и видит заказ №101.",
                request=f"GET {SANDBOX_BASE}/api/order/101",
                response='{"id":101,"item":"Наушники","address":"ул. Ленина 1, кв. 5"}',
                explanation="Всё нормально — это её заказ, она имеет право его видеть.",
            ),
            Step(
                title="Шаг 2. Хелен меняет цифру на 102",
                emoji="🤔",
                action="Хелен вручную меняет номер заказа в URL: было /101, стало /102.",
                request=f"GET {SANDBOX_BASE}/api/order/102",
                response='{"id":102,"item":"Телефон","address":"ул. Советская 10, кв. 3"}',
                explanation="Сайт НЕ СПРОСИЛ: 'Хелен, а это ваш заказ?' Он просто поверил цифре.",
            ),
            Step(
                title="Шаг 3. Хелен узнала чужие данные",
                emoji="😱",
                action="Хелен теперь знает, что Анна купила телефон за 25 000 и живёт на ул. Советская 10, кв. 3.",
                request="(уже выполнено выше)",
                response="Чужой адрес, чужая покупка, чужая личность раскрыты.",
                explanation="Это утечка персональных данных. Анну могут обмануть, украсть, преследовать.",
            ),
        ],
        fix=(
            "Перед тем как отдать заказ, сайт должен проверить: "
            "а этот заказ точно принадлежит Хелен? "
            "Если нет — показать ошибку 'Доступ запрещён'."
        ),
        fix_code=(
            "@app.route('/api/order/<int:order_id>')\n"
            "def get_order(order_id):\n"
            "    order = ORDERS.get(order_id)\n"
            "    if not order:\n"
            "        abort(404)\n"
            "    # 🔒 НОВАЯ ПРОВЕРКА:\n"
            "    if order['user_id'] != CURRENT_USER_ID:\n"
            "        abort(403)  # 'Это не ваш заказ!'\n"
            "    return jsonify(order)"
        ),
        impact="Утечка данных тысяч клиентов. Штраф по GDPR/152-ФЗ. Потеря доверия.",
    )

def scenario_bola() -> Scenario:
    return Scenario(
        id="bola",
        title="👑 Хелен стала админом",
        subtitle="BOLA — админка была открыта всем",
        difficulty="beginner",
        story=(
            "В интернет-магазине есть страница /admin, где админ Виктор "
            "видит всех пользователей. Хелен просто вводит этот адрес "
            "в браузере — и сайт показывает ей ВСЕХ. Без пароля. Без проверки."
        ),
        steps=[
            Step(
                title="Шаг 1. Хелен гадает адрес",
                emoji="🤔",
                action="Хелен вводит в браузере /admin/users. Она даже не знает, что там есть.",
                request=f"GET {SANDBOX_BASE}/admin/users",
                response='[{"id":1,"name":"Хелен"},{"id":2,"name":"Анна"},{"id":3,"name":"Виктор"}]',
                explanation="Сайт НЕ СПРОСИЛ пароль админа. Он просто отдал список всех.",
            ),
            Step(
                title="Шаг 2. Хелен видела ВСЕХ клиентов",
                emoji="😈",
                action="Хелен теперь знает всех: имена, email, роли.",
                request="(уже выполнено выше)",
                response="Список всех пользователей с email.",
                explanation="Хелен может написать всем phishing-письма. Или продать базу.",
            ),
        ],
        fix=(
            "Перед тем как показать админку, сайт должен спросить: "
            "'А ты точно админ?' Если нет — выгнать со страницы."
        ),
        fix_code=(
            "@app.route('/admin/users')\n"
            "def admin_users():\n"
            "    # 🔒 НОВАЯ ПРОВЕРКА:\n"
            "    if USERS[CURRENT_USER_ID]['role'] != 'admin':\n"
            "        abort(403)  # 'Ты не админ, уходи!'\n"
            "    return jsonify(list(USERS.values()))"
        ),
        impact="Полный контроль над сайтом. Хелен может удалить всех, изменить цены, украсть деньги.",
    )

def scenario_mass_assignment() -> Scenario:
    return Scenario(
        id="mass",
        title="🎭 Хелен подделала себе роль",
        subtitle="Mass Assignment — можно самому себе назначить права",
        difficulty="medium",
        story=(
            "На сайте есть страница 'Мой профиль', где Хелен может менять имя и email. "
            "Она заметила, что если добавить поле 'role': 'admin' в запрос — "
            "сайт послушно назначит ей роль администратора."
        ),
        steps=[
            Step(
                title="Шаг 1. Хелен меняет email (легально)",
                emoji="😐",
                action="Хелен меняет свой email через профиль.",
                request=f"PUT {SANDBOX_BASE}/api/profile\n{{\"email\": \"new@helen.com\"}}",
                response='{"id":1,"name":"Хелен","email":"new@helen.com","role":"user"}',
                explanation="Всё ок — она меняет СВОЙ email.",
            ),
            Step(
                title="Шаг 2. Хелен добавила поле role",
                emoji="🤔",
                action="Хелен добавила в тот же запрос поле 'role': 'admin'.",
                request=f"PUT {SANDBOX_BASE}/api/profile\n{{\"role\": \"admin\"}}",
                response='{"id":1,"name":"Хелен","role":"admin"}',
                explanation="Сайт ПОВЕРИЛ. Он обновил ВСЁ, что пришло, включая роль.",
            ),
            Step(
                title="Шаг 3. Хелен теперь админ",
                emoji="😈",
                action="Хелен заходит на /admin/users и видит всех.",
                request=f"GET {SANDBOX_BASE}/admin/users",
                response="Полный список всех клиентов.",
                explanation="Хелен получила права админа, не взламывая пароль.",
            ),
        ],
        fix=(
            "Разрешить менять ТОЛЬКО конкретные поля (email, name). "
            "Роль, id, баланс — НЕ трогать, даже если их прислали."
        ),
        fix_code=(
            "@app.route('/api/profile', methods=['PUT'])\n"
            "def update_profile():\n"
            "    data = request.json or {}\n"
            "    # 🔒 РАЗРЕШАЕМ ТОЛЬКО ЭТИ ПОЛЯ:\n"
            "    allowed = {'name', 'email'}\n"
            "    safe_data = {k: v for k, v in data.items() if k in allowed}\n"
            "    USERS[CURRENT_USER_ID].update(safe_data)\n"
            "    return jsonify(USERS[CURRENT_USER_ID])"
        ),
        impact="Любой пользователь становится админом. Полный контроль над системой.",
    )

def scenario_delete() -> Scenario:
    return Scenario(
        id="delete",
        title="🗑 Хелен удалила чужой заказ",
        subtitle="IDOR + отсутствие проверки владельца",
        difficulty="medium",
        story=(
            "Хелен хочет навредить Анне. Она знает, что у Анны есть заказ №103 "
            "(ноутбук за 80 000). Хелен отправляет DELETE-запрос на этот заказ. "
            "Сайт удаляет его. Анна осталась без ноутбука и без денег."
        ),
        steps=[
            Step(
                title="Шаг 1. Хелен удаляет чужой заказ",
                emoji="😈",
                action="Хелен отправляет DELETE на /api/order/103.",
                request=f"DELETE {SANDBOX_BASE}/api/order/103",
                response='{"deleted": 103}',
                explanation="Сайт НЕ СПРОСИЛ: 'Это ваш заказ?' Он просто удалил.",
            ),
            Step(
                title="Шаг 2. Анна потеряла заказ",
                emoji="😭",
                action="Анна заходит посмотреть свой заказ — а его нет.",
                request=f"GET {SANDBOX_BASE}/api/order/103",
                response='404 Not Found',
                explanation="Заказ удалён. Деньги потеряны. Клиент недоволен.",
            ),
        ],
        fix=(
            "Перед удалением проверить: 'Этот заказ принадлежит Хелен?' "
            "Если нет — отказать."
        ),
        fix_code=(
            "@app.route('/api/order/<int:order_id>', methods=['DELETE'])\n"
            "def delete_order(order_id):\n"
            "    order = ORDERS.get(order_id)\n"
            "    if not order:\n"
            "        abort(404)\n"
            "    # 🔒 НОВАЯ ПРОВЕРКА:\n"
            "    if order['user_id'] != CURRENT_USER_ID:\n"
            "        abort(403)  # 'Это не ваш заказ!'\n"
            "    del ORDERS[order_id]\n"
            "    return jsonify({'deleted': order_id})"
        ),
        impact="Потеря денег клиентов. Иски. Репутация магазина уничтожена.",
    )

ALL_SCENARIOS = [
    scenario_idor,
    scenario_bola,
    scenario_mass_assignment,
    scenario_delete,
]

def run_attack(scenario_id: str) -> dict:
    """Выполняет атаку в песочнице и возвращает реальные ответы."""
    scenario_map = {s().id: s() for s in ALL_SCENARIOS}
    if scenario_id not in scenario_map:
        return {"error": "Сценарий не найден"}

    sc = scenario_map[scenario_id]
    results = []
    for step in sc.steps:
        req = step.request
        # Парсим curl-подобную строку
        if req.startswith("GET "):
            url = req[4:].split("\n")[0].strip()
            method, body = "GET", None
        elif req.startswith("PUT "):
            parts = req[4:].split("\n", 1)
            url = parts[0].strip()
            body = parts[1].strip() if len(parts) > 1 else None
            method = "PUT"
        elif req.startswith("DELETE "):
            url = req[7:].split("\n")[0].strip()
            method, body = "DELETE", None
        else:
            results.append({"step": step.title, "status": "skipped", "response": step.response})
            continue

        try:
            with httpx.Client(timeout=5.0) as client:
                resp = client.request(method, url,
                    json=eval(body) if body and body.startswith("{") else None,
                    content=body.encode() if body and not body.startswith("{") else None,
                )
            results.append({
                "step": step.title,
                "status": resp.status_code,
                "response": resp.text[:500],
                "request": req,
            })
        except Exception as e:
            results.append({"step": step.title, "status": "error", "response": str(e)})

    return {"scenario": sc.id, "title": sc.title, "results": results}