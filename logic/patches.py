"""
Генерация исправлений к найденным уязвимостям: «было / стало».

Шаблоны подобраны под типы находок, которые выдаёт анализ бизнес-логики и
конфигурации. Задача — не «поставить заплатку вместо разработчика», а
показать в отчёте минимальное конкретное изменение.
"""
from __future__ import annotations

from pathlib import Path


def _lang(file: str) -> str:
    suffix = Path(str(file or "")).suffix.lower()
    return "js" if suffix in {".js", ".ts", ".jsx", ".tsx"} else "python"


def _was_blocks(handler: str, lang: str, guard_lines: list[str]) -> tuple[str, str]:
    """Собирает «было / стало» для функции-обработчика."""
    if lang == "js":
        before = (
            f"app.get('/api/...', (req, res) => {{\n"
            f"  const data = load();\n"
            f"  res.json(data);\n"
            f"}});"
        )
        after = (
            f"app.get('/api/...', requireAuth, requireRole('admin'), (req, res) => {{\n"
            f"  const data = load();\n"
            f"  res.json(data);\n"
            f"}});"
        )
        return before, after

    before = (
        f"@app.route('/...')\n"
        f"def {handler}():\n"
        f"    data = load()\n"
        f"    return jsonify(data)"
    )
    guards = "\n".join(f"    {line}" for line in guard_lines)
    after = (
        f"@app.route('/...')\n"
        f"def {handler}():\n"
        f"    {guards}\n"
        f"    data = load()\n"
        f"    return jsonify(data)"
    )
    return before, after


def _patch_role(handler: str, lang: str) -> dict:
    if lang == "js":
        before = (
            "router.get('/admin/users', (req, res) => {\n"
            "  res.json(users);\n"
            "});"
        )
        after = (
            "router.get('/admin/users', requireAuth, requireRole('admin'), (req, res) => {\n"
            "  res.json(users);\n"
            "});"
        )
        return {"before": before, "after": after, "note": "Добавлена проверка роли на уровне middleware."}

    before = (
        "@app.route('/admin/users')\n"
        "def admin_users():\n"
        "    return jsonify(users)"
    )
    after = (
        "@app.route('/admin/users')\n"
        "@login_required\n"
        "@admin_required\n"
        "def admin_users():\n"
        "    return jsonify(users)"
    )
    return {
        "before": before,
        "after": after,
        "note": "Добавлены @login_required и @admin_required: роль проверяется до выполнения обработчика.",
    }


def _patch_ownership(handler: str, lang: str) -> dict:
    if lang == "js":
        before = (
            "router.get('/api/order/:id', (req, res) => {\n"
            "  res.json(orders[req.params.id]);\n"
            "});"
        )
        after = (
            "router.get('/api/order/:id', requireAuth, (req, res) => {\n"
            "  const order = orders[req.params.id];\n"
            "  if (order.userId !== req.user.id) return res.sendStatus(403);\n"
            "  res.json(order);\n"
            "});"
        )
        return {"before": before, "after": after, "note": "Проверка владельца объекта перед отдачей данных."}

    before = (
        "@app.route('/api/order/<int:order_id>')\n"
        "def get_order(order_id):\n"
        "    order = Order.query.get_or_404(order_id)\n"
        "    return jsonify(order)"
    )
    after = (
        "@app.route('/api/order/<int:order_id>')\n"
        "@login_required\n"
        "def get_order(order_id):\n"
        "    order = Order.query.get_or_404(order_id)\n"
        "    if order.user_id != current_user.id:\n"
        "        abort(403)\n"
        "    return jsonify(order)"
    )
    return {
        "before": before,
        "after": after,
        "note": "Сверка владельца объекта с текущим пользователем до возврата данных.",
    }


def _patch_auth(handler: str, lang: str) -> dict:
    if lang == "js":
        before = "router.delete('/api/order/:id', (req, res) => {\n  res.json(deleteOrder(req.params.id));\n});"
        after = "router.delete('/api/order/:id', requireAuth, (req, res) => {\n  res.json(deleteOrder(req.params.id));\n});"
        return {"before": before, "after": after, "note": "Эндпоинт закрыт проверкой авторизации."}

    before = (
        "@app.route('/api/order/<int:order_id>', methods=['DELETE'])\n"
        "def delete_order(order_id):\n"
        "    del ORDERS[order_id]\n"
        "    return jsonify({'deleted': order_id})"
    )
    after = (
        "@app.route('/api/order/<int:order_id>', methods=['DELETE'])\n"
        "@login_required\n"
        "def delete_order(order_id):\n"
        "    order = Order.query.get_or_404(order_id)\n"
        "    if order.user_id != current_user.id:\n"
        "        abort(403)\n"
        "    db.session.delete(order)\n"
        "    db.session.commit()\n"
        "    return jsonify({'deleted': order_id})"
    )
    return {
        "before": before,
        "after": after,
        "note": "Операция закрыта авторизацией и проверкой владельца.",
    }


def _patch_mass_assignment(handler: str, lang: str) -> dict:
    if lang == "js":
        before = "router.put('/api/profile', (req, res) => {\n  Object.assign(user, req.body);\n  res.json(user);\n});"
        after = (
            "const ALLOWED = ['name', 'email'];\n"
            "router.put('/api/profile', requireAuth, (req, res) => {\n"
            "  for (const key of ALLOWED) if (key in req.body) user[key] = req.body[key];\n"
            "  res.json(user);\n"
            "});"
        )
        return {"before": before, "after": after, "note": "Разрешены только явно перечисленные поля — role из тела игнорируется."}

    before = (
        "@app.route('/api/profile', methods=['PUT'])\n"
        "def update_profile():\n"
        "    data = request.json or {}\n"
        "    USERS[current_user.id].update(data)\n"
        "    return jsonify(USERS[current_user.id])"
    )
    after = (
        "ALLOWED_FIELDS = {'name', 'email'}\n\n"
        "@app.route('/api/profile', methods=['PUT'])\n"
        "@login_required\n"
        "def update_profile():\n"
        "    data = request.json or {}\n"
        "    safe = {k: v for k, v in data.items() if k in ALLOWED_FIELDS}\n"
        "    USERS[current_user.id].update(safe)\n"
        "    return jsonify(USERS[current_user.id])"
    )
    return {
        "before": before,
        "after": after,
        "note": "Белый список полей: role, is_admin и balance из запроса не применяются.",
    }


HEADER_PATCHES = {
    "content-security-policy": (
        "# было: заголовок отсутствует\n"
        "response = make_response(render_template('index.html'))\n\n"
        "# стало\n"
        "response = make_response(render_template('index.html'))\n"
        "response.headers['Content-Security-Policy'] = (\n"
        "    \"default-src 'self'; script-src 'self'; object-src 'none'\"\n"
        ")"
    ),
    "strict-transport-security": (
        "# было: заголовок отсутствует\n\n"
        "# стало\n"
        "response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'"
    ),
    "x-frame-options": (
        "# было: заголовок отсутствует\n\n"
        "# стало\n"
        "response.headers['X-Frame-Options'] = 'DENY'"
    ),
}


def build_patch(finding: dict) -> dict | None:
    """Возвращает {'before', 'after', 'note'} для находки или None."""
    name = str(finding.get("name", "")).lower()
    scenario = finding.get("scenario") or {}
    handler = str(scenario.get("handler") or finding.get("handler") or "handler")
    lang = _lang(scenario.get("file") or finding.get("file") or "")
    path = str(scenario.get("path") or finding.get("path") or "").lower()

    if "bola" in name or ("admin" in name and "auth" in name):
        patch = _patch_role(handler, lang)
    elif "idor" in name:
        patch = _patch_ownership(handler, lang) if "read" in name or "get" in name else _patch_auth(handler, lang)
    elif "mass assignment" in name or "привилег" in name:
        patch = _patch_mass_assignment(handler, lang)
    elif "broken access control" in name or "missing authentication" in name:
        if "profile" in path:
            patch = _patch_mass_assignment(handler, lang)
        else:
            patch = _patch_auth(handler, lang)
    elif "content-security" in name or "csp" in name:
        patch = {"before": HEADER_PATCHES["content-security-policy"], "after": "", "note": "Заголовок включается в ответ сервера."}
    elif "strict-transport" in name or "hsts" in name:
        patch = {"before": HEADER_PATCHES["strict-transport-security"], "after": "", "note": "Заголовок включается в ответ сервера."}
    elif "x-frame" in name:
        patch = {"before": HEADER_PATCHES["x-frame-options"], "after": "", "note": "Заголовок включается в ответ сервера."}
    else:
        return None

    if patch.get("before") and patch.get("after"):
        return patch
    # Для заголовков before уже содержит «было / стало» в одном блоке
    return {"before": patch["before"], "after": "", "note": patch.get("note", "")}


def attach_patches(findings: list[dict]) -> None:
    """Проставляет finding['patch'] там, где есть шаблон исправления."""
    for finding in findings:
        if finding.get("patch"):
            continue
        patch = build_patch(finding)
        if patch:
            finding["patch"] = patch
