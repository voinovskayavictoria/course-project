"""
Демонстрационная мишень с настоящей авторизацией и ролевой моделью.

Специально содержит четыре уязвимости бизнес-логики:
    1. PUT /api/profile — mass assignment: роль берётся из тела запроса;
    2. PUT /api/profile доступен без входа (сессия создаётся на лету);
    3. GET /api/order/<id> — IDOR: нет проверки владельца;
    4. DELETE /api/order/<id> — удаление чужого заказа без проверки.

Предназначено только для локальной песочницы.
"""
from flask import Flask, abort, jsonify, request, session

app = Flask(__name__)
app.secret_key = "logicproof-demo-secret"

USERS = {
    1: {"id": 1, "name": "Хелен", "role": "user", "email": "helen@example.com"},
    2: {"id": 2, "name": "Анна", "role": "user", "email": "anna@example.com"},
    3: {"id": 3, "name": "Виктор", "role": "admin", "email": "admin@example.com"},
}
PASSWORDS = {1: "helen", 2: "anna", 3: "admin"}

ORDERS = {
    101: {"id": 101, "user_id": 1, "item": "Наушники", "price": 1500, "address": "ул. Ленина 1"},
    102: {"id": 102, "user_id": 2, "item": "Телефон", "price": 25000, "address": "ул. Советская 10"},
    103: {"id": 103, "user_id": 2, "item": "Ноутбук", "price": 80000, "address": "ул. Советская 10"},
}


@app.get("/")
def index():
    return jsonify({"service": "vuln-shop", "session_user": session.get("uid")})


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    try:
        user_id = int(data.get("user_id", 0))
    except (TypeError, ValueError):
        abort(400)
    if user_id not in USERS or data.get("password") != PASSWORDS.get(user_id):
        abort(401)
    session["uid"] = user_id
    return jsonify(USERS[user_id])


@app.get("/api/whoami")
def whoami():
    user_id = session.get("uid")
    if not user_id:
        abort(401)
    return jsonify(USERS[user_id])


# 🔴 Mass assignment + отсутствие авторизации: роль приходит из тела запроса
@app.put("/api/profile")
def update_profile():
    data = request.get_json(silent=True) or {}
    user_id = session.get("uid") or 1
    session["uid"] = user_id
    USERS[user_id].update(data)
    return jsonify(USERS[user_id])


# ✅ Админка действительно защищена проверкой роли
@app.get("/admin/users")
def admin_users():
    user_id = session.get("uid")
    if not user_id or USERS.get(user_id, {}).get("role") != "admin":
        abort(403)
    return jsonify(list(USERS.values()))


# 🔴 IDOR: любой может прочитать любой заказ
@app.get("/api/order/<int:order_id>")
def get_order(order_id):
    order = ORDERS.get(order_id)
    if not order:
        abort(404)
    return jsonify(order)


# 🔴 Удаление чужого заказа без проверки владельца
@app.delete("/api/order/<int:order_id>")
def delete_order(order_id):
    if order_id not in ORDERS:
        abort(404)
    del ORDERS[order_id]
    return jsonify({"deleted": order_id})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
