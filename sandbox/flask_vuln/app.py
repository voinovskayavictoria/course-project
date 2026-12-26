"""
ЛОКАЛЬНЫЙ СТЕНД. НЕ ЗАПУСКАТЬ В ПРОДАКШЕНЕ.
Это мишень для демонстрации атак в песочнице.
"""
from flask import Flask, request, jsonify, abort

app = Flask(__name__)

# "База данных" в памяти
USERS = {
    1: {"id": 1, "name": "Хелен (хакер)", "role": "user", "email": "helen@evil.com"},
    2: {"id": 2, "name": "Анна (жертва)", "role": "user", "email": "anna@gmail.com"},
    3: {"id": 3, "name": "Виктор (админ)", "role": "admin", "email": "admin@shop.com"},
}

ORDERS = {
    101: {"id": 101, "user_id": 1, "item": "Наушники", "price": 1500, "address": "ул. Ленина 1, кв. 5"},
    102: {"id": 102, "user_id": 2, "item": "Телефон", "price": 25000, "address": "ул. Советская 10, кв. 3"},
    103: {"id": 103, "user_id": 2, "item": "Ноутбук", "price": 80000, "address": "ул. Советская 10, кв. 3"},
}

# "Сессия" — кто сейчас залогинен
CURRENT_USER_ID = 1  # Хелен

@app.route('/api/whoami')
def whoami():
    return jsonify(USERS[CURRENT_USER_ID])

@app.route('/api/my-orders')
def my_orders():
    return jsonify([o for o in ORDERS.values() if o["user_id"] == CURRENT_USER_ID])

# 🔴 УЯЗВИМОСТЬ IDOR: можно посмотреть чужой заказ
@app.route('/api/order/<int:order_id>')
def get_order(order_id):
    if order_id not in ORDERS:
        abort(404)
    return jsonify(ORDERS[order_id])  # ← НЕТ проверки "это мой заказ?"

# 🔴 УЯЗВИМОСТЬ BOLA: админка открыта всем
@app.route('/admin/users')
def admin_users():
    return jsonify(list(USERS.values()))  # ← НЕТ проверки роли

# 🔴 УЯЗВИМОСТЬ Mass Assignment: можно стать админом
@app.route('/api/profile', methods=['PUT'])
def update_profile():
    data = request.json or {}
    USERS[CURRENT_USER_ID].update(data)  # ← обновляет ВСЁ, включая role!
    return jsonify(USERS[CURRENT_USER_ID])

# 🔴 УЯЗВИМОСТЬ: удаление чужого заказа
@app.route('/api/order/<int:order_id>', methods=['DELETE'])
def delete_order(order_id):
    if order_id in ORDERS:
        del ORDERS[order_id]  # ← НЕТ проверки "это мой заказ?"
        return jsonify({"deleted": order_id})
    abort(404)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)