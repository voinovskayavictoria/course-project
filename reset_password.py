"""Локальный сброс пароля: python reset_password.py <логин> [новый_пароль]."""
import getpass
import sys

from models import SessionLocal, User
from webapp.auth import hash_password


def main() -> None:
    username = sys.argv[1] if len(sys.argv) > 1 else input("Логин: ").strip()
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username).first()
        if not user:
            names = [row[0] for row in db.query(User.username).all()]
            print(f"Пользователь {username!r} не найден.")
            if names:
                print("Существующие учётные записи:", ", ".join(names))
            sys.exit(1)

        password = sys.argv[2] if len(sys.argv) > 2 else None
        if not password:
            password = getpass.getpass("Новый пароль: ")
            repeat = getpass.getpass("Повторите пароль: ")
            if password != repeat:
                print("Пароли не совпадают.")
                sys.exit(1)
        if len(password) < 6:
            print("Пароль должен быть не короче 6 символов.")
            sys.exit(1)

        user.password_hash = hash_password(password)
        db.commit()
        print(f"Пароль для пользователя {username!r} обновлён.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
