"""
Раннер песочницы: поднимает ZIP-проект локально и проводит реальные проверки.

Изоляция (без Docker):
    * проект уже распакован во временный каталог, который удаляется после скана;
    * приложение слушает только 127.0.0.1 на случайном свободном порту;
    * жёсткий таймаут запуска и общий бюджет времени;
    * после прогона процесс убивается вместе с дочерними (taskkill /T).

Ограничения, которые важно помнить:
    * это не контейнер: приложение видит файловую систему и сеть машины;
    * автозапуск поддерживается для Flask / Django / Express;
    * зависимости ставятся в кэшируемое venv-окружение (нужен интернет при первом запуске).
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from logic.attack_executor import check_server, run_attacks
from logic.chain_executor import run_chains

IGNORED_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next"}
START_TIMEOUT = 60          # секунд на подъём приложения
INSTALL_TIMEOUT = 240       # секунд на установку зависимостей
TOTAL_BUDGET = 420          # секунд на весь прогон песочницы

CACHE_ROOT = Path(tempfile.gettempdir()) / "logicproof_sandbox_cache"

# Частые сторонние импорты -> имена пакетов для pip
IMPORT_TO_PIP = {
    "flask_login": "flask-login",
    "flask_sqlalchemy": "flask-sqlalchemy",
    "flask_wtf": "flask-wtf",
    "flask_migrate": "flask-migrate",
    "flask_restful": "flask-restful",
    "flask_cors": "flask-cors",
    "flask_jwt_extended": "flask-jwt-extended",
    "flask_session": "flask-session",
    "werkzeug": "werkzeug",
    "jinja2": "Jinja2",
    "sqlalchemy": "SQLAlchemy",
    "jwt": "PyJWT",
    "dotenv": "python-dotenv",
    "requests": "requests",
    "pydantic": "pydantic",
    "rest_framework": "djangorestframework",
    "corsheaders": "django-cors-headers",
    "psycopg2": "psycopg2-binary",
    "MySQLdb": "mysqlclient",
    "pymysql": "PyMySQL",
    "bs4": "beautifulsoup4",
    "PIL": "Pillow",
    "yaml": "PyYAML",
    "jose": "python-jose",
    "wtforms": "WTForms",
    "email_validator": "email-validator",
    "bcrypt": "bcrypt",
    "passlib": "passlib",
    "celery": "celery",
    "redis": "redis",
    "pymongo": "pymongo",
    "mongoengine": "mongoengine",
    "openai": "openai",
    "anthropic": "anthropic",
    "httpx": "httpx",
    "aiohttp": "aiohttp",
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "pytest": "pytest",
}


FLASK_LAUNCHER = """# Автоматически созданный лаунчер песочницы LogicProof
import os
import sys

sys.path.insert(0, {module_dir!r})
import importlib

target_module = importlib.import_module({module!r})

app = getattr(target_module, {attr!r}, None)
if app is None and hasattr(target_module, "create_app"):
    app = target_module.create_app()

if app is None:
    raise SystemExit("Не найден объект приложения Flask")

app.run(
    host="127.0.0.1",
    port=int(os.environ["SANDBOX_PORT"]),
    debug=False,
    use_reloader=False,
    threaded=True,
)
"""


# ============================================================
# Результат
# ============================================================

@dataclass
class SandboxOutcome:
    status: str = "skipped"          # ok | failed | skipped
    framework: str = ""
    message: str = ""
    base_url: str = ""
    log_tail: str = ""
    attacks: dict = field(default_factory=dict)
    duration_sec: float = 0.0
    server: dict = field(default_factory=dict)
    chains: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "framework": self.framework,
            "message": self.message,
            "base_url": self.base_url,
            "log_tail": self.log_tail,
            "attacks": self.attacks,
            "duration_sec": round(self.duration_sec, 1),
            "server": self.server,
            "chains": self.chains,
        }


# ============================================================
# Определение фреймворка
# ============================================================

def _iter_py_files(root: Path, limit: int = 400):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            path = Path(dirpath) / name
            try:
                if path.stat().st_size > 512 * 1024:
                    continue
            except OSError:
                continue
            yield path
            count += 1
            if count >= limit:
                return


def detect_framework(project_root: Path) -> dict | None:
    root = Path(project_root)

    # --- Django ---
    candidates = [root / "manage.py"] + [p / "manage.py" for p in root.iterdir() if p.is_dir()][:10] if root.exists() else []
    for manage in candidates:
        if manage.is_file():
            return {"kind": "django", "manage": str(manage), "project_dir": str(manage.parent)}

    # --- Flask ---
    preferred = {"app.py", "wsgi.py", "main.py", "run.py", "server.py", "application.py"}
    found: list[tuple[int, Path, str]] = []
    for py_file in _iter_py_files(root):
        try:
            text = py_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "Flask(" not in text:
            continue
        match = re.search(r"(\w+)\s*=\s*Flask\(", text)
        attr = match.group(1) if match else "app"
        score = 0 if py_file.name in preferred else (1 if py_file.parent == root else 2)
        found.append((score, py_file, attr))

    if found:
        found.sort(key=lambda item: (item[0], len(str(item[1]))))
        _, py_file, attr = found[0]
        return {
            "kind": "flask",
            "module": py_file.stem,
            "module_dir": str(py_file.parent),
            "attr": attr,
            "file": str(py_file),
        }

    # --- Express ---
    for pkg in [root / "package.json"] + [p / "package.json" for p in root.iterdir() if p.is_dir()][:10] if root.exists() else []:
        if not pkg.is_file():
            continue
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        if "express" not in deps:
            continue
        base = pkg.parent
        main = data.get("main") or "server.js"
        entry = base / main
        if not entry.is_file():
            for name in ("server.js", "app.js", "index.js", "src/server.js", "src/app.js", "bin/www"):
                if (base / name).is_file():
                    entry = base / name
                    break
        return {
            "kind": "express",
            "entry": str(entry),
            "project_dir": str(base),
            "deps_count": len(deps),
        }

    return None


# ============================================================
# Подготовка окружения
# ============================================================

def _pip_install(python: Path, args: list[str], cwd: Path, log, timeout: int | None = None) -> bool:
    cmd = [str(python), "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
           "--quiet", "--timeout", "20", "--retries", "1", *args]
    log.write(f"\n$ {' '.join(cmd)}\n")
    try:
        completed = subprocess.run(
            cmd, cwd=str(cwd), capture_output=True, text=True,
            timeout=timeout or INSTALL_TIMEOUT, errors="replace"
        )
        log.write((completed.stdout or "")[-2000:])
        log.write((completed.stderr or "")[-2000:])
        return completed.returncode == 0
    except subprocess.TimeoutExpired:
        log.write("\n[!] Установка зависимостей превысила лимит времени\n")
        return False
    except Exception as exc:  # noqa: BLE001
        log.write(f"\n[!] Ошибка установки: {exc}\n")
        return False


def _write_pyvenv_cfg(venv_dir: Path) -> bool:
    """Восстанавливает pyvenv.cfg у кэшированного окружения, если файл потерян."""
    try:
        base = Path(sys.base_prefix)
        executable = base / ("python.exe" if os.name == "nt" else "bin/python")
        content = (
            f"home = {base}\n"
            "include-system-site-packages = false\n"
            f"version = {platform.python_version()}\n"
            f"executable = {executable}\n"
            f"command = {executable} -m venv {venv_dir}\n"
        )
        (venv_dir / "pyvenv.cfg").write_text(content, encoding="utf-8")
        return True
    except OSError:
        return False


def _venv_works(python: Path) -> bool:
    """Проверяет, что интерпретатор кэшированного окружения действительно запускается."""
    try:
        probe = subprocess.run(
            [str(python), "-c", "import sys; print(sys.prefix)"],
            capture_output=True, text=True, timeout=60, errors="replace",
        )
        return probe.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _local_module_names(root: Path) -> set[str]:
    """Имена модулей и пакетов, которые лежат в самом проекте."""
    names: set[str] = set()
    try:
        for entry in root.iterdir():
            if entry.is_dir() and not entry.name.startswith("."):
                names.add(entry.name)
            elif entry.is_file() and entry.suffix == ".py":
                names.add(entry.stem)
    except OSError:
        pass
    return names


def _discover_imports(root: Path) -> dict[str, str]:
    """Находит сторонние импорты проекта: {имя модуля: имя пакета для pip}."""
    local = _local_module_names(root)
    stdlib = getattr(sys, "stdlib_module_names", set())
    found: dict[str, str] = {}
    for file_path in _iter_py_files(root, limit=300):
        try:
            tree = ast.parse(file_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, SyntaxError, ValueError):
            continue
        names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    names.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        for name in names:
            if not name or name in stdlib or name in local:
                continue
            if name in ("flask", "django"):
                continue
            found[name] = IMPORT_TO_PIP.get(name, name.replace("_", "-"))
    return found


def _env_satisfies(python: Path, modules) -> bool:
    """Проверяет, что все нужные модули реально импортируются в окружении."""
    names = sorted({name for name in modules if name})
    if not names:
        return True
    code = (
        "import importlib, sys\n"
        f"mods = {names!r}\n"
        "bad = []\n"
        "for name in mods:\n"
        "    try:\n"
        "        m = importlib.import_module(name)\n"
        "        if name == 'flask':\n"
        "            getattr(m, 'Flask')\n"
        "        elif name == 'django':\n"
        "            getattr(m, 'VERSION')\n"
        "        else:\n"
        "            assert getattr(m, '__file__', None)\n"
        "    except Exception:\n"
        "        bad.append(name)\n"
        "sys.exit(0 if not bad else 1)\n"
    )
    try:
        probe = subprocess.run(
            [str(python), "-c", code], capture_output=True, text=True, timeout=60, errors="replace",
        )
        return probe.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def _ensure_python_env(framework: dict, project_dir: Path, log) -> Path | None:
    requirements = project_dir / "requirements.txt"
    req_bytes = b""
    if requirements.is_file():
        try:
            req_bytes = requirements.read_bytes()
        except OSError:
            req_bytes = b""

    deps = _discover_imports(project_dir)
    module = "flask" if framework["kind"] == "flask" else "django"
    modules = [module, *deps.keys()]

    dep_key = "|".join(f"{name}={pip_name}" for name, pip_name in sorted(deps.items()))
    key_src = (framework["kind"] + "|" + hashlib.sha1(req_bytes).hexdigest() + "|" + dep_key).encode("utf-8")
    key = hashlib.sha1(key_src).hexdigest()[:16]
    venv_dir = CACHE_ROOT / f"py-{key}"
    python = venv_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

    if deps:
        log.write("\n[песочница] сторонние зависимости проекта: " + ", ".join(sorted(deps.values())) + "\n")

    fallback = Path(sys.executable) if _env_satisfies(Path(sys.executable), modules) else None

    install_args: list[str] = []
    if requirements.is_file() and req_bytes.strip():
        install_args += ["-r", str(requirements)]
    install_args += [module] + sorted({pip_name for pip_name in deps.values()})

    if python.exists():
        if not (venv_dir / "pyvenv.cfg").is_file():
            log.write(f"\n[песочница] в кэше {venv_dir.name} нет pyvenv.cfg — восстанавливаю настройки окружения\n")
            _write_pyvenv_cfg(venv_dir)
        if _env_satisfies(python, modules):
            return python
        log.write(f"[песочница] окружение {venv_dir.name} не содержит всех зависимостей проекта\n")
        if fallback is not None:
            log.write(
                "[песочница] запускаю проверяемое приложение интерпретатором приложения "
                f"({fallback}) — в нём все нужные модули уже есть\n"
            )
            return fallback
        log.write("[песочница] доустанавливаю зависимости в кэш\n")
        _pip_install(python, install_args, project_dir, log, timeout=90)
        if _env_satisfies(python, modules):
            return python
        log.write(f"[!] кэш {venv_dir.name} нерабочий — пересоздаю окружение\n")
        shutil.rmtree(venv_dir, ignore_errors=True)

    if fallback is not None:
        log.write(
            "\n[песочница] кэшированного окружения нет, но интерпретатору приложения хватает зависимостей — "
            f"использую его ({fallback})\n"
        )
        return fallback

    log.write(f"\n[песочница] создаю окружение {venv_dir}\n")
    try:
        CACHE_ROOT.mkdir(parents=True, exist_ok=True)
        completed = subprocess.run(
            [sys.executable, "-m", "venv", str(venv_dir)],
            capture_output=True, text=True, timeout=180, errors="replace",
        )
        if completed.returncode != 0:
            log.write(f"[!] venv: {(completed.stderr or completed.stdout or '')[-500:]}\n")
    except Exception as exc:  # noqa: BLE001
        log.write(f"[!] Не удалось создать venv: {exc}\n")
        return None

    if not (venv_dir / "pyvenv.cfg").is_file():
        _write_pyvenv_cfg(venv_dir)

    if not python.exists() or not _venv_works(python):
        log.write("[!] venv создан, но интерпретатор не запускается\n")
        return None

    log.write("[песочница] устанавливаю зависимости: " + " ".join(install_args) + "\n")
    _pip_install(python, install_args, project_dir, log)

    if _env_satisfies(python, modules):
        return python

    missing = [name for name in modules if not _env_satisfies(python, [name])]
    log.write("[!] не удалось установить пакеты: " + (", ".join(missing) or "зависимости") + "\n")
    return None


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# ============================================================
# Запуск и остановка процесса
# ============================================================

def _launch(framework: dict, project_dir: Path, workdir: Path, port: int, python: Path | None, log):
    env = os.environ.copy()
    env.update({
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "SANDBOX_PORT": str(port),
        "PORT": str(port),
        "FLASK_DEBUG": "0",
        "FLASK_ENV": "production",
        "PYTHONPATH": str(project_dir),
    })

    if framework["kind"] == "flask":
        if python is None:
            raise RuntimeError("Нет Python-окружения для Flask-приложения")
        launcher = workdir / "_sandbox_launcher.py"
        launcher.write_text(
            FLASK_LAUNCHER.format(
                module_dir=framework["module_dir"],
                module=framework["module"],
                attr=framework["attr"],
            ),
            encoding="utf-8",
        )
        cmd = [str(python), str(launcher)]
        cwd = project_dir
    elif framework["kind"] == "django":
        if python is None:
            raise RuntimeError("Нет Python-окружения для Django-приложения")
        manage = Path(framework["manage"])
        try:
            subprocess.run(
                [str(python), str(manage), "migrate", "--noinput"],
                cwd=str(manage.parent), capture_output=True, text=True, timeout=120, errors="replace",
            )
        except Exception:  # noqa: BLE001
            pass
        cmd = [str(python), str(manage), "runserver", f"127.0.0.1:{port}", "--noreload"]
        cwd = manage.parent
    elif framework["kind"] == "express":
        base = Path(framework["project_dir"])
        if not (base / "node_modules").is_dir():
            log.write("\n$ npm install\n")
            try:
                subprocess.run(
                    ["npm", "install", "--no-audit", "--no-fund"],
                    cwd=str(base), capture_output=True, text=True, timeout=INSTALL_TIMEOUT, errors="replace",
                )
            except Exception as exc:  # noqa: BLE001
                log.write(f"[!] npm install не удался: {exc}\n")
        cmd = ["node", framework["entry"]]
        cwd = base
    else:
        raise RuntimeError(f"Неизвестный фреймворк: {framework['kind']}")

    log.write(f"\n[песочница] команда: {' '.join(cmd)}\n")
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP
    process = subprocess.Popen(
        cmd, cwd=str(cwd), env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=flags,
    )
    return process


def _stop(process) -> None:
    if process is None:
        return
    try:
        if process.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(process.pid)], capture_output=True, timeout=20)
            else:
                process.kill()
    except Exception:  # noqa: BLE001
        pass
    finally:
        try:
            process.wait(timeout=10)
        except Exception:  # noqa: BLE001
            pass


def _tail(path: Path, lines: int = 25) -> str:
    try:
        content = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(content[-lines:])
    except OSError:
        return ""


# ============================================================
# Публичная функция
# ============================================================

def run_sandbox(
    project_root: str | Path,
    scenarios: list,
    budget_sec: int = TOTAL_BUDGET,
    model: dict | None = None,
) -> dict:
    """Поднимает проект, прогоняет одиночные атаки и цепочки."""
    started_at = time.time()
    try:
        outcome = _execute_sandbox(project_root, scenarios, model)
    finally:
        pass
    outcome["duration_sec"] = round(time.time() - started_at, 1)
    return outcome


def _execute_sandbox(project_root: str | Path, scenarios: list, model: dict | None = None) -> dict:
    root = Path(project_root)
    outcome = SandboxOutcome(status="skipped")

    if not scenarios:
        outcome.message = "Логических аномалий не найдено — атаковать нечего."
        return outcome.to_dict()

    framework = detect_framework(root)
    if not framework:
        outcome.status = "skipped"
        outcome.message = (
            "Не удалось определить фреймворк приложения (Flask, Django или Express). "
            "Динамическая проверка пропущена, остались результаты статического анализа."
        )
        return outcome.to_dict()

    outcome.framework = framework["kind"]

    # Тяжёлые Node-проекты не поднимаем: npm install может качать сотни мегабайт
    if framework["kind"] == "express" and framework.get("deps_count", 0) > 30:
        outcome.status = "skipped"
        outcome.message = (
            f"В проекте {framework['deps_count']} npm-зависимостей — автозапуск в песочнице пропущен, "
            "чтобы не скачивать сотни мегабайт. Статический анализ выполнен полностью; "
            "для динамической проверки запустите приложение вручную."
        )
        return outcome.to_dict()

    workdir = Path(tempfile.mkdtemp(prefix="logicproof_sandbox_"))
    log_path = workdir / "sandbox.log"
    process = None

    try:
        log = open(log_path, "w", encoding="utf-8", errors="replace")
        try:
            project_dir = Path(framework.get("project_dir") or framework.get("module_dir") or root)
            python = None
            if framework["kind"] in {"flask", "django"}:
                python = _ensure_python_env(framework, project_dir, log)
                if python is None:
                    log.flush()
                    outcome.status = "failed"
                    tail = _tail(log_path, lines=80)
                    missing_line = re.search(r"не удалось установить пакеты: (.+)", tail)
                    missing_text = f" ({missing_line.group(1).strip()})" if missing_line else ""
                    outcome.message = (
                        f"Не удалось подготовить зависимости приложения{missing_text}. "
                        "Проверьте requirements.txt и доступ в интернет: песочница устанавливает пакеты "
                        "в кэшированное окружение. Статический анализ и карта доступа уже выполнены — "
                        "для этого скана можно отключить песочницу. Подробности в логе ниже."
                    )
                    outcome.log_tail = tail
                    return outcome.to_dict()

            port = _pick_free_port()
            base_url = f"http://127.0.0.1:{port}"
            process = _launch(framework, project_dir, workdir, port, python, log)
            log.flush()

            deadline = time.time() + START_TIMEOUT
            ready = False
            while time.time() < deadline:
                if process.poll() is not None:
                    break
                info = check_server(base_url)
                if info.get("reachable"):
                    ready = True
                    outcome.server = info
                    break
                time.sleep(1.0)

            if not ready:
                outcome.status = "failed"
                exit_code = process.poll()
                log.flush()
                outcome.log_tail = _tail(log_path, lines=30)
                missing = re.search(r"No module named .([A-Za-z_][A-Za-z0-9_]*)", outcome.log_tail)
                if missing:
                    mod = missing.group(1)
                    pip_name = IMPORT_TO_PIP.get(mod, mod.replace("_", "-"))
                    outcome.message = (
                        f"Приложению не хватает зависимости {mod} (pip-пакет {pip_name}). "
                        "Добавьте её в requirements.txt (или установите вручную) и пересканируйте; "
                        "либо отключите песочницу для этого скана — статический анализ уже выполнен."
                    )
                else:
                    outcome.message = (
                        "Приложение не запустилось за отведённое время "
                        f"({'процесс завершился с кодом ' + str(exit_code) if exit_code is not None else 'нет ответа на HTTP'})."
                    )
                return outcome.to_dict()

            outcome.base_url = base_url

            # Цепочки идут ПЕРВЫМИ: одиночные пробы (DELETE/PUT) меняют данные
            # и могут испортить исходное состояние для многошаговых сценариев.
            chain_report = {}
            if model:
                try:
                    chain_report = run_chains(base_url, model)
                except Exception as exc:  # noqa: BLE001
                    chain_report = {"chains": [], "counts": {}, "error": f"{type(exc).__name__}: {exc}"}
            outcome.chains = chain_report

            attacks = run_attacks(base_url, scenarios)
            outcome.attacks = attacks

            outcome.status = "ok"
            counts = attacks.get("counts", {})
            chain_counts = chain_report.get("counts", {})
            outcome.message = (
                f"Приложение запущено ({framework['kind']}). "
                f"Проверок: подтверждено {counts.get('confirmed', 0)}, "
                f"опровергнуто {counts.get('refuted', 0)}, "
                f"не проверено {counts.get('not_tested', 0)}. "
                f"Цепочки: пройдено {chain_counts.get('passed', 0)}, "
                f"заблокировано {chain_counts.get('blocked', 0)}."
            )
            log.flush()
            outcome.log_tail = _tail(log_path, lines=12)
        finally:
            log.close()
    except Exception as exc:  # noqa: BLE001
        outcome.status = "failed"
        outcome.message = f"Песочница не смогла выполнить проверку: {type(exc).__name__}: {exc}"
        outcome.log_tail = _tail(log_path)
    finally:
        _stop(process)
        shutil.rmtree(workdir, ignore_errors=True)

    return outcome.to_dict()
