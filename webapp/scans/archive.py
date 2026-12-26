from pathlib import Path
import os
import zipfile
from fastapi import HTTPException

from dependency_scanner import collect_dependency_vulnerabilities
from logic.analyzer import analyze_logic_full
from logic.sandbox_runner import run_sandbox
from security_scanner import scan_project_security_configuration
from source_scanner import scan_source_tree
from webapp.config import (
    MAX_ARCHIVE_MEMBERS,
    MAX_ARCHIVE_SIZE_BYTES,
    MAX_UNPACKED_SIZE_BYTES,
    SANDBOX_ENABLED,
    SANDBOX_TIME_BUDGET,
)
from webapp.scans.html import collect_html_vulnerabilities
from webapp.scans.storage import normalize_vulnerability
from webapp.state import scanner


CODE_EXTENSIONS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx",
    ".html", ".htm", ".vue", ".svelte",
    ".json", ".yml", ".yaml", ".env", ".conf", ".ini",
    ".java", ".rb", ".php", ".go", ".cs", ".sql", ".conf",
}
IGNORED_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}


def count_code_files(project_root: Path) -> int:
    """Считает файлы, которые вообще имеют смысл анализировать."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(project_root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for name in filenames:
            suffix = Path(name).suffix.lower()
            if suffix in CODE_EXTENSIONS or name in {"Dockerfile", ".env", "requirements.txt"}:
                total += 1
    return total


def is_within_directory(base_path: Path, target_path: Path) -> bool:
    try:
        target_path.resolve().relative_to(base_path.resolve())
        return True
    except ValueError:
        return False


def _is_ignored_member(name: str) -> bool:
    """Служебные каталоги, которые не нужны для анализа и раздувают распаковку."""
    parts = name.replace("\\", "/").split("/")
    return any(part in {"node_modules", ".git", "__pycache__", "dist", "build", ".next"} for part in parts)


def safe_extract_zip(archive_path: Path, extract_to: Path) -> None:
    with zipfile.ZipFile(archive_path) as zf:
        members = [m for m in zf.infolist() if not _is_ignored_member(m.filename) and not m.filename.endswith("/")]
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise HTTPException(
                400,
                f"В архиве слишком много файлов: {len(members):,} при лимите {MAX_ARCHIVE_MEMBERS:,}. "
                "Обычно так бывает у собранных релизов с node_modules — загрузите архив с исходным кодом."
                .replace(",", " "),
            )

        total_size = 0
        for member in members:
            total_size += member.file_size
            if total_size > MAX_UNPACKED_SIZE_BYTES:
                raise HTTPException(
                    400,
                    f"Распакованный архив больше {MAX_UNPACKED_SIZE_BYTES // (1024 * 1024)} МБ "
                    f"(только файлы кода и ресурсов, без node_modules). "
                    "Загрузите архив с исходниками проекта.",
                )
            destination = extract_to / member.filename
            if not is_within_directory(extract_to, destination):
                raise HTTPException(400, "Архив содержит опасные пути")

        for member in members:
            zf.extract(member, extract_to)


def _apply_sandbox_results(findings: list[dict], sandbox_report: dict) -> None:
    """Переносит результаты реальных атак в находки (по маршруту и методу)."""
    attacks = (sandbox_report or {}).get("attacks") or {}
    probes = attacks.get("probes") or []
    if not probes:
        return

    by_key = {(probe.get("method"), probe.get("path")): probe for probe in probes}

    for finding in findings:
        scenario = finding.get("scenario") or {}
        probe = by_key.get((scenario.get("method"), scenario.get("path")))
        if not probe:
            continue

        verification = finding.get("verification") or {}
        verification["status"] = probe.get("verdict", "not_tested")
        verification["reason"] = probe.get("reason", verification.get("reason", ""))
        verification["evidence"] = probe.get("evidence", {})
        verification["sandbox"] = True
        finding["verification"] = verification


def scan_extracted_project(
    project_root: Path,
    max_depth: int | None = None,
    enabled_rules: set[str] | None = None,
    sandbox_enabled: bool | None = None,
    use_ai: bool = True,
    progress=None,
) -> tuple[list[dict], dict, dict]:
    """
    Полный разбор ZIP-проекта.

    Возвращает (список уязвимостей, отчёт песочницы, анализ логики).
    """
    def tick(percent, stage):
        if progress:
            try:
                progress(percent, stage)
            except Exception:
                pass

    vulnerabilities: list[dict] = []

    # 1. Статический анализ исходников + конфигов
    tick(15, "Статический анализ исходного кода")
    source_findings = scan_source_tree(str(project_root), max_depth=max_depth, enabled_rules=enabled_rules)
    config_findings = scan_project_security_configuration(str(project_root), max_depth=max_depth, enabled_rules=enabled_rules)
    for idx, vuln in enumerate(source_findings + config_findings, start=1):
        vulnerabilities.append(normalize_vulnerability(vuln, "SOURCE", idx))

    # 2. Анализ зависимостей через OSV
    tick(30, "Проверка зависимостей")
    dependency_findings = collect_dependency_vulnerabilities(str(project_root), scanner, max_depth=max_depth, enabled_rules=enabled_rules)
    for idx, vuln in enumerate(dependency_findings, start=1):
        vulnerabilities.append(normalize_vulnerability(vuln, "DEP", idx))

    # 3. Анализ HTML-файлов
    tick(42, "Анализ HTML-страниц")
    for html_file in project_root.rglob("*.html"):
        try:
            html_code = html_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            try:
                html_code = html_file.read_text(encoding="cp1251")
            except Exception:
                continue
        except OSError:
            continue

        for idx, vuln in enumerate(collect_html_vulnerabilities(html_code, enabled_rules), start=1):
            normalized = normalize_vulnerability(vuln, "HTML", idx)
            normalized["description"] = f"{normalized.get('description', '')} Файл: {html_file.as_posix()}"
            vulnerabilities.append(normalized)

    # 4. Бизнес-логика: статика + (опционально) реальные атаки в песочнице
    analysis: dict = {}
    code_files = count_code_files(project_root)
    sandbox_report: dict = {
        "status": "skipped",
        "message": (
            "В архиве нет исходного кода — запускать в песочнице нечего."
            if code_files == 0
            else "Песочница отключена для этого запуска."
        ),
        "code_files": code_files,
    }

    tick(52, "Анализ бизнес-логики и построение графа")
    try:
        logic_result = analyze_logic_full(
            project_root=str(project_root),
            max_depth=max_depth,
            enabled_rules=enabled_rules,
            use_llm=use_ai,
        )
        logic_findings = logic_result.get("findings", [])
        scenarios = logic_result.get("scenarios", [])
        analysis = {
            "model": logic_result.get("model") or {},
            "graph": logic_result.get("graph") or {},
        }
    except Exception as exc:  # noqa: BLE001
        print(f"[LOGIC] ошибка статического анализа: {exc}")
        logic_findings, scenarios = [], []

    if sandbox_enabled is None:
        sandbox_enabled = SANDBOX_ENABLED

    if sandbox_enabled and scenarios:
        tick(75, "Проверка гипотез в песочнице")
        try:
            sandbox_report = run_sandbox(
                str(project_root),
                scenarios,
                budget_sec=SANDBOX_TIME_BUDGET,
                model=analysis.get("model"),
            )
            _apply_sandbox_results(logic_findings, sandbox_report)
        except Exception as exc:  # noqa: BLE001
            sandbox_report = {
                "status": "failed",
                "message": f"Песочница завершилась ошибкой: {type(exc).__name__}: {exc}",
            }
    elif scenarios:
        sandbox_report = {"status": "skipped", "message": "Динамическая проверка отключена."}

    tick(88, "Сбор находок")
    for idx, vuln in enumerate(logic_findings, start=1):
        vulnerabilities.append(normalize_vulnerability(vuln, "LOGIC", idx))

    _relativize_paths(vulnerabilities, project_root)

    return vulnerabilities, sandbox_report, analysis


def _relativize_paths(vulnerabilities: list[dict], project_root: Path) -> None:
    """Убирает временный путь распаковки из описаний находок."""
    base = project_root.name or "проект"
    variants = {
        str(project_root),
        project_root.as_posix(),
        str(project_root).replace("\\", "/"),
        project_root.as_posix().replace("/", "\\"),
    }
    ordered = sorted((v for v in variants if v), key=len, reverse=True)
    for item in vulnerabilities:
        for key in ("description", "recommendation", "code_snippet"):
            value = item.get(key)
            if not isinstance(value, str):
                continue
            for prefix in ordered:
                value = value.replace(prefix, base)
            item[key] = value
