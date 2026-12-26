import asyncio
import json
import shutil
import tempfile
import traceback
import zipfile
import datetime
from pathlib import Path

import httpx
from fastapi import APIRouter, Request, HTTPException, UploadFile, File, Form
from fastapi.responses import JSONResponse, StreamingResponse

from models import Scan, SessionLocal, User
from security_scanner import analyze_response_security_headers
from webapp.auth import current_user_id
from webapp.config import MAX_ARCHIVE_SIZE_BYTES
from webapp.scans.archive import safe_extract_zip, scan_extracted_project
from webapp.scans.html import collect_html_vulnerabilities, fetch_limited_html, normalize_target_url, validate_html_size
from webapp.scans.jobs import JOBS, start_job
from webapp.scans.options import parse_analysis_options
from webapp.scans.source import scan_source_project
from webapp.scans.storage import apply_rule_filter, create_scan, enrich_and_save, format_scan_target, normalize_vulnerability
from webapp.session import session_id_from_request

router = APIRouter()


def _scan_flags(data: dict | None) -> dict:
    """Флаги запуска: использовать локальную ИИ-модель и запускать ли песочницу."""
    options = {}
    if isinstance(data, dict):
        options = data.get("options") or {}
        if not isinstance(options, dict):
            options = {}
    return {
        "use_ai": bool(options.get("use_ai", True)),
        "sandbox": bool(options.get("sandbox", True)),
    }


@router.post("/api/scan/html")
async def scan_html(request: Request, data: dict):
    """Сканирование вставленного HTML/JS кода (в фоне, с прогрессом)."""
    try:
        html_code = data.get("html_code")
        if not html_code:
            raise HTTPException(400, "Нет html_code")
        validate_html_size(html_code)

        session_id = session_id_from_request(request)
        user_id = current_user_id(request)
        _, enabled_rules = parse_analysis_options(data)
        flags = _scan_flags(data)

        def worker(progress):
            progress(8, "Разбор HTML и JavaScript")
            vulnerabilities = collect_html_vulnerabilities(html_code, enabled_rules)
            progress(70, "Оформление находок")
            db = SessionLocal()
            try:
                scan = create_scan(db, format_scan_target("CODE", "HTML/JS"), session_id=session_id,
                                   user_id=user_id, html_code=html_code)
                scan_id = scan.id
                progress(88, "Формирование отчёта")
                enrich_and_save(db, scan_id, vulnerabilities, use_ai=flags["use_ai"])
            finally:
                db.close()
            return scan_id

        return {"job_id": start_job(worker)}
    except HTTPException:
        raise
    except Exception as e:
        print("Ошибка в scan_html:")
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.get("/api/jobs/{job_id}")
async def job_status(job_id: str):
    """Состояние фонового сканирования в процентах."""
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "Задание не найдено или уже удалено")
    return job


@router.post("/api/scan/source")
async def scan_source(request: Request, data: dict):
    """Сканирование локальной папки с исходным кодом."""
    try:
        project_path = data.get("project_path")
        if not project_path:
            raise HTTPException(400, "Не указан project_path")
        max_depth, enabled_rules = parse_analysis_options(data)
        flags = _scan_flags(data)

        root = Path(project_path)
        if not root.exists() or not root.is_dir():
            raise HTTPException(400, "project_path должен указывать на существующую папку")

        session_id = session_id_from_request(request)
        user_id = current_user_id(request)

        vulnerabilities = scan_source_project(root, max_depth=max_depth, enabled_rules=enabled_rules,
                                              use_ai=flags["use_ai"])

        db = SessionLocal()
        try:
            scan = create_scan(db, format_scan_target("CODE", f"Исходный код проекта: {root.as_posix()}"),
                               session_id=session_id, user_id=user_id)
            scan_id = scan.id
            enrich_and_save(db, scan_id, vulnerabilities, use_ai=flags["use_ai"])
            return {"scan_id": scan_id, "found": len(vulnerabilities)}
        finally:
            db.close()
    except HTTPException:
        raise
    except Exception as e:
        print("Ошибка в scan_source:")
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/api/scan/archive")
async def scan_archive(request: Request, archive: UploadFile = File(...),
                       analysis_options: str | None = Form(None)):
    """Сканирование ZIP-архива с проектом (в фоне, с прогрессом)."""
    temp_dir = Path(tempfile.mkdtemp(prefix="webscan_"))
    archive_path = temp_dir / (archive.filename or "project.zip")

    try:
        parsed_options = {}
        if analysis_options:
            try:
                parsed_options = json.loads(analysis_options)
            except Exception:
                raise HTTPException(400, "analysis_options должно быть валидным JSON")
        max_depth, enabled_rules = parse_analysis_options({"options": parsed_options})
        use_ai = bool(parsed_options.get("use_ai", True))
        use_sandbox = bool(parsed_options.get("sandbox", True))

        contents = await archive.read()
        if not contents:
            raise HTTPException(400, "Пустой архив")
        if len(contents) > MAX_ARCHIVE_SIZE_BYTES:
            raise HTTPException(
                400,
                f"Архив слишком большой: {len(contents) / (1024 * 1024):.0f} МБ "
                f"при лимите {MAX_ARCHIVE_SIZE_BYTES // (1024 * 1024)} МБ. "
                "Загрузите архив с исходным кодом, а не собранный релиз.",
            )
        archive_path.write_bytes(contents)
        if not zipfile.is_zipfile(archive_path):
            raise HTTPException(400, "Поддерживается только zip-архив")

        session_id = session_id_from_request(request)
        user_id = current_user_id(request)

        def worker(progress):
            try:
                progress(4, "Распаковка архива")
                extract_dir = temp_dir / "extracted"
                extract_dir.mkdir(parents=True, exist_ok=True)
                safe_extract_zip(archive_path, extract_dir)

                project_root = extract_dir
                entries = list(project_root.iterdir())
                if len(entries) == 1 and entries[0].is_dir():
                    project_root = entries[0]

                progress(12, "Статический анализ исходного кода")
                vulnerabilities, sandbox_report, analysis = scan_extracted_project(
                    project_root,
                    max_depth=max_depth,
                    enabled_rules=enabled_rules,
                    sandbox_enabled=use_sandbox,
                    use_ai=use_ai,
                    progress=progress,
                )

                progress(93, "Сохранение отчёта")
                db = SessionLocal()
                try:
                    scan = create_scan(db, format_scan_target("ZIP", archive.filename or "project.zip"),
                                       session_id=session_id, user_id=user_id)
                    scan_id = scan.id
                    if sandbox_report:
                        scan.sandbox_report = json.dumps(sandbox_report, ensure_ascii=False)
                    if analysis:
                        scan.analysis_json = json.dumps(analysis, ensure_ascii=False, default=str)
                    db.commit()
                    progress(96, "Формирование отчёта")
                    enrich_and_save(db, scan_id, vulnerabilities, use_ai=use_ai)
                finally:
                    db.close()
                return scan_id
            finally:
                shutil.rmtree(temp_dir, ignore_errors=True)

        return {"job_id": start_job(worker)}
    except HTTPException:
        shutil.rmtree(temp_dir, ignore_errors=True)
        raise
    except Exception as e:
        print("Ошибка в scan_archive:")
        traceback.print_exc()
        shutil.rmtree(temp_dir, ignore_errors=True)
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/api/scan")
async def scan_url(request: Request, data: dict):
    """Сканирование живого сайта по URL (в фоне, с прогрессом)."""
    try:
        target = data.get("target")
        if not target:
            raise HTTPException(400, "Не указан target")
        target = normalize_target_url(target)
        session_id = session_id_from_request(request)
        user_id = current_user_id(request)
        _, enabled_rules = parse_analysis_options(data)
        flags = _scan_flags(data)

        def worker(progress):
            progress(6, "Загрузка страницы")
            html_code, response_headers, response_url = asyncio.run(fetch_limited_html(target))
            progress(35, "Анализ HTML и JavaScript")
            vulnerabilities = collect_html_vulnerabilities(html_code, enabled_rules)
            progress(65, "Проверка HTTP-заголовков")
            security_findings = analyze_response_security_headers(response_headers, scheme=response_url.scheme)
            for idx, vuln in enumerate(security_findings, start=1):
                vuln.setdefault("rule", vuln.get("name"))
                vulnerabilities.append(normalize_vulnerability(vuln, "SEC", idx))
            vulnerabilities = apply_rule_filter(vulnerabilities, enabled_rules)

            progress(80, "Сохранение отчёта")
            db = SessionLocal()
            try:
                scan = create_scan(db, format_scan_target("WEB", target), session_id=session_id,
                                   user_id=user_id, html_code=html_code)
                scan_id = scan.id
                progress(92, "Формирование отчёта")
                enrich_and_save(db, scan_id, vulnerabilities, use_ai=flags["use_ai"])
            finally:
                db.close()
            return scan_id

        return {"job_id": start_job(worker)}
    except HTTPException:
        raise
    except Exception as e:
        print("Ошибка в scan_url:")
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.get("/api/scan/{scan_id}/view-code")
async def view_scan_code(request: Request, scan_id: str):
    """Просмотр сохраненного HTML-кода сканирования."""
    try:
        db = SessionLocal()
        try:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if not scan:
                raise HTTPException(404, "Скан не найден")

            user_id = current_user_id(request)
            if user_id:
                if scan.user_id != user_id:
                    raise HTTPException(403, "Доступ запрещен")
            else:
                if scan.user_id:
                    raise HTTPException(403, "Доступ запрещен")
                request_session_id = session_id_from_request(request)
                if scan.session_id and request_session_id and scan.session_id != request_session_id:
                    raise HTTPException(403, "Доступ запрещен")

            if not scan.html_code:
                raise HTTPException(404, "HTML-код для этого скана не сохранен")

            return {"html_code": scan.html_code}
        finally:
            db.close()
    except HTTPException:
        raise
    except Exception as e:
        print("Ошибка в view_scan_code:")
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"error": str(e)})


@router.post("/api/scans/export-batch")
async def export_batch_scans(request: Request):
    """Экспорт нескольких сканирований в один JSON-файл."""
    try:
        data = await request.json()
        scan_ids = data.get("scan_ids", [])
        if not scan_ids or not isinstance(scan_ids, list):
            raise HTTPException(400, "Требуется список scan_ids")

        user_id = current_user_id(request)
        session_id = session_id_from_request(request)

        from webapp.scans.storage import get_scan_bundle

        db = SessionLocal()
        try:
            exported_scans = []
            user_obj = None
            if user_id:
                user_obj = db.query(User).filter(User.id == user_id).first()

            for scan_id in scan_ids:
                payload = get_scan_bundle(db, scan_id, user_obj, session_id=session_id)
                if payload:
                    exported_scans.append({
                        "scan": {
                            "id": payload["scan"]["id"],
                            "target": payload["scan"]["target"],
                            "created_at": payload["scan"]["created_at"].isoformat() if payload["scan"]["created_at"] else None,
                            "critical_count": payload["scan"]["critical_count"],
                            "high_count": payload["scan"]["high_count"],
                            "medium_count": payload["scan"]["medium_count"],
                            "low_count": payload["scan"]["low_count"],
                        },
                        "vulnerabilities": payload["vulnerabilities"],
                    })

            export_data = {
                "export_date": datetime.datetime.utcnow().isoformat(),
                "total_scans": len(exported_scans),
                "scans": exported_scans,
            }

            content = json.dumps(export_data, ensure_ascii=False, indent=2, default=str)
            filename = f"scans-export-{datetime.datetime.utcnow().strftime('%Y%m%d-%H%M%S')}.json"

            return StreamingResponse(
                iter([content]),
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        finally:
            db.close()

    except HTTPException:
        raise
    except Exception as e:
        print("Ошибка в export_batch_scans:")
        traceback.print_exc()
        return JSONResponse(status_code=500, content={"error": str(e)})
