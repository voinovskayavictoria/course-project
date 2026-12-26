"""Фоновые задания сканирования: прогресс в процентах и результат по job_id."""
import threading
import uuid

JOBS: dict[str, dict] = {}


def start_job(worker) -> str:
    """worker(progress) — функция, возвращающая scan_id."""
    job_id = uuid.uuid4().hex
    JOBS[job_id] = {
        "id": job_id,
        "percent": 0,
        "stage": "Подготовка",
        "done": False,
        "error": None,
        "scan_id": None,
    }

    def progress(percent: int, stage: str | None = None) -> None:
        job = JOBS.get(job_id)
        if not job:
            return
        job["percent"] = max(0, min(100, int(percent)))
        if stage:
            job["stage"] = stage

    def run() -> None:
        try:
            scan_id = worker(progress)
            JOBS[job_id]["scan_id"] = scan_id
            JOBS[job_id]["percent"] = 100
            JOBS[job_id]["stage"] = "Готово"
        except Exception as exc:  # noqa: BLE001
            JOBS[job_id]["error"] = str(exc)
        finally:
            JOBS[job_id]["done"] = True

    threading.Thread(target=run, daemon=True).start()
    return job_id
