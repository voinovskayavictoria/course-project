"""
Эксперимент: сравнение статического анализа, песочницы и цепочек атак.

Запуск:
    python experiments/run_experiment.py

Результат: experiments/results.md (таблица для записки) и results.json.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from logic.analyzer import analyze_logic_full
from logic.sandbox_runner import run_sandbox

TARGETS = [
    ("vuln_shop (Flask, роли + сессии)", ROOT / "sandbox" / "vuln_shop"),
    ("flask_vuln (Flask, без авторизации)", ROOT / "sandbox" / "flask_vuln"),
]


def analyze_target(name: str, path: Path) -> dict:
    started = time.time()
    result = analyze_logic_full(str(path), use_llm=True)
    static_time = time.time() - started

    findings = result["findings"]
    model = result.get("model") or {}

    sandbox = run_sandbox(str(path), result["scenarios"], model=model)
    total_time = time.time() - started

    probes = (sandbox.get("attacks") or {}).get("probes") or []
    counts = (sandbox.get("attacks") or {}).get("counts") or {}

    # Переносим вердикты песочницы в находки (как это делает archive.py)
    by_key = {(p.get("method"), p.get("path")): p for p in probes}
    for finding in findings:
        scenario = finding.get("scenario") or {}
        probe = by_key.get((scenario.get("method"), scenario.get("path")))
        if probe:
            verification = finding.setdefault("verification", {})
            verification["status"] = probe.get("verdict", "not_tested")
            verification["reason"] = probe.get("reason", "")
    chains = (sandbox.get("chains") or {}).get("chains") or []
    chain_counts = (sandbox.get("chains") or {}).get("counts") or {}

    return {
        "name": name,
        "path": str(path),
        "endpoints": len(model.get("endpoints") or []),
        "routes": len(result.get("routes") or []),
        "static_findings": len(findings),
        "semantics_llm": sum(1 for e in (model.get("endpoints") or []) if "llm" in str(e.get("semantics_source", ""))),
        "sandbox_status": sandbox.get("status"),
        "confirmed": counts.get("confirmed", 0),
        "refuted": counts.get("refuted", 0),
        "not_tested": counts.get("not_tested", 0),
        "chains_total": len(chains),
        "chains_passed": chain_counts.get("passed", 0),
        "chains_blocked": chain_counts.get("blocked", 0),
        "chains_na": chain_counts.get("not_applicable", 0),
        "static_time_sec": round(static_time, 1),
        "total_time_sec": round(total_time, 1),
        "findings": [
            {
                "name": f.get("name"),
                "severity": f.get("severity"),
                "verdict": (f.get("verification") or {}).get("status"),
                "has_patch": bool(f.get("patch")),
                "file": (f.get("scenario") or {}).get("file"),
            }
            for f in findings
        ],
        "chains": [
            {"title": c.get("title"), "verdict": c.get("verdict"), "steps": len(c.get("steps") or [])}
            for c in chains
        ],
    }


def main() -> None:
    results = [analyze_target(name, path) for name, path in TARGETS]

    out_dir = ROOT / "experiments"
    (out_dir / "results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = []
    lines.append("# Результаты эксперимента\n")
    lines.append("Прогон: статический анализ (эвристика + LLM-разметка) → песочница → цепочки атак.\n")
    lines.append("| Мишень | Эндпоинтов | Статика: находок | Подтверждено | Опровергнуто | Не проверено | Цепочки пройдено / заблокировано | Время, с |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for r in results:
        lines.append(
            f"| {r['name']} | {r['endpoints']} | {r['static_findings']} | {r['confirmed']} | "
            f"{r['refuted']} | {r['not_tested']} | {r['chains_passed']} / {r['chains_blocked']} | {r['total_time_sec']} |"
        )

    lines.append("\n## Детализация\n")
    for r in results:
        lines.append(f"### {r['name']}\n")
        lines.append(f"- маршрутов извлечено: {r['routes']}, эндпоинтов в модели: {r['endpoints']}")
        lines.append(f"- размечено LLM: {r['semantics_llm']} из {r['endpoints']}")
        lines.append(f"- песочница: {r['sandbox_status']}, время статики {r['static_time_sec']} с")
        lines.append("\n**Находки и вердикты**\n")
        lines.append("| Находка | Severity | Вердикт | Патч |")
        lines.append("|---|---|---|---|")
        for f in r["findings"]:
            verdict = f["verdict"] or "—"
            lines.append(f"| {f['name']} | {f['severity']} | {verdict} | {'да' if f['has_patch'] else '—'} |")
        if r["chains"]:
            lines.append("\n**Цепочки**\n")
            lines.append("| Цепочка | Вердикт | Шагов |")
            lines.append("|---|---|---|")
            for c in r["chains"]:
                lines.append(f"| {c['title']} | {c['verdict']} | {c['steps']} |")
        lines.append("")

    (out_dir / "results.md").write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(line for line in lines[:14] if line.isascii() or True))
    print("Готово: experiments/results.md")


if __name__ == "__main__":
    main()
