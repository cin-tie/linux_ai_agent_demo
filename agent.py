#!/usr/bin/env python3
"""Минимальный демонстрационный ИИ-агент для диагностики Linux."""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import psutil
from dotenv import load_dotenv


def collect_system_info() -> dict[str, Any]:
    """Собирает только диагностические данные; состояние системы не изменяет."""
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    boot_time = psutil.boot_time()
    uptime_seconds = max(0, int(datetime.now().timestamp() - boot_time))

    failed_services: list[str] = []
    systemctl_path = shutil_which("systemctl")
    if systemctl_path:
        try:
            result = subprocess.run(
                [systemctl_path, "--failed", "--no-legend", "--no-pager"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if result.returncode == 0:
                failed_services = [
                    line.split()[0]
                    for line in result.stdout.splitlines()
                    if line.strip()
                ]
        except (subprocess.TimeoutExpired, OSError):
            failed_services = []

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "hostname": platform.node(),
        "os": platform.platform(),
        "kernel": platform.release(),
        "cpu_percent": psutil.cpu_percent(interval=0.7),
        "cpu_count": psutil.cpu_count(logical=True),
        "memory": {
            "total_bytes": memory.total,
            "available_bytes": memory.available,
            "used_percent": memory.percent,
        },
        "root_disk": {
            "total_bytes": disk.total,
            "free_bytes": disk.free,
            "used_percent": disk.percent,
        },
        "uptime_seconds": uptime_seconds,
        "failed_systemd_services": failed_services,
    }


def shutil_which(command: str) -> str | None:
    """Минимальная обёртка для поиска фиксированной системной утилиты."""
    from shutil import which

    return which(command)


def analyze_metrics(data: dict[str, Any]) -> list[dict[str, str]]:
    """Детерминированные предупреждения, не зависящие от ответа LLM."""
    findings: list[dict[str, str]] = []
    cpu = float(data.get("cpu_percent", 0))
    ram = float(data.get("memory", {}).get("used_percent", 0))
    disk = float(data.get("root_disk", {}).get("used_percent", 0))
    failed = data.get("failed_systemd_services", [])

    if cpu >= 85:
        findings.append(
            {
                "level": "warning",
                "metric": "CPU",
                "message": f"Высокая загрузка процессора: {cpu:.1f}%.",
                "recommendation": "Проверить процессы с наибольшим потреблением CPU.",
            }
        )
    if ram >= 90:
        findings.append(
            {
                "level": "critical",
                "metric": "RAM",
                "message": f"Высокое использование оперативной памяти: {ram:.1f}%.",
                "recommendation": "Проверить потребление памяти процессами и доступность swap.",
            }
        )
    if disk >= 90:
        findings.append(
            {
                "level": "critical",
                "metric": "DISK",
                "message": f"Корневой раздел заполнен на {disk:.1f}%.",
                "recommendation": "Проверить крупные каталоги и журналы; не удалять данные автоматически.",
            }
        )
    if failed:
        findings.append(
            {
                "level": "warning",
                "metric": "SYSTEMD",
                "message": f"Обнаружены службы в состоянии failed: {', '.join(failed[:10])}.",
                "recommendation": "Изучить журнал каждой службы перед принятием решения о перезапуске.",
            }
        )
    if not findings:
        findings.append(
            {
                "level": "info",
                "metric": "SYSTEM",
                "message": "По базовым пороговым правилам критических отклонений не обнаружено.",
                "recommendation": "Продолжить наблюдение; отсутствие предупреждений не гарантирует полного здоровья системы.",
            }
        )
    return findings


def request_cloudflare_analysis(
    data: dict[str, Any], findings: list[dict[str, str]]
) -> str:
    """Запрашивает текстовую интерпретацию фактов через Cloudflare Workers AI."""
    account_id = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
    api_token = os.getenv("CLOUDFLARE_API_TOKEN", "").strip()
    model = os.getenv("CLOUDFLARE_MODEL", "@cf/meta/llama-3.1-8b-instruct").strip()

    if not account_id or not api_token:
        raise RuntimeError(
            "Не заданы CLOUDFLARE_ACCOUNT_ID и/или CLOUDFLARE_API_TOKEN в файле .env."
        )

    prompt_data = {"system_facts": data, "rule_based_findings": findings}
    messages = [
        {
            "role": "system",
            "content": (
                "Ты — помощник по диагностике Linux. Анализируй только переданные факты. "
                "Не утверждай, что выполнял команды или проверял то, чего нет в данных. "
                "Не предлагай опасные команды, удаление файлов или изменение конфигурации. "
                "Не запрашивай секреты. Ответь по-русски: краткая оценка состояния, "
                "объяснение обнаруженных рисков, 2–4 безопасные рекомендации. "
                "Если данных недостаточно, явно укажи это."
            ),
        },
        {
            "role": "user",
            "content": "Проанализируй диагностические данные:\n"
            + json.dumps(prompt_data, ensure_ascii=False, indent=2),
        },
    ]
    url = f"https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/run/{model}"
    response = httpx.post(
        url,
        headers={
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
        },
        json={"messages": messages, "max_tokens": 700, "temperature": 0.2},
        timeout=45.0,
    )
    response.raise_for_status()
    payload = response.json()
    if not payload.get("success", True):
        raise RuntimeError(f"Cloudflare вернул ошибку: {payload.get('errors')}")
    result = payload.get("result") or {}
    answer = result.get("response") if isinstance(result, dict) else None
    if not answer:
        raise RuntimeError(f"Неожиданный формат ответа Cloudflare: {payload}")
    return str(answer).strip()


def render_markdown(
    data: dict[str, Any],
    findings: list[dict[str, str]],
    llm_answer: str | None,
    llm_error: str | None,
) -> str:
    mem = data["memory"]
    disk = data["root_disk"]
    lines = [
        "# Диагностический отчёт Linux",
        "",
        f"- Дата: {data['collected_at']}",
        f"- Узел: `{data['hostname']}`",
        f"- ОС: {data['os']}",
        f"- Ядро: `{data['kernel']}`",
        "",
        "## Системные показатели",
        "",
        f"- CPU: **{data['cpu_percent']:.1f}%** ({data['cpu_count']} логических ядер)",
        f"- RAM: **{mem['used_percent']:.1f}%** использовано",
        f"- Корневой раздел: **{disk['used_percent']:.1f}%** использовано",
        f"- Время работы: {data['uptime_seconds']} секунд",
        f"- Неисправные systemd-службы: {', '.join(data['failed_systemd_services']) or 'не обнаружены / недоступны'}",
        "",
        "## Результат правил диагностики",
        "",
    ]
    for item in findings:
        lines.append(
            f"- **{item['level'].upper()} — {item['metric']}:** {item['message']} {item['recommendation']}"
        )
    lines += ["", "## Анализ языковой модели", ""]
    if llm_answer:
        lines.append(llm_answer)
    elif llm_error:
        lines.append(f"Запрос к LLM не выполнен: {llm_error}")
    else:
        lines.append("LLM-анализ не запрашивался (локальный режим).")
    lines += [
        "",
        "---",
        "Отчёт сформирован демонстрационным прототипом. Рекомендации не выполняются автоматически.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(
        description="Демонстрационный ИИ-агент диагностики Linux"
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="не обращаться к Cloudflare AI, выполнить только локальную диагностику",
    )
    parser.add_argument(
        "--output-dir",
        default="reports",
        help="каталог для сохранения отчётов (по умолчанию: reports)",
    )
    args = parser.parse_args()

    print("\n=== LINUX DIAGNOSTIC AGENT ===")
    print("[1/3] Сбор системных показателей...")
    data = collect_system_info()
    findings = analyze_metrics(data)

    print("[2/3] Анализ пороговыми правилами...")
    for item in findings:
        print(f"  [{item['level'].upper()}] {item['message']}")

    llm_answer = None
    llm_error = None
    if args.local_only:
        print("[3/3] Режим --local-only: обращение к LLM пропущено.")
    else:
        print("[3/3] Запрос анализа в Cloudflare Workers AI...")
        try:
            llm_answer = request_cloudflare_analysis(data, findings)
            print("\n--- АНАЛИЗ LLM ---\n")
            print(llm_answer)
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            llm_error = str(exc)
            print(f"\n[!] LLM недоступна: {llm_error}")
            print("Локальная диагностика завершена; отчёт всё равно будет сохранён.")

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"diagnostic_{stamp}.json"
    md_path = output_dir / f"diagnostic_{stamp}.md"
    report = {
        "system": data,
        "rule_based_findings": findings,
        "llm_analysis": llm_answer,
        "llm_error": llm_error,
    }
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    md_path.write_text(
        render_markdown(data, findings, llm_answer, llm_error), encoding="utf-8"
    )
    print(f"\nОтчёты сохранены:\n  JSON: {json_path}\n  Markdown: {md_path}")
    print("\nДиагностика завершена. Изменяющие операции не выполнялись.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
