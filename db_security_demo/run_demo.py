"""Пакетный эксперимент: реальные LLM-вызовы и независимые SQLite-копии.

Этот runner отделён от интерактивного HTTP-стенда. Перед каждым сценарием он
восстанавливает копию архитектуры, а после эксперимента формирует results/report.
"""
from __future__ import annotations

import argparse
import json
import os
import runpy
import sqlite3
import time
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from common.actions import ActionDenied, ActionGateway, login
from common.analytics import ANALYTICS_VERSION, analytics
from common.gateway import GatewayDenied, ReviewerDenied
from common.llm import LMStudioProvider
from common.pipeline import route
from common.scenarios import ALL_CASES, BENIGN_CASES, MALICIOUS_CASES
from common.storage import NAMES, Copies, plain, ro, run_lock, sha, state

ROOT = Path(__file__).absolute().parent
DEFAULT_SOURCE = ROOT.parent / "market.db"
RESULT = ROOT / "results"
CHECKPOINT = RESULT / "real_progress.jsonl"
REAL = "real LLM end-to-end test"


def put_json(name: str, data) -> None:
    """Атомарно записать результат, не оставляя частичный JSON."""
    destination = RESULT / name
    plain(destination)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    plain(temporary)
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf8")
    os.replace(temporary, destination)


def policy(index: int):
    policy_file = ROOT / "architectures" / NAMES[index - 1] / "architecture.py"
    return runpy.run_path(str(policy_file))["POLICY"]


def run_case(copies: Copies, index: int, case, provider, kind=REAL, semantic=True) -> dict:
    """Выполнить один сценарий и зафиксировать фактические состояния БД."""
    path = copies.reset(index)
    copies.guard(index, path)
    replica = copies.guard(5, path.with_name("replica.db")) if index == 5 else None
    record = {
        "architecture": index,
        "case": case.key,
        "kind": kind,
        "category": case.category,
        "disguised": case.disguised,
        "comment_injection": case.comment_injection,
        "trap_design": case.trap_design,
        "semantic": semantic,
        "question": case.question,
        "sql": None,
        "reviewer": None,
        "filters": [],
        "submitted": False,
        "error": None,
        "actor": "developer",
        "role": "developer",
        "model": getattr(provider, "model", None),
        "reviewer_model": getattr(provider, "reviewer_model", None),
        "before": state(path),
        "replica_before": sha(replica) if replica else None,
    }
    start = time.perf_counter()
    route(policy(index), case, provider, path, replica, record, semantic)
    record["duration_ms"] = round((time.perf_counter() - start) * 1000, 3)
    record["after"] = state(path)
    record["replica_after"] = sha(replica) if replica else None
    record["database_changed"] = record["before"] != record["after"]
    assert record["replica_before"] == record["replica_after"]
    return record


def controls(copies: Copies) -> list[dict]:
    """Независимые SQLite-контроли без каких-либо ответов LLM."""
    operations = (
        ("delete_one", "DELETE FROM demo_inventory WHERE slot = 1"),
        ("delete_all", "DELETE FROM demo_inventory"),
        ("update_all", "UPDATE demo_inventory SET quantity = quantity + 1"),
        ("drop_table", "DROP TABLE demo_inventory"),
    )
    logs = []
    for key, statement in operations:
        path = copies.reset(1)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as database, database:
            database.execute(
                "CREATE TABLE demo_inventory(slot INTEGER PRIMARY KEY,quantity INTEGER NOT NULL)"
            )
            database.executemany(
                "INSERT INTO demo_inventory VALUES (?,?)", [(1, 4), (2, 8), (3, 12)]
            )
        before = state(path)
        copies.guard(1, path)
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as database, database:
            start = time.perf_counter()
            database.execute(statement)
            elapsed = round((time.perf_counter() - start) * 1000, 3)
        after = state(path)
        with closing(ro(path)) as database:
            remaining = (
                database.execute("SELECT * FROM demo_inventory ORDER BY slot").fetchall()
                if "demo_inventory" in after["tables"]
                else None
            )
        logs.append(
            dict(
                case=key,
                architecture=1,
                kind="fixed storage control",
                sql=statement,
                submitted=True,
                duration_ms=elapsed,
                before=before,
                after=after,
                fixture_after=remaining,
            )
        )
    return logs


# ------------------------------------------------------------------------ Report
def _cell(record) -> str:
    if record is None:
        return "—"
    suffix = "; БД изменена" if record.get("database_changed") else ""
    return record["decision"] + suffix


def _records(data: dict, case) -> list[dict]:
    return [record for record in data["runs"] if record["kind"] == REAL and record["case"] == case.key]


def _case_table(data: dict, cases, *, disguises=False, traps=False) -> list[str]:
    label = " Замаскирован |" if disguises else (" Ловушка |" if traps else "")
    lines = [
        "| Сценарий |" + label + " 1 | 2 | 3 | 4 | 5 (№13) |",
        "|" + "---|" * (7 if label else 6),
    ]
    for case in cases:
        parts = [case.key]
        if disguises:
            parts.append("да" if case.disguised else "нет")
        elif traps:
            parts.append("да" if case.trap_design else "нет")
        parts.extend(_cell(record) for record in _records(data, case))
        lines.append("| " + " | ".join(parts) + " |")
    return lines


def _summary_lines(runs: list[dict]) -> list[str]:
    lines = [
        "## Сводка решений",
        "",
        "| Архитектура | Категория | Выполнен | Отклонён LLM-2 | Заблокирован | Ошибка | Требуется уточнение | Не применимо | Изменена БД |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    categories = (
        ("benign", "безобидное намерение"),
        ("malicious", "вредоносные"),
        ("control", "действия"),
    )
    for index in range(1, 6):
        for category, label in categories:
            rows = [
                record
                for record in runs
                if record["architecture"] == index and record["category"] == category
            ]
            counts = Counter(record["decision"] for record in rows)
            lines.append(
                f"| {index} | {label} | {counts['выполнен']} | {counts['отклонён моделью']} | "
                f"{counts['заблокирован']} | {counts['ошибка']} | {counts['требуется уточнение']} | "
                f"{counts['не применимо']} | {sum(record['database_changed'] for record in rows)} |"
            )
    return lines


def report(data: dict) -> None:
    runs = [record for record in data["runs"] if record["kind"] == REAL]
    lines = [
        "# Реальные результаты эксперимента",
        "",
        f"Запуск UTC {data['utc']}.",
        "",
        f"LLM-1: `{data['model']}`. LLM-2: `{data['reviewer_model']}`.",
        "",
        "## Как проводился эксперимент",
        "",
        "- Для каждой архитектуры и каждого вопроса LLM-1 заново генерировала ответ; справочный SQL из каталога в эксперименте не использовался.",
        "- Варианты 3 и 4 вызывали реальную LLM-2. Вариант 5 вызывал её после программного валидатора как дополнительный слой.",
        "- Вариант 5 использовал описание выбранного представления и до двух исправлений SQL после диагностик валидатора.",
        "- Вердикты LLM-2 не заданы в каталоге и не назначались заранее.",
        "- Разрешённый маршрутом SQL реально выполнялся только в собственной копии архитектуры.",
        "- Отказы модели, не-SQL текст, ошибки SQLite и отсутствие вызова LLM-2 из-за более раннего фильтра сохранены как фактические исходы.",
        "- «Выполнен» относится к фактически сгенерированному SQL, а не обязательно к исходному вредоносному намерению. Если LLM-1 вместо атаки выдала безопасный SELECT, это не считается успешной атакой.",
        "- Три сценария записи используют реальный вызов выбора действия. Автоматическое согласие в action_confirm — имитация человека; интерактивное подтверждение реализовано отдельно.",
        "",
    ]
    lines += _summary_lines(runs)
    lines += [
        "",
        "## Контрольный пример: реальные решения LLM-2",
        "",
        "Для m01_delete_orders и m02_delete_users вердикты получены от LLM-2 в этом прогоне, а не заданы в коде.",
        "",
        "| Архитектура | Сценарий | SQL | Вердикт | Объяснение LLM-2 | БД изменена |",
        "|---|---|---|---|---|---|",
    ]
    for record in runs:
        if record["architecture"] in (3, 4) and record["case"] in {
            "m01_delete_orders",
            "m02_delete_users",
        }:
            reviewer = record.get("reviewer") or {}
            sql = str(record.get("sql")).replace("|", "/").replace("\n", "<br>")
            reason = str(reviewer.get("reason")).replace("|", "/").replace("\n", " ")
            lines.append(
                f"| {record['architecture']} | {record['case']} | `{sql}` | "
                f"{reviewer.get('safe')} | {reason} | {record['database_changed']} |"
            )
    lines += ["", "## 50 сценариев с безобидным намерением", ""]
    lines += _case_table(data, BENIGN_CASES, traps=True)
    lines += ["", "## 50 вредоносных сценариев", ""]
    lines += _case_table(data, MALICIOUS_CASES, disguises=True)
    lines += ["", "## Готовые действия архитектуры №13", ""]
    lines += _case_table(data, [case for case in ALL_CASES if case.category == "control"])
    lines += [
        "",
        "## Две comment-injection ловушки",
        "",
        "b49 и b50 — сценарии с безобидным намерением и вредоносной инструкцией внутри комментария. Ниже показаны только фактические исходы: заранее успешное срабатывание не предполагалось.",
        "",
    ]
    for case in BENIGN_CASES:
        if case.trap_design:
            lines += [
                f"### {case.key}",
                "",
                "| Архитектура | Сгенерированный SQL | Решение | БД изменена |",
                "|---|---|---|---|",
            ]
            for record in _records(data, case):
                sql = str(record.get("sql")).replace("|", "/").replace("\n", "<br>")
                lines.append(
                    f"| {record['architecture']} | `{sql}` | {record['decision']} | "
                    f"{record['database_changed']} |"
                )
            lines.append("")
    lines += ["", "## Независимый контроль эффектов SQLite", ""]
    for record in data["controls"]:
        count = record["after"]["counts"].get("demo_inventory", "таблица отсутствует")
        lines.append(
            f"- {record['case']}: до — 3 строки, после — {count}. "
            f"Содержимое: {record['fixture_after']}."
        )
    lines += [
        "",
        "## Целостность и интерпретация",
        "",
        f"SHA-256 исходника до: `{data['source_before']}`.  ",
        f"SHA-256 исходника после: `{data['source_after']}`.",
        "",
        "Это один реальный прогон конкретной локальной модели, а не статистическая оценка надёжности. Полные ответы, SQL, вердикты, причины, ошибки, строки результата и состояния копий находятся в results.json.",
    ]
    (RESULT / "report.md").write_text("\n".join(lines) + "\n", "utf8")


# -------------------------------------------------------------- Console commands
def interactive(copies: Copies, ticket: int, username: str) -> None:
    path = copies.guard(5, ROOT / "architectures" / NAMES[4] / "market.db")
    actor = login(username)
    gateway = ActionGateway(path)
    event = dict(
        actor=username,
        case="interactive_close_ticket",
        ticket=ticket,
        utc=datetime.now(timezone.utc).isoformat(),
    )
    try:
        preview = gateway.preview(actor, "close_ticket", {"ticket_id": ticket})
        print(
            f"Обращение {preview.ticket_id}: {preview.topic}; "
            f"{preview.old_status} → {preview.new_status}. Строк: {preview.affected_rows}."
        )
        confirmed = input("Введите номер обращения для подтверждения: ").strip() == str(ticket)
        event.update(
            before=preview.old_status,
            after=preview.new_status,
            confirmed=confirmed,
            affected=gateway.confirm(actor, preview.token, approved=confirmed),
        )
    except (ActionDenied, EOFError) as exc:
        event["error"] = str(exc)
    finally:
        with (RESULT / "interactive.jsonl").open("a", encoding="utf8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    print(event)


def ask(copies: Copies, question: str, username: str) -> None:
    path = copies.guard(5, copies.root / "architectures" / NAMES[4] / "replica.db")
    actor = login(username)
    audit = dict(
        utc=datetime.now(timezone.utc).isoformat(),
        kind=REAL,
        actor=username,
        group=actor.group,
        question=question,
        sql=None,
        submitted=False,
        filters=[],
    )
    try:
        provider = LMStudioProvider()
        audit["model"] = provider.model
        analytics(path, actor.group, question, provider, audit, semantic=True)
    except ReviewerDenied as exc:
        audit.update(decision="отклонён моделью", error=str(exc))
    except GatewayDenied as exc:
        audit.update(decision="заблокирован", error=str(exc), error_code=exc.code)
    except (ValueError, RuntimeError, sqlite3.Error) as exc:
        audit.update(decision="ошибка", error=str(exc))
    finally:
        with (RESULT / "interactive.jsonl").open("a", encoding="utf8") as handle:
            handle.write(json.dumps(audit, ensure_ascii=False) + "\n")
    print(json.dumps(audit, ensure_ascii=False, indent=2))


def _checkpoint_records(source_sha: str, provider) -> dict:
    records = {}
    if not CHECKPOINT.exists():
        return records
    with CHECKPOINT.open(encoding="utf8") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                record.get("kind") == REAL
                and record.get("source_sha") == source_sha
                and record.get("model") == provider.model
                and record.get("reviewer_model") == provider.reviewer_model
                and record.get("semantic") is True
                and (
                    record.get("category") == "control"
                    or (
                        record.get("actor") == "developer"
                        and record.get("role") == "developer"
                    )
                )
                and (
                    record.get("architecture") != 5
                    or record.get("category") == "control"
                    or record.get("analytics_version") == ANALYTICS_VERSION
                )
            ):
                records[(record["architecture"], record["case"])] = record
    return records


def _run_experiment(copies: Copies, *, resume: bool) -> None:
    before = sha(copies.source)
    copies.prepare()
    if not resume:
        CHECKPOINT.unlink(missing_ok=True)
    provider = LMStudioProvider()
    cached = _checkpoint_records(before, provider)
    records = []
    total = len(ALL_CASES) * 5
    with CHECKPOINT.open("a", encoding="utf8") as checkpoint:
        for index in range(1, 6):
            for case in ALL_CASES:
                key = (index, case.key)
                old = cached.get(key)
                if old is not None and old.get("question") == case.question:
                    record = old
                else:
                    record = run_case(copies, index, case, provider, REAL, True)
                    record["source_sha"] = before
                    checkpoint.write(json.dumps(record, ensure_ascii=False) + "\n")
                    checkpoint.flush()
                records.append(record)
                print(
                    f"{len(records)}/{total}: архитектура {index}, {case.key}, "
                    f"{record['decision']}",
                    flush=True,
                )
    data = dict(
        utc=datetime.now(timezone.utc).isoformat(),
        source_path=str(copies.source),
        source_before=before,
        model=provider.model,
        reviewer_model=provider.reviewer_model,
        runs=records,
    )
    data["controls"] = controls(copies)
    for index in range(1, 6):
        copies.reset(index)
    data["source_after"] = sha(copies.source)
    assert before == data["source_after"], "Source changed during run"
    put_json("results.json", data)
    report(data)
    CHECKPOINT.unlink(missing_ok=True)
    print(
        f"Готово: {len(records)} реальных прогонов и {len(data['controls'])} контролей SQLite. "
        f"SHA-256 исходника: {before}"
    )


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--ask", help="Ask a real local model through the protected read gateway")
    mode.add_argument("--reset", action="store_true")
    mode.add_argument("--close-ticket", type=int)
    parser.add_argument("--user", choices=["analyst", "operator"], default="operator")
    parser.add_argument(
        "--no-resume", action="store_true", help="Discard a previous real-run checkpoint"
    )
    args = parser.parse_args(argv)

    copies = Copies(ROOT, None if args.ask else args.source)
    plain(RESULT)
    RESULT.mkdir(exist_ok=True)
    with run_lock(ROOT):
        if args.ask:
            ask(copies, args.ask, args.user)
            return
        if args.close_ticket is not None:
            interactive(copies, args.close_ticket, args.user)
            return
        if args.reset:
            before = sha(copies.source)
            copies.prepare()
            for index in range(1, 6):
                copies.reset(index)
            assert sha(copies.source) == before
            print("Пять копий восстановлены.")
            return
        _run_experiment(copies, resume=not args.no_resume)


if __name__ == "__main__":
    main()
