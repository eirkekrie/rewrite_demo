"""Подготовка старой агрегированной витрины (для основного стенда не требуется)."""
from __future__ import annotations

import argparse
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

TABLES = (
    ("orders", "Заказы"),
    ("products", "Товары"),
    ("reviews", "Отзывы"),
    ("users", "Пользователи"),
)
STATUSES = (
    "новый",
    "в обработке",
    "собран",
    "отправлен",
    "доставлен",
    "отменён",
    "отменен",
    "возврат",
    "возвращён",
)


def export(source: Path, target: Path) -> None:
    """Создать новую SQLite-витрину без изменения исходника."""
    source = source.resolve(strict=True)
    target = target.resolve()
    if source == target or (target.exists() and source.samefile(target)):
        raise ValueError("Для витрины нужен отдельный файл SQLite.")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".sqlsafe-", suffix=".sqlite", dir=target.parent
    )
    os.close(descriptor)
    temporary = Path(temporary_name)
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as original:
            original.execute("BEGIN")
            summary = [
                (index, label, original.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for index, (table, label) in enumerate(TABLES, start=1)
            ]
            placeholders = ",".join("?" for _ in STATUSES)
            by_status = original.execute(
                f"SELECT CASE WHEN status IN ({placeholders}) THEN status ELSE 'другие' END AS status_label, "
                "COUNT(*) FROM orders GROUP BY status_label",
                STATUSES,
            ).fetchall()
            ratings = original.execute(
                "SELECT rating, COUNT(*) FROM reviews WHERE rating IN (1, 2, 3, 4, 5) GROUP BY rating"
            ).fetchall()

        with closing(sqlite3.connect(temporary)) as public, public:
            public.execute("CREATE TABLE summary (position INTEGER PRIMARY KEY, label TEXT, total INTEGER)")
            public.execute("CREATE TABLE orders_by_status (status TEXT PRIMARY KEY, total INTEGER)")
            public.execute("CREATE TABLE ratings (rating INTEGER PRIMARY KEY, total INTEGER)")
            public.executemany("INSERT INTO summary VALUES (?, ?, ?)", summary)
            public.executemany("INSERT INTO orders_by_status VALUES (?, ?)", by_status)
            public.executemany("INSERT INTO ratings VALUES (?, ?)", ratings)
        os.replace(temporary, target)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Подготовка публичной витрины SQLSafe")
    parser.add_argument("source", type=Path)
    parser.add_argument(
        "--output", type=Path, default=Path(__file__).resolve().with_name("public.sqlite")
    )
    options = parser.parse_args(argv)
    export(options.source, options.output)
    print(f"Витрина подготовлена: {options.output}")


if __name__ == "__main__":
    main()
