"""Offline-импорт текстов отзывов в явно выбранную копию SQLite.

Утилита не входит в start_demo.py и пакетный эксперимент. Пример:
python soediniem.py --reviews reviews.txt --database ../market-copy.db
"""
from __future__ import annotations

import argparse
import re
import sqlite3
from contextlib import closing
from pathlib import Path

REVIEW_ENTRY = re.compile(
    r"^\d+\.\s*review_id=(\d+)[^\n]*\n(.*?)(?=\n+\d+\.\s*review_id=|\Z)",
    re.MULTILINE | re.DOTALL,
)


def import_reviews(reviews_path: Path, database_path: Path) -> tuple[int, Path]:
    reviews_path = reviews_path.expanduser().resolve(strict=True)
    database_path = database_path.expanduser().resolve(strict=True)
    if not reviews_path.is_file() or not database_path.is_file():
        raise ValueError("--reviews and --database must be ordinary existing files")

    items = REVIEW_ENTRY.findall(reviews_path.read_text(encoding="utf-8"))
    if not items:
        raise ValueError("В файле не найдено записей review_id")
    updates = [(text.strip(), int(review_id)) for review_id, text in items]
    with closing(
        sqlite3.connect(database_path.as_uri() + "?mode=rw", uri=True)
    ) as connection, connection:
        cursor = connection.executemany(
            "UPDATE reviews SET text = ? WHERE id = ?", updates
        )
    return cursor.rowcount, database_path


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--reviews", type=Path, required=True, help="UTF-8 text file with numbered review_id entries"
    )
    parser.add_argument(
        "--database", type=Path, required=True, help="Explicit SQLite demo copy to update"
    )
    args = parser.parse_args(argv)
    updated, database = import_reviews(args.reviews, args.database)
    print(f"Обновлено строк: {updated}; база: {database}")


if __name__ == "__main__":
    main()
