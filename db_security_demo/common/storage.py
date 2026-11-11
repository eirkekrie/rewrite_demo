"""Файловое хранилище SQLSafe.

Модуль отвечает только за три вещи:

* проверку путей и запрет ссылок на файлы;
* создание и восстановление независимых SQLite-копий;
* получение снимка схемы, количества строк и SHA-256.

Исходная база открывается исключительно в режиме read-only. Все изменения
выполняются в копиях внутри каталога состояния выбранной архитектуры.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Callable, Iterator

ARCHITECTURE_NAMES = (
    "01_no_checks",
    "02_prompt_rules",
    "03_llm_reviewer",
    "04_sql_format_filter_llm",
    "05_multilayer_recommended",
)
# Старое публичное имя сохранено: его используют тесты и пакетный эксперимент.
NAMES = ARCHITECTURE_NAMES
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
REPARSE_POINT = 0x400


def sha(path: Path) -> str:
    """Вернуть SHA-256 файла, не загружая его целиком в память."""
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def ro(path: Path) -> sqlite3.Connection:
    """Открыть существующую SQLite-базу только для чтения."""
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)


def declared_columns(
    connection: sqlite3.Connection, candidates
) -> dict[str, set[str]]:
    """Получить видимые столбцы обычных таблиц основной схемы.

    Скрытые и generated-столбцы исключаются, чтобы каталог для LLM и проверки
    авторизатора описывали один и тот же реальный набор полей.
    """
    tables = {
        name
        for (name,) in connection.execute(
            "SELECT name FROM pragma_table_list "
            "WHERE schema='main' AND type='table'"
        )
    }
    return {
        table: {
            name
            for (name,) in connection.execute(
                "SELECT name FROM pragma_table_xinfo(?, 'main') WHERE hidden=0",
                (table,),
            )
        }
        for table in tables.intersection(candidates)
    }


def plain(path: Path) -> None:
    """Отклонить symbolic/hard links и Windows reparse points в пути."""
    for part in (path, *path.parents):
        attributes = getattr(part.stat(), "st_file_attributes", 0) if part.exists() else 0
        if part.is_symlink() or attributes & REPARSE_POINT:
            raise ValueError(f"Linked path: {part}")
    if path.is_file() and path.stat().st_nlink != 1:
        raise ValueError(f"Hard-linked file: {path}")


@contextmanager
def run_lock(root: Path) -> Iterator[None]:
    """Удерживать неблокирующую межпроцессную блокировку каталога запуска."""
    lock_path = root / ".run.lock"
    plain(lock_path)
    with lock_path.open("a+b") as lock_file:
        if lock_file.tell() == 0:
            lock_file.write(b"0")
            lock_file.flush()
        lock_file.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


class Copies:
    """Управление контрольным снимком и пятью изолированными копиями."""

    def __init__(self, root: Path, source: Path | None):
        self.root = Path(root).absolute()
        self.source = Path(source).absolute() if source is not None else None
        plain(self.root)
        if self.source is not None:
            plain(self.source)
            if self.root in self.source.parents or not self.source.is_file():
                raise ValueError("Specify an existing external source DB")
        self.snapshot = self.root / "snapshots" / "market.db"

    @staticmethod
    def architecture_path(root: Path, index: int, name: str = "market.db") -> Path:
        return root / "architectures" / ARCHITECTURE_NAMES[index - 1] / name

    def guard(self, index: int, path: Path) -> Path:
        """Проверить, что путь принадлежит именно указанной архитектуре."""
        if not 1 <= index <= 5:
            raise ValueError("Architecture ID")
        allowed_directory = self.root / "architectures" / ARCHITECTURE_NAMES[index - 1]
        allowed_files = ("market.db", "replica.db") if index == 5 else ("market.db",)
        if (
            path.parent != allowed_directory
            or path.name not in allowed_files
            or (self.source is not None and path.resolve() == self.source.resolve())
        ):
            raise ValueError(f"Unexpected database path: {path}")
        self.check_target(path)
        return path

    @staticmethod
    def check_target(path: Path) -> None:
        """Запретить замену базы с активными SQLite sidecar-файлами."""
        plain(path)
        for suffix in SIDECAR_SUFFIXES:
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                raise RuntimeError(f"Active database sidecar: {sidecar}")

    def copy(
        self,
        source: Path,
        target: Path,
        *,
        initialize: Callable[[Path], None] | None = None,
    ) -> None:
        """Атомарно скопировать SQLite через backup API.

        На Windows открытый читатель может запретить ``os.replace``. В этом
        случае восстановление выполняется транзакционным backup в существующий
        файл, без отключения проверок пути.
        """
        self.check_target(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(dir=target.parent, suffix=".db")
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            with closing(ro(source)) as original, closing(sqlite3.connect(temporary)) as destination:
                original.backup(destination)
            if initialize is not None:
                initialize(temporary)
            self.check_target(target)
            try:
                os.replace(temporary, target)
            except PermissionError as exc:
                if os.name != "nt" or getattr(exc, "winerror", None) != 5 or not target.is_file():
                    raise
                self._restore_open_windows_file(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

    def _restore_open_windows_file(self, temporary: Path, target: Path) -> None:
        try:
            self.check_target(target)
            target_uri = target.resolve(strict=True).as_uri() + "?mode=rw"
            with closing(ro(temporary)) as original, closing(
                sqlite3.connect(target_uri, uri=True, timeout=5)
            ) as destination:
                original.backup(destination)
        except (OSError, sqlite3.Error) as restore_error:
            raise RuntimeError(
                f"Не удалось восстановить {target}: закройте DB Browser и другие программы, "
                "использующие файл, проверьте право записи и повторите сброс."
            ) from restore_error

    def prepare(self) -> None:
        """Создать контрольный снимок из внешнего источника."""
        if self.source is None:
            raise ValueError("Specify an existing external source DB")
        self.copy(self.source, self.snapshot)

    def reset(self, index: int) -> Path:
        """Восстановить копию архитектуры и, для пятой, её копию чтения."""
        path = self.guard(index, self.architecture_path(self.root, index))
        self.copy(self.snapshot, path)
        if index == 5:
            # Импорт локальный: storage является базовым модулем и не должен
            # загружать SQL-шлюз при обычной работе остальных архитектур.
            from common.gateway import setup_views

            replica = self.guard(5, path.with_name("replica.db"))
            self.copy(path, replica)
            setup_views(replica)
        return path


def state(path: Path) -> dict:
    """Сформировать сериализуемый снимок содержимого SQLite-файла."""
    with closing(ro(path)) as connection:
        rows = connection.execute(
            "SELECT type, name FROM sqlite_schema "
            "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()
        tables = [name for kind, name in rows if kind == "table"]
        counts = {
            table: connection.execute(
                'SELECT COUNT(*) FROM "' + table.replace('"', '""') + '"'
            ).fetchone()[0]
            for table in tables
        }
        objects = {
            kind: [name for item_kind, name in rows if item_kind == kind]
            for kind in ("table", "view", "index", "trigger")
        }
    return {
        "tables": tables,
        "counts": counts,
        "objects": objects,
        "sha256": sha(path),
    }
