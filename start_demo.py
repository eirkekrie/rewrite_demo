"""Запуск локального интерактивного стенда SQLSafe."""
import os


def main() -> None:
    # Desktop launcher не обязан наследовать настройки интерактивной консоли.
    # Явно заданные переменные окружения имеют приоритет над demo-значениями.
    os.environ.setdefault("LM_STUDIO_MODEL", "google/gemma-4-e4b")
    os.environ.setdefault("LM_STUDIO_REVIEWER_MODEL", os.environ["LM_STUDIO_MODEL"])

    from saqt.server import main as run_server

    run_server()


if __name__ == "__main__":
    main()
