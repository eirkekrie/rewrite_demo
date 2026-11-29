"""Запуск всех unit/integration-тестов SQLSafe из любого рабочего каталога."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent
DEMO = ROOT / "db_security_demo"


def main() -> int:
    sys.path.insert(0, str(DEMO))
    sys.path.insert(0, str(ROOT))
    suite = unittest.defaultTestLoader.discover(str(DEMO / "tests"))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
