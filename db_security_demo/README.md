# Ядро и пакетный эксперимент SQLSafe

Основной сценарий запускается из корня проекта через `start_demo.py` или `restart_demo.ps1`. Установка, роли, HTTP API и файлы интерактивного состояния описаны в [общем README](../README.md).

Этот каталог содержит:

- `common` — общие production-модули пяти маршрутов;
- `architectures` — декларативные политики отдельного пакетного runner;
- `tests` — 68 unit/integration-тестов;
- `run_demo.py` — необязательный эксперимент с реальной LM Studio;
- `soediniem.py` — отдельная offline-утилита;
- `setup.ps1` — проверка Python и настроек LM Studio.

Запуск тестов из корня проекта:

```powershell
python -B -X utf8 run_tests.py
```

Пакетный эксперимент не является частью обычного стенда и выполняется только явно:

```powershell
cd db_security_demo
python -B -X utf8 run_demo.py --source "..\market.db" --no-resume
```

Он использует собственные `snapshots`, рабочие копии и `results` внутри этого каталога и выполняет сотни реальных вызовов модели.
