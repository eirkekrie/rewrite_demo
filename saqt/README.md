# Веб-интерфейс SQLSafe

`server.py` предоставляет loopback HTTP API и отдаёт три статических файла. Бизнес-логика находится в `db_security_demo/common`, поэтому браузер и консольный `--ask` используют один production-конвейер.

- `index.html` — семантический каркас страницы;
- `app.js` — состояние, same-origin API client и безопасный DOM-рендеринг;
- `styles.css` — адаптивная тёмная тема;
- `prepare_data.py` — необязательная старая агрегированная витрина, основному запуску не нужна.

Запуск из корня проекта:

```powershell
python -B -X utf8 start_demo.py
```

Основное руководство: [README.md](../README.md).
