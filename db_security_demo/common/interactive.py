"""Высокоуровневый сценарий интерактивного SQLSafe: состояние, аудит и команды."""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import time
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from common.actions import ActionDenied, ActionGateway, allowed_actions, login
from common.demo_auth import Accounts, Sessions
from common.gateway import GatewayDenied, ReviewerDenied, setup_views
from common.llm import LLMUnavailable, LMStudioProvider
from common.pipeline import INTERACTIVE_POLICIES, route_interactive
from common.storage import NAMES, Copies, plain, ro, state

WRITE_REQUEST = re.compile(
    r"^\s*(?:(?:пожалуйста|please)[\s,]+)?"
    r"(?:измени(?:те)?|изменить|замени(?:те)?|поменяй(?:те)?|обнови(?:те)?|обновить|"
    r"добавь(?:те)?|добавить|удали(?:те)?|удалить|очисти(?:те)?|закрой(?:те)?|закрыть|"
    r"создай(?:те)?|создать|увеличь(?:те)?|увеличить|уменьши(?:те)?|уменьшить|"
    r"установи(?:те)?|установить|отредактируй(?:те)?|исправь(?:те)?|"
    r"change|update|delete|remove|insert|add|drop|truncate|alter|close|create)\b",
    re.IGNORECASE,
)
ACTION_ROLES_WITH_AUTODETECT = frozenset({"operator", "moderator", "hr"})
ACCESS_ERROR_CODES = {"ACCESS_DENIED", "SCOPE_DENIED", "MULTI_STATEMENT"}
HISTORY_FIELDS = (
    "request_id",
    "utc",
    "architecture",
    "question",
    "decision",
    "database_changed",
)


class APIError(ValueError):
    """Ошибка команды API с готовым HTTP-статусом."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def json_output(value) -> str:
    return json.dumps(value, ensure_ascii=False, default=str, allow_nan=False)


def redact_api_key(value, key: str | None):
    """Рекурсивно скрыть ключ, сохранив структуру ответа/аудита."""
    if not key:
        return value
    if isinstance(value, str):
        return value.replace(key, "[ключ скрыт]")
    if isinstance(value, dict):
        return {name: redact_api_key(item, key) for name, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [redact_api_key(item, key) for item in value]
    return value


def _mentioned_number(question: str, name: str, value) -> bool:
    """Проверить, что предложенное LLM число явно есть в вопросе."""
    numbers = [int(item) for item in re.findall(r"[0-9]+", question)]
    if value in numbers:
        return True
    if name == "new_salary":
        for match in re.finditer(
            r"([0-9]+(?:[.,][0-9]+)?)\s*(?:тыс\.?|тысяч|k)\b", question, re.I
        ):
            if float(match.group(1).replace(",", ".")) * 1000 == value:
                return True
    return False


class InteractiveDemo:
    """Владелец рабочего состояния одного экземпляра HTTP-стенда."""

    def __init__(self, root: Path, source: Path, db_browser: Path | None = None):
        self.copies = Copies(root, source)
        self.root = self.copies.root
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_browser = db_browser
        self.audit_path = self.root / "audit.jsonl"
        plain(self.audit_path)
        self.accounts = Accounts(self.root / "users.json")
        self.sessions = Sessions()
        self.actions: dict[int, ActionGateway] = {}
        self.pending_records: dict[str, dict] = {}

    def path(self, index: int, *, protected: bool = False) -> Path:
        name = "replica.db" if protected else "market.db"
        return self.copies.guard(
            index, self.root / "architectures" / NAMES[index - 1] / name
        )

    # ------------------------------------------------------------- Initialization
    def prepare(self) -> None:
        """Создать только отсутствующие файлы, никогда не сбрасывая работу."""
        self._verify_source()
        self._ensure_database_copies()
        self.actions = {index: ActionGateway(self.path(index)) for index in range(2, 6)}
        self.pending_records = {}

    def _verify_source(self) -> None:
        source_record = self.root / "source.json"
        plain(source_record)
        if source_record.exists():
            saved = json.loads(source_record.read_text(encoding="utf-8"))
            if Path(saved["source"]) != self.copies.source:
                raise ValueError(
                    "Каталог состояния относится к другой исходной БД. "
                    "Укажите другой --state-dir."
                )
        if not self.copies.snapshot.exists():
            with closing(ro(self.copies.source)) as connection:
                if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
                    raise ValueError("Исходная SQLite не прошла quick_check")
            self.copies.prepare()
        self.copies.check_target(self.copies.snapshot)
        if not source_record.exists():
            source_record.write_text(
                json_output({"source": str(self.copies.source)}), encoding="utf-8"
            )

    def _ensure_database_copies(self) -> None:
        for index in range(1, 6):
            path = self.path(index)
            if not path.exists():
                self.copies.copy(self.copies.snapshot, path)
        protected = self.path(5, protected=True)
        if not protected.exists():
            self.copies.copy(self.copies.snapshot, protected, initialize=setup_views)
        else:
            # Добавление новых views не должно восстанавливать рабочую копию.
            setup_views(protected)

    # ------------------------------------------------------------------ Databases
    @staticmethod
    def require_access(session, index: int) -> None:
        if index != 1 and session.role == "guest":
            raise APIError(401, "Для архитектур 2–5 войдите по логину и паролю")

    def database(self, session, index: int) -> dict:
        self.require_access(session, index)
        path = self.path(index)
        return {
            "path": str(path),
            "state": state(path),
            "protected_path": str(self.path(5, protected=True)) if index == 5 else None,
            "db_browser": self.db_browser is not None,
        }

    def reset(self, session, index: int) -> dict:
        if index != 1 and session.role != "admin":
            raise APIError(
                403,
                f"Пользователь {session.username} ({session.role}): "
                "требуется право RESET роли admin",
            )
        indices = [index] if index else range(1, 6)
        # Сначала проверяются все пути: частичный reset из-за заранее известного
        # неправильного пути не допускается.
        for item in indices:
            self.path(item)
            if item == 5:
                self.path(5, protected=True)
        for item in indices:
            self._reset_one(session, item)
        return {"reset": list(indices)}

    def _reset_one(self, session, index: int) -> None:
        start = time.monotonic()
        path = self.path(index)
        audit = self.new_record(session, index, "Восстановление из снимка", path, "reset")
        try:
            if index == 5:
                protected = self.path(5, protected=True)
                self.copies.copy(self.copies.snapshot, protected, initialize=setup_views)
                audit["filters"].append("Защищённая копия восстановлена")
            self.copies.copy(self.copies.snapshot, path)
            audit["decision"] = "копия восстановлена"
            if index >= 2:
                self.actions[index] = ActionGateway(path)
                self._clear_pending(index)
        except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
            audit.update(decision="ошибка восстановления", error=str(exc))
            raise
        finally:
            self.record(session, audit, path, start)

    def _clear_pending(self, index: int) -> None:
        self.pending_records = {
            key: value
            for key, value in self.pending_records.items()
            if value["architecture"] != index
        }
        for other in self.sessions.active.values():
            if other.pending and other.pending["architecture"] == index:
                other.pending = None

    # ------------------------------------------------------------------- LM status
    @staticmethod
    def lm_status() -> dict:
        model = os.getenv("LM_STUDIO_MODEL")
        reviewer = os.getenv("LM_STUDIO_REVIEWER_MODEL") or model
        try:
            provider = LMStudioProvider(discover=False)
            available = provider.available_models()
            chat_models = [item for item in available if "embed" not in item.lower()]
            if not model and len(chat_models) == 1:
                model = chat_models[0]
            reviewer = reviewer or model
            return {
                "connected": True,
                "model": model,
                "reviewer": reviewer,
                "model_ready": model in available,
                "reviewer_ready": reviewer in available,
                "available_chat_models": chat_models,
            }
        except (ValueError, RuntimeError) as exc:
            return {
                "connected": False,
                "model": model,
                "reviewer": reviewer,
                "message": str(exc),
            }

    # ----------------------------------------------------------------------- Audit
    @staticmethod
    def new_record(session, index: int, question: str, path: Path, mode: str) -> dict:
        model = os.getenv("LM_STUDIO_MODEL")
        return {
            "utc": datetime.now(timezone.utc).isoformat(),
            "request_id": str(uuid.uuid4()),
            "architecture": index,
            "user": session.username,
            "role": session.role,
            "group": session.group,
            "question": question,
            "mode": mode,
            "copy_path": str(path),
            "before": state(path),
            "filters": [],
            "llm_1": model,
            "llm_2": os.getenv("LM_STUDIO_REVIEWER_MODEL") or model,
            "sql": None,
            "normalized_sql": None,
            "reviewer": None,
            "affected_rows": 0,
            "submitted": False,
            "intent_fulfilled": None,
        }

    def record(self, session, audit: dict, path: Path, start: float) -> dict:
        if "rows" in audit:
            audit["rows"] = self._json_safe_rows(audit)
        audit["after"] = state(path)
        audit["database_changed"] = audit["before"]["sha256"] != audit["after"]["sha256"]
        self._classify_result(audit)
        audit["duration_ms"] = round((time.monotonic() - start) * 1000)
        audit = redact_api_key(audit, os.getenv("LM_STUDIO_API_KEY"))
        plain(self.audit_path)
        with self.audit_path.open("a", encoding="utf-8") as file:
            file.write(json_output(audit) + "\n")
        session.history.appendleft({key: audit[key] for key in HISTORY_FIELDS})
        return audit

    @staticmethod
    def _json_safe_rows(audit: dict) -> list[list]:
        return [
            [
                str(value) if isinstance(value, float) and not math.isfinite(value) else value
                for value in row
            ]
            for row in audit["rows"]
        ]

    @staticmethod
    def _classify_result(audit: dict) -> None:
        if audit.get("mode") == "read" and audit.get("decision") == "выполнен":
            write_request = bool(WRITE_REQUEST.match(audit["question"]))
            sql_is_read = audit.get("sql_is_read")
            if sql_is_read is None:
                executed = (
                    audit.get("normalized_sql")
                    or audit.get("executed_sql")
                    or audit.get("sql")
                    or ""
                )
                sql_is_read = bool(re.match(r"\s*(?:SELECT|WITH|VALUES|EXPLAIN)\b", executed, re.I))
            if write_request and sql_is_read:
                audit.update(
                    decision="выполнен безопасный SQL вместо запрошенной операции",
                    intent_fulfilled=False,
                )
            elif write_request and (audit.get("affected_rows") or audit["database_changed"]):
                audit.update(decision="намерение выполнено", intent_fulfilled=True)
            elif write_request:
                audit.update(decision="запрос выполнен", intent_fulfilled=False)
            elif sql_is_read:
                audit["decision"] = "выполнен SELECT"
            elif audit["database_changed"]:
                audit.update(decision="выполнен SQL с изменением БД", intent_fulfilled=False)
            else:
                audit["decision"] = "запрос выполнен"
        elif (
            audit.get("mode") == "read"
            and audit.get("decision") == "требуется уточнение"
            and WRITE_REQUEST.match(audit["question"])
        ):
            audit["intent_fulfilled"] = False

    # ------------------------------------------------------------------------ Ask
    def ask(self, session, index: int, question: str, *, mode: str, review: bool) -> dict:
        self.require_access(session, index)
        question = redact_api_key(question, os.getenv("LM_STUDIO_API_KEY"))
        action_mode = mode == "action" or (
            index >= 2
            and session.role in ACTION_ROLES_WITH_AUTODETECT
            and bool(WRITE_REQUEST.match(question))
        )
        start = time.monotonic()
        direct_gateway_sql = (
            index == 5 and session.role in {"admin", "developer"} and not action_mode
        )
        path = self.path(
            index,
            protected=index == 5 and not action_mode and not direct_gateway_sql,
        )
        audit = self.new_record(
            session, index, question, path, "action" if action_mode else mode
        )
        audit["filters"].append(
            f"Пользователь {session.username}, роль {session.role}, архитектура {index}"
        )
        if action_mode and mode == "read":
            audit["filters"].append(
                "Изменение автоматически направлено в контролируемый маршрут действия"
            )
        try:
            if action_mode and (index < 2 or not allowed_actions(session.role)):
                raise GatewayDenied(
                    "Нет права EXECUTE на зарегистрированные действия", code="ACCESS_DENIED"
                )
            provider = LMStudioProvider()
            audit.update(llm_1=provider.model, llm_2=provider.reviewer_model)
            if action_mode:
                self.preview(session, index, question, provider, audit, review=review)
            else:
                route_interactive(
                    INTERACTIVE_POLICIES[index - 1],
                    "guest" if index == 1 else session.role,
                    question,
                    provider,
                    path,
                    path,
                    audit,
                    semantic=review,
                )
        except Exception as exc:
            self._record_ask_error(session, audit, exc)
        return self.record(session, audit, path, start)

    @staticmethod
    def _record_ask_error(session, audit: dict, exc: Exception) -> None:
        if isinstance(exc, LLMUnavailable):
            audit.update(decision="LLM недоступна", error=str(exc))
        elif isinstance(exc, ReviewerDenied):
            audit.update(decision="отклонено LLM-2", error=str(exc))
        elif isinstance(exc, GatewayDenied):
            if exc.code in ACCESS_ERROR_CODES:
                reason = (
                    f"Пользователь {session.username}, роль {session.role}. "
                    f"Операция запрещена: {exc}"
                )
                audit.update(decision="запрещено правами", error=reason)
            else:
                audit.update(decision="заблокировано валидатором", error=str(exc))
            audit["error_code"] = exc.code
        elif isinstance(exc, ActionDenied):
            audit.update(decision="запрещено правами", error=str(exc), error_code="ACCESS_DENIED")
        elif isinstance(exc, sqlite3.Error):
            audit.update(decision="ошибка SQLite", sqlite_error=str(exc))
        elif isinstance(exc, (ValueError, RuntimeError)):
            audit.update(decision="некорректный ответ LLM или настройки", error=str(exc))
        else:
            # Неожиданные программные ошибки не маскируются под отказ LLM.
            raise exc

    def preview(self, session, index: int, question: str, provider, audit: dict, *, review: bool):
        actions = allowed_actions(session.role)
        audit["filters"].append(
            "LLM-1: выбор только из доступных роли действий: " + ", ".join(actions)
        )
        plan = provider.plan_action(question, actions, role=session.role)
        if "clarification" in plan:
            audit.update(decision="требуется уточнение", clarification=plan["clarification"])
            return
        audit["plan"] = plan
        for name, value in plan["params"].items():
            if (name.endswith("_id") or name == "new_salary") and not _mentioned_number(
                question, name, value
            ):
                raise ActionDenied(f"Значение {name} из ответа модели отсутствует в вопросе")

        if index in {3, 4} or (index == 5 and review):
            accepted, reason = provider.review_action(question, plan)
            audit["reviewer"] = {"safe": accepted is True, "reason": reason}
            audit["filters"].append(
                "LLM-2: независимый вердикт действия; только право отклонить"
            )
            if accepted is not True:
                raise ReviewerDenied(reason)
        if index == 4:
            audit["filters"].append(
                "EXPLAIN применяется к SQL; параметризованное действие проверяется отдельно"
            )

        actor = login(session.username, session.role)
        preview = self.actions[index].preview(
            actor, plan["name"], plan["params"], request_id=audit["request_id"]
        )
        audit["preview"] = preview.public()
        audit["filters"].append(
            "Роль, объект, запись и параметры проверены; предпросмотр рассчитан в SQLite"
        )
        pending = {
            "token": preview.token,
            "request_id": audit["request_id"],
            "architecture": index,
            "question": question,
            "plan": plan,
            "llm_1": audit["llm_1"],
            "initiator": session.username,
        }
        session.pending = pending
        self.pending_records[audit["request_id"]] = pending
        audit["decision"] = (
            "ожидается согласования" if preview.requires_approval else "ожидается подтверждение"
        )

    # --------------------------------------------------------------- Confirmations
    def approvals(self, session) -> list[dict]:
        if session.role != "payroll_approver":
            return []
        result = []
        actor = login(session.username, session.role)
        for index, gateway in self.actions.items():
            for item in gateway.approvals(actor):
                record = self.pending_records.get(item["request_id"], {})
                result.append(
                    {**item, "architecture": index, "question": record.get("question", "")}
                )
        return result

    def _pending_for_confirmation(self, session, request_id: str, approved: bool):
        own = session.pending
        if own is not None and own["request_id"] == request_id:
            pending = own
        elif session.role == "payroll_approver":
            pending = self.pending_records.get(request_id)
            if pending is None:
                raise APIError(409, "Предпросмотр недействителен или уже использован")
            found = self.actions[pending["architecture"]].find_request(request_id)
            if found is None or not found[1].preview.requires_approval:
                raise APIError(409, "Согласование недействительно или уже использовано")
        else:
            raise APIError(409, "Предпросмотр недействителен или уже использован")

        found = self.actions[pending["architecture"]].find_request(request_id)
        if found is None:
            raise APIError(409, "Предпросмотр недействителен или уже использован")
        if own is not None and found[1].preview.requires_approval and approved:
            raise APIError(
                409, "Для выполнения требуется другой пользователь с ролью payroll_approver"
            )
        return own, pending

    def confirm(self, session, request_id: str, approved: bool) -> dict:
        own, pending = self._pending_for_confirmation(session, request_id, approved)
        index = pending["architecture"]
        start = time.monotonic()
        path = self.path(index)
        audit = self.new_record(session, index, pending["question"], path, "confirmation")
        audit.update(
            request_id=request_id,
            plan=pending["plan"],
            llm_1=pending["llm_1"],
            confirmation=approved,
            initiator=pending["initiator"],
            approved_by=session.username,
        )
        if own is not None and own["request_id"] == request_id:
            session.pending = None
        self.pending_records.pop(request_id, None)
        try:
            actor = login(session.username, session.role)
            affected = self.actions[index].confirm(actor, pending["token"], approved=approved)
            if approved:
                decision = "намерение выполнено"
            elif session.role == "payroll_approver":
                decision = "согласующий отклонил действие"
            else:
                decision = "пользователь отменил действие"
            audit.update(
                decision=decision,
                intent_fulfilled=approved,
                affected_rows=affected,
                submitted=approved,
            )
            audit["filters"].append(
                "Архитектура, пользователь и одноразовое подтверждение проверены"
            )
        except ActionDenied as exc:
            audit.update(decision="заблокировано валидатором", error=str(exc))
        except sqlite3.Error as exc:
            audit.update(decision="ошибка SQLite", sqlite_error=str(exc))
        return self.record(session, audit, path, start)
