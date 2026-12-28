"""Registo de auditoria: quem fez o quê, quando e de onde.

Cada ação que muda alguma coisa (POST, PUT, PATCH, DELETE), cada login (com êxito ou falhado) e cada
exportação fica numa linha JSON em ``<data_dir>/auditoria/auditoria-AAAA-MM.jsonl``. O ficheiro só
cresce: cada linha leva o hash da anterior (``prev``) e o seu (``hash``), por isso apagar ou alterar
uma linha parte a cadeia e a página Auditoria mostra onde. Valores de formulários nunca são gravados
(podiam ser passwords ou tokens); cada rota pode juntar um resumo seguro em ``request.state.audit``.

Opcionalmente cada linha segue também para o SIEM por syslog (RFC 5424, facility "log audit").

Este ficheiro é igual no Vigia e no Portal SOC (o CI verifica): scripts/sync-shared.sh copia-o.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import logging
import os
import re
import socket
import threading
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

log = logging.getLogger(__name__)

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
GENESIS = "0" * 64
_FILE_RE = re.compile(r"^auditoria-(\d{4})-(\d{2})\.jsonl$")
_MAX_DETAIL = 2000


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _digest(prev: str, entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(prev.encode("ascii") + _canonical(body)).hexdigest()


def _clean_detail(detail: Any) -> Any:
    """Só tipos simples e tamanho limitado: o detalhe é para ler, não para guardar dados."""
    if detail is None:
        return None
    text = json.dumps(detail, ensure_ascii=False, default=str)
    if len(text) > _MAX_DETAIL:
        return {"resumo": text[:_MAX_DETAIL] + "…"}
    return json.loads(text)


@dataclass(frozen=True)
class Verification:
    ok: bool
    count: int
    broken_at: str | None = None  # "ficheiro:linha"
    reason: str = ""


class AuditLog:
    def __init__(self, directory: Path, app_name: str, syslog: str = "") -> None:
        self.directory = Path(directory)
        self.app_name = app_name
        self.syslog = syslog.strip()
        self.directory.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(self.directory, 0o700)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ ficheiros
    def files(self) -> list[Path]:
        return sorted(p for p in self.directory.iterdir() if _FILE_RE.match(p.name))

    def _current_file(self, now: datetime) -> Path:
        return self.directory / f"auditoria-{now:%Y-%m}.jsonl"

    def _last_hash(self) -> str:
        for path in reversed(self.files()):
            last = _last_line(path)
            if last:
                try:
                    return str(json.loads(last)["hash"])
                except (ValueError, KeyError):
                    return hashlib.sha256(last.encode("utf-8")).hexdigest()
        return GENESIS

    # ------------------------------------------------------------------ escrita
    def record(
        self,
        *,
        user: str,
        action: str,
        ip: str = "",
        method: str = "",
        path: str = "",
        status: int = 0,
        outcome: str = "",
        target: str = "",
        detail: Any = None,
        session: str = "",
        agent: str = "",
    ) -> dict[str, Any]:
        now = datetime.now(UTC)
        entry: dict[str, Any] = {
            "ts": now.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "app": self.app_name,
            "user": user or "anónimo",
            "action": action,
            "outcome": outcome or _outcome(status),
            "ip": ip,
            "method": method,
            "path": path,
            "status": status,
        }
        if target:
            entry["target"] = target
        cleaned = _clean_detail(detail)
        if cleaned not in (None, {}, []):
            entry["detail"] = cleaned
        if session:
            entry["session"] = session
        if agent:
            entry["agent"] = agent[:200]
        lock_path = self.directory / ".lock"
        with self._lock, open(lock_path, "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                entry["prev"] = self._last_hash()
                entry["hash"] = _digest(entry["prev"], entry)
                path_ = self._current_file(now)
                fd = os.open(path_, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                with os.fdopen(fd, "ab") as fh:
                    fh.write(_canonical(entry) + b"\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
        if self.syslog:
            threading.Thread(target=self._send_syslog, args=(entry,), daemon=True).start()
        return entry

    def _send_syslog(self, entry: dict[str, Any]) -> None:
        try:
            send_syslog(self.syslog, self.app_name, entry)
        except OSError as exc:
            log.warning("auditoria: syslog %s falhou: %s", self.syslog, exc)

    # ------------------------------------------------------------------ leitura
    def iter_entries(self) -> Iterator[tuple[Path, int, str]]:
        for path in self.files():
            with open(path, encoding="utf-8", errors="replace") as fh:
                for n, line in enumerate(fh, 1):
                    if line.strip():
                        yield path, n, line.rstrip("\n")

    def entries(self, *, limit: int = 200, user: str = "", text: str = "", outcome: str = "") -> list[dict[str, Any]]:
        """Mais recentes primeiro, com filtros simples."""
        out: list[dict[str, Any]] = []
        needle = text.strip().lower()
        for path in reversed(self.files()):
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            for line in reversed(lines):
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if user and entry.get("user") != user:
                    continue
                if outcome and entry.get("outcome") != outcome:
                    continue
                if needle and needle not in line.lower():
                    continue
                out.append(entry)
                if len(out) >= limit:
                    return out
        return out

    def users(self, entries: Iterable[dict[str, Any]]) -> list[str]:
        return sorted({str(e.get("user", "")) for e in entries if e.get("user")})

    def verify(self) -> Verification:
        prev = GENESIS
        count = 0
        for path, n, line in self.iter_entries():
            where = f"{path.name}:{n}"
            try:
                entry = json.loads(line)
            except ValueError:
                return Verification(False, count, where, "linha que não é JSON")
            if entry.get("prev") != prev:
                return Verification(False, count, where, "falta uma linha antes desta, ou foi alterada")
            if entry.get("hash") != _digest(prev, entry):
                return Verification(False, count, where, "linha alterada depois de escrita")
            prev = entry["hash"]
            count += 1
        return Verification(True, count)

    def export_lines(self) -> Iterator[bytes]:
        for _path, _n, line in self.iter_entries():
            yield line.encode("utf-8") + b"\n"


def _outcome(status: int) -> str:
    if not status:
        return "ok"
    if status < 400:
        return "ok"
    if status in (401, 403, 429):
        return "recusado"
    return "erro"


def _last_line(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            chunk = min(size, 65536)
            fh.seek(size - chunk)
            data = fh.read(chunk)
    except OSError:
        return ""
    lines = [x for x in data.split(b"\n") if x.strip()]
    return lines[-1].decode("utf-8", "replace") if lines else ""


def send_syslog(url: str, app_name: str, entry: dict[str, Any]) -> None:
    """RFC 5424, facility 13 (log audit), severidade 5 (notice) ou 4 (warning) quando recusado."""
    parsed = urlparse(url)
    if parsed.scheme not in ("udp", "tcp") or not parsed.hostname:
        raise OSError(f"syslog inválido: {url} (usa udp://host:514 ou tcp://host:514)")
    sev = 4 if entry.get("outcome") != "ok" else 5
    pri = 13 * 8 + sev
    host = socket.gethostname()
    msg = json.dumps(
        {"event": {"kind": "event", "category": ["iam"], "action": entry.get("action")}, **entry}, ensure_ascii=False
    )
    line = f"<{pri}>1 {entry['ts']} {host} {app_name} - auditoria - {msg}".encode()
    port = parsed.port or 514
    if parsed.scheme == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(line, (parsed.hostname, port))
    else:
        with socket.create_connection((parsed.hostname, port), timeout=2) as s:
            s.sendall(line + b"\n")


# ---------------------------------------------------------------------- middleware
Label = tuple[re.Pattern[str], str]


def labels(*pairs: tuple[str, str]) -> list[Label]:
    return [(re.compile(p), name) for p, name in pairs]


def _label(path: str, method: str, table: list[Label]) -> tuple[str, str]:
    for pattern, name in table:
        m = pattern.match(path)
        if m:
            target = m.groupdict().get("alvo", "")
            return name, target
    return f"{method} {path}", ""


def session_tag(session: dict[str, Any] | None) -> str:
    """Identifica a sessão sem expor o cookie: 8 caracteres do hash do token CSRF dela."""
    token = (session or {}).get("csrf")
    if not token:
        return ""
    return hashlib.sha256(str(token).encode()).hexdigest()[:8]


class AuditMiddleware:
    """ASGI puro. Tem de ficar DENTRO do SessionMiddleware (adicionado antes dele), para ver o
    utilizador da sessão depois da rota correr (o login só o põe lá no fim)."""

    def __init__(
        self,
        app: Any,
        audit: AuditLog,
        table: list[Label] | None = None,
        sensitive_get: tuple[str, ...] = (),
        skip: tuple[str, ...] = ("/static/",),
    ) -> None:
        self.app = app
        self.audit = audit
        self.table = table or []
        self.sensitive_get = sensitive_get
        self.skip = skip

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope.get("method", "GET").upper()
        path = scope.get("path", "")
        wanted = method in WRITE_METHODS or (method == "GET" and path.startswith(self.sensitive_get))
        if not wanted or path.startswith(self.skip):
            await self.app(scope, receive, send)
            return
        status = {"code": 0}

        async def watch(message: Any) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, watch)
        except Exception:
            status["code"] = status["code"] or 500
            self._write(scope, method, path, status["code"])
            raise
        self._write(scope, method, path, status["code"])

    def _write(self, scope: Any, method: str, path: str, code: int) -> None:
        state = scope.get("state") or {}
        extra = state.get("audit") if isinstance(state, dict) else None
        extra = extra if isinstance(extra, dict) else {}
        if extra.get("skip"):
            return
        session = scope.get("session") if isinstance(scope.get("session"), dict) else {}
        action, target = _label(path, method, self.table)
        headers = dict(scope.get("headers") or [])
        client = scope.get("client") or ("", 0)
        try:
            self.audit.record(
                user=str(extra.get("user") or session.get("user") or ""),
                action=str(extra.get("action") or action),
                target=str(extra.get("target") or target),
                outcome=str(extra.get("outcome") or ""),
                detail=extra.get("detail"),
                ip=str(client[0] or ""),
                method=method,
                path=path,
                status=code,
                session=session_tag(session),
                agent=headers.get(b"user-agent", b"").decode("latin-1"),
            )
        except OSError as exc:  # a auditoria nunca deita abaixo o pedido, mas fica no log
            log.error("auditoria: não foi possível escrever: %s", exc)


def note(request: Any, **fields: Any) -> None:
    """Uma rota junta contexto à linha de auditoria: action, target, detail, outcome, user, skip."""
    current = getattr(request.state, "audit", None) or {}
    current.update(fields)
    request.state.audit = current


def page_context(log_: AuditLog, *, user: str = "", q: str = "", outcome: str = "", limit: int = 300) -> dict[str, Any]:
    """O que a página Auditoria mostra (igual nas duas aplicações)."""
    recent = log_.entries(limit=2000)
    return {
        "entries": log_.entries(limit=limit, user=user, text=q, outcome=outcome),
        "verification": log_.verify(),
        "users": log_.users(recent),
        "filters": {"user": user, "q": q, "outcome": outcome},
        "outcomes": ["ok", "falhou", "recusado", "bloqueado", "erro"],
    }
