"""Wordfence Intelligence como segunda fonte de vulnerabilidades WordPress, ao lado da API do WPScan.

O feed da Wordfence é gratuito, também para uso comercial (com a chave gratuita de wordfence.com), e traz
a base inteira num só ficheiro. É descarregado aos bocados para disco (nunca inteiro em memória) e
guardado num índice SQLite em data_dir/wordfence.sqlite, consultado por componente. O vigilante e os
lotes WPScan usam o mesmo índice; é refrescado de VF_WATCH_WORDFENCE_MINUTES em VF_WATCH_WORDFENCE_MINUTES.

Em cada análise, as vulnerabilidades da Wordfence que afetam a versão instalada juntam-se às do WPScan:
a mesma CVE nas duas fontes dá um só finding (com as duas referências); as que só a Wordfence conhece
entram como findings próprios. Sem chaves WPScan, a Wordfence passa a ser a fonte das vulnerabilidades.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import os
import sqlite3
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import ijson
import requests

from vulnflux.config import Settings
from vulnflux.models import utcnow
from vulnflux.wordpress.vulndb import components, version_lt

log = logging.getLogger(__name__)
UA = "Adamastor-SOC (vigilante WordPress)"


class WordfenceError(Exception):
    pass


def in_ranges(version: str | None, ranges: list[dict[str, Any]]) -> bool:
    """A versão está num dos intervalos afetados? Sem versão conhecida, conta (como no WPScan)."""
    if not version:
        return True
    for r in ranges:
        lo, hi = r.get("from"), r.get("to")
        below = bool(lo and lo != "*") and (
            version_lt(version, lo) or (not r.get("from_inclusive", True) and version == lo)
        )
        above = bool(hi and hi != "*") and (
            version_lt(hi, version) or (not r.get("to_inclusive", True) and version == hi)
        )
        if not below and not above:
            return True
    return False


# ---------------------------------------------------------------------------- feed
def download(settings: Settings, fh: Any) -> None:
    """Para o ficheiro aberto `fh`, aos bocados e com limite de tamanho."""
    token = settings.watch_wordfence_token.get_secret_value()
    if not token:
        raise WordfenceError("Wordfence: sem chave (VF_WATCH_WORDFENCE_TOKEN)")
    limit = settings.watch_wordfence_max_mb * 1024 * 1024
    from vulnflux.ponte import http

    with http().get(
        settings.watch_wordfence_url,
        headers={"User-Agent": UA, "Authorization": f"Bearer {token}"},
        timeout=(10, 120),
        stream=True,
    ) as resp:
        if resp.status_code in (401, 403):
            raise WordfenceError("Wordfence: chave inválida")
        resp.raise_for_status()
        size = 0
        for chunk in resp.iter_content(chunk_size=1 << 20):
            size += len(chunk)
            if size > limit:
                raise WordfenceError(f"Wordfence: feed maior do que {settings.watch_wordfence_max_mb} MB, ignorado")
            fh.write(chunk)
    fh.seek(0)


def iter_items(fh: Any) -> Iterator[dict[str, Any]]:
    """Cada vulnerabilidade do feed, lida uma a uma (o feed é um objeto {id: vuln} ou uma lista)."""
    first = b""
    while not first.strip():
        first = fh.read(1)
        if not first:
            return
    fh.seek(0)
    items = (
        ijson.kvitems(fh, "", use_float=True)
        if first.strip() == b"{"
        else enumerate(ijson.items(fh, "item", use_float=True))
    )
    for _key, item in items:
        if isinstance(item, dict):
            yield item


def rows(item: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """(tipo, slug, vulnerabilidade normalizada) para cada software afetado."""
    cvss = item.get("cvss") or {}
    try:
        score = float(cvss.get("score")) if cvss.get("score") is not None else None
    except (TypeError, ValueError):
        score = None
    refs = item.get("references") if isinstance(item.get("references"), list) else []
    cwe = item.get("cwe") or {}
    for sw in item.get("software") or []:
        if not isinstance(sw, dict):
            continue
        kind = {"core": "wordpress"}.get(sw.get("type"), sw.get("type"))
        if kind not in ("wordpress", "plugin", "theme"):
            continue
        slug = "core" if kind == "wordpress" else str(sw.get("slug") or "")
        if not slug:
            continue
        ranges = [
            {
                "from": r.get("from_version"),
                "from_inclusive": r.get("from_inclusive", True),
                "to": r.get("to_version"),
                "to_inclusive": r.get("to_inclusive", True),
            }
            for r in (sw.get("affected_versions") or {}).values()
            if isinstance(r, dict)
        ]
        patched = sw.get("patched_versions") or []
        yield (
            kind,
            slug,
            {
                "id": str(item.get("id") or ""),
                "title": str(item.get("title") or "?"),
                "cve": str(item.get("cve") or ""),
                "score": score,
                "vector": str(cvss.get("vector") or ""),
                "patched": str(patched[0]) if patched else None,
                "ranges": ranges,
                "url": str(refs[0]) if refs else "",
                "cwe": str(cwe.get("name") or "") if isinstance(cwe, dict) else "",
            },
        )


# ---------------------------------------------------------------------------- índice
class WordfenceIndex:
    """data_dir/wordfence.sqlite: vulnerabilidades por (tipo, slug), sem nunca carregar o feed em memória."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.path = Path(settings.data_dir) / "wordfence.sqlite"

    def available(self) -> bool:
        return self.path.is_file()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=10)

    def meta(self) -> dict[str, str]:
        if not self.available():
            return {}
        with contextlib.closing(self._connect()) as db:
            return dict(db.execute("SELECT key, value FROM meta").fetchall())

    def updated_at(self) -> datetime | None:
        value = self.meta().get("updated_at")
        return datetime.fromisoformat(value) if value else None

    def lookup(self, kind: str, slug: str) -> list[dict[str, Any]]:
        if not self.available():
            return []
        key = "core" if kind == "wordpress" else slug
        with contextlib.closing(self._connect()) as db:
            cur = db.execute("SELECT data FROM vuln WHERE kind = ? AND slug = ?", (kind, key))
            return [json.loads(r[0]) for r in cur.fetchall()]

    def build(self, fh: Any) -> int:
        """Reconstrói o índice a partir do feed (num ficheiro novo, trocado no fim)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".sqlite.tmp")
        tmp.unlink(missing_ok=True)
        count = 0
        with contextlib.closing(sqlite3.connect(tmp)) as db:
            db.execute("CREATE TABLE vuln (kind TEXT, slug TEXT, id TEXT, data TEXT)")
            db.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            batch: list[tuple[str, str, str, str]] = []
            for item in iter_items(fh):
                for kind, slug, vuln in rows(item):
                    batch.append((kind, slug, vuln["id"], json.dumps(vuln, ensure_ascii=False)))
                    count += 1
                if len(batch) >= 2000:
                    db.executemany("INSERT INTO vuln VALUES (?, ?, ?, ?)", batch)
                    batch.clear()
            db.executemany("INSERT INTO vuln VALUES (?, ?, ?, ?)", batch)
            db.execute("CREATE INDEX vuln_comp ON vuln (kind, slug)")
            db.executemany(
                "INSERT INTO meta VALUES (?, ?)", [("updated_at", utcnow().isoformat()), ("count", str(count))]
            )
            db.commit()
        os.replace(tmp, self.path)
        return count


def refresh(settings: Settings, *, max_age: timedelta | None = None) -> str | None:
    """Descarrega o feed e refaz o índice, se tiver mais do que `max_age`. Devolve o erro, se houver."""
    index = WordfenceIndex(settings)
    if max_age is not None and (updated := index.updated_at()) and utcnow() - updated < max_age:
        return None
    lock_path = Path(settings.data_dir) / ".wordfence.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)  # o vigilante e um lote podem pedir ao mesmo tempo
        try:
            if max_age is not None and (updated := index.updated_at()) and utcnow() - updated < max_age:
                return None
            with tempfile.TemporaryFile(dir=settings.data_dir) as fh:
                download(settings, fh)
                count = index.build(fh)
            log.info("Wordfence: índice refeito com %d vulnerabilidades por componente", count)
            return None
        except WordfenceError as exc:
            return str(exc)
        except (requests.RequestException, ValueError, ijson.JSONError, sqlite3.Error, OSError) as exc:
            return f"Wordfence: {exc.__class__.__name__}"
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def ensure(settings: Settings) -> tuple[WordfenceIndex | None, str | None]:
    """Índice pronto a usar num lote: refresca se for mais antigo que o intervalo do vigilante."""
    if not settings.watch_wordfence_token.get_secret_value():
        return None, None
    error = refresh(settings, max_age=timedelta(minutes=settings.watch_wordfence_minutes))
    index = WordfenceIndex(settings)
    return (index if index.available() else None), error


# ---------------------------------------------------------------------------- juntar às do WPScan
@dataclass
class Merge:
    added: int = 0  # só a Wordfence conhecia
    confirmed: int = 0  # a mesma CVE no WPScan e na Wordfence
    covered: list[str] = field(default_factory=list)  # componentes com dados da Wordfence


def _as_cli(component: str, v: dict[str, Any]) -> dict[str, Any]:
    """No formato de uma vulnerabilidade do WPScan CLI (o conversor para o DefectDojo é o mesmo)."""
    refs: dict[str, list[str]] = {"url": [v["url"]] if v.get("url") else []}
    if v.get("cve"):
        refs["cve"] = [v["cve"].removeprefix("CVE-")]
    out: dict[str, Any] = {
        "title": v.get("title") or f"Vulnerabilidade em {component}",
        "fixed_in": v.get("patched"),
        "references": refs,
        "wordfence_id": v.get("id"),
        "sources": ["Wordfence"],
    }
    if v.get("cwe"):
        out["vuln_type"] = v["cwe"]
    if v.get("score") is not None:
        out["cvss"] = {"score": v["score"], "vector": v.get("vector") or ""}
    return out


def _cves(vuln: dict[str, Any]) -> set[str]:
    return {
        (c if str(c).upper().startswith("CVE-") else f"CVE-{c}").upper()
        for c in (vuln.get("references") or {}).get("cve") or []
    }


def merge(raw: dict[str, Any], index: WordfenceIndex) -> Merge:
    """Junta a cada componente do JSON do WPScan as vulnerabilidades da Wordfence que afetam a versão."""
    result = Merge()
    for kind, slug, version, node in components(raw):
        found = [v for v in index.lookup(kind, slug) if in_ranges(version, v.get("ranges") or [])]
        result.covered.append(f"{kind} {slug}")
        current = node.setdefault("vulnerabilities", [])
        by_cve: dict[str, dict[str, Any]] = {}
        for vuln in current:
            vuln.setdefault("sources", ["WPScan"])
            for cve in _cves(vuln):
                by_cve[cve] = vuln
        for v in found:
            cve = (v.get("cve") or "").upper()
            twin = by_cve.get(cve) if cve else None
            if twin is not None:
                if "Wordfence" not in twin["sources"]:
                    twin["sources"].append("Wordfence")
                    if v.get("url"):
                        twin.setdefault("references", {}).setdefault("url", []).append(v["url"])
                    result.confirmed += 1
                continue
            current.append(_as_cli(slug, v))
            result.added += 1
    return result


def age_hours(index: WordfenceIndex) -> float | None:
    updated = index.updated_at()
    return (utcnow() - updated).total_seconds() / 3600 if updated else None
