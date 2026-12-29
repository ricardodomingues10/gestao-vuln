"""Ponte com o n8n: o n8n vai buscar lá fora, o Vigia processa o que ele trouxe.

O Vigia não sai para a internet nestas tarefas. Para cada uma (feeds, radar…), o workflow do n8n:

  1. POST /api/n8n/<tarefa>/pedidos      o Vigia diz o que é preciso ir buscar (URL, método, cabeçalhos);
  2. o n8n vai buscar cada um (sai pelo nginx de saída) e entrega a resposta:
     POST /api/n8n/<tarefa>/respostas    (corpo tal como veio; estado e cabeçalhos em X-Ponte-*);
  3. volta a 1: com o que já chegou, o Vigia pode precisar de mais (a página seguinte, os registos CVE
     citados no deltaLog, o ficheiro EPSS de ontem se o de hoje ainda não saiu…) até responder pronto;
  4. POST /api/automatismos/<tarefa> e o ciclo de espera: o Vigia processa tudo o que chegou (com o mesmo
     código de sempre, a ler das respostas guardadas em vez da rede), guarda e envia para o DefectDojo.

A sessão gravada imita o requests.Session: nos passos 1-3 (sondar) um pedido sem resposta fica na lista e
interrompe só aquela leitura; no passo 4 (final) um pedido sem resposta é um erro de ligação, como seria
sem rede. As respostas ficam em data/ponte/<tarefa>/ até o processamento acabar.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import threading
import time
from collections.abc import Callable
from contextvars import ContextVar
from typing import Any

import requests
from requests.structures import CaseInsensitiveDict

from vulnflux.config import Settings
from vulnflux.models import utcnow
from vulnflux.store import JsonStore

_log = logging.getLogger(__name__)

MAX_RONDAS = 50
MAX_PEDIDOS = 1000
MAX_CORPO = 400 * 1024 * 1024
# cabeçalhos que vão para o n8n (nunca credenciais) e os que se guardam da resposta
_PEDIDO_OK = {"user-agent", "accept", "if-none-match", "if-modified-since", "content-type"}
_RESPOSTA_OK = {
    "etag",
    "last-modified",
    "link",
    "content-type",
    "content-encoding",
    "location",
    "x-total-count",
    "erro",
}
_LOCK = threading.Lock()
# Para o código que usa requests.get diretamente (vigilante, Wordfence): a sessão desta thread, se houver
SESSAO: ContextVar[Any] = ContextVar("sessao_ponte", default=None)


def http() -> Any:
    """requests, ou a sessão gravada da ponte quando esta thread está a sondar ou a processar para o n8n."""
    return SESSAO.get() or requests


class PorObter(Exception):  # noqa: N818 - não é um erro: é "ainda não chegou"
    """O n8n ainda não trouxe esta resposta (só ao sondar)."""

    def __init__(self, pedido: dict[str, Any]) -> None:
        super().__init__(pedido["url"])
        self.pedido = pedido


def _chave(metodo: str, url: str, corpo: bytes | None) -> str:
    h = hashlib.sha256(f"{metodo.upper()} {url}".encode())
    if corpo:
        h.update(b"\0" + corpo)
    return h.hexdigest()[:32]


class Respostas:
    """As respostas que o n8n entregou para uma tarefa (em disco)."""

    def __init__(self, settings: Settings, tarefa: str) -> None:
        if not tarefa.isidentifier():
            raise ValueError("tarefa inválida")
        self.dir = settings.data_dir / "ponte" / tarefa
        self.indice = self.dir / "indice.json"

    def _ler(self) -> dict[str, Any]:
        try:
            return json.loads(self.indice.read_text("utf-8"))
        except (OSError, ValueError):
            return {"ronda": 0, "inicio": "", "respostas": {}, "pedidos": {}}

    def _escrever(self, d: dict[str, Any]) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        tmp = self.indice.with_suffix(".tmp")
        tmp.write_text(json.dumps(d), "utf-8")
        tmp.replace(self.indice)

    def recomecar(self) -> None:
        with _LOCK:
            shutil.rmtree(self.dir, ignore_errors=True)
            self._escrever({"ronda": 0, "inicio": utcnow().isoformat(), "respostas": {}, "pedidos": {}})

    def estado(self) -> dict[str, Any]:
        with _LOCK:
            return self._ler()

    def registar_pedidos(self, pedidos: list[dict[str, Any]]) -> int:
        with _LOCK:
            d = self._ler()
            d["ronda"] = int(d.get("ronda") or 0) + 1
            for p in pedidos:
                d["pedidos"][p["chave"]] = p
            self._escrever(d)
            return d["ronda"]

    def guardar(self, chave: str, estado: int, cabecalhos: dict[str, str], corpo: bytes) -> dict[str, Any]:
        if len(corpo) > MAX_CORPO:
            raise ValueError("resposta demasiado grande")
        with _LOCK:
            d = self._ler()
            pedido = d["pedidos"].get(chave)
            if pedido is None:
                raise KeyError("resposta a um pedido que o Vigia não fez")
            self.dir.mkdir(parents=True, exist_ok=True)
            (self.dir / f"{chave}.corpo").write_bytes(corpo)
            cab = {k.lower(): str(v)[:2000] for k, v in (cabecalhos or {}).items() if k.lower() in _RESPOSTA_OK}
            d["respostas"][chave] = {
                "url": pedido["url"],
                "estado": int(estado),
                "cabecalhos": cab,
                "bytes": len(corpo),
            }
            self._escrever(d)
            return {"chave": chave, "url": pedido["url"], "estado": int(estado), "bytes": len(corpo)}

    def marcar_nao_obtidos(self, grupo: str | None = None) -> int:
        """Os pedidos já feitos (deste grupo) sem resposta: o n8n não conseguiu (destino em baixo, recusado)."""
        with _LOCK:
            d = self._ler()
            n = 0
            for chave, p in d["pedidos"].items():
                if grupo is not None and _grupo(p.get("auth", "")) != grupo:
                    continue
                if chave not in d["respostas"]:
                    d["respostas"][chave] = {"url": p["url"], "estado": 0, "cabecalhos": {}, "bytes": 0}
                    n += 1
            if n:
                self.dir.mkdir(parents=True, exist_ok=True)
                for chave, r in d["respostas"].items():
                    if r["estado"] == 0 and not (self.dir / f"{chave}.corpo").exists():
                        (self.dir / f"{chave}.corpo").write_bytes(b"")
                self._escrever(d)
            return n

    def resposta(self, chave: str) -> tuple[dict[str, Any], bytes] | None:
        d = self.estado()
        r = d["respostas"].get(chave)
        if r is None:
            return None
        try:
            return r, (self.dir / f"{chave}.corpo").read_bytes()
        except OSError:
            return None

    def limpar(self) -> None:
        with _LOCK:
            shutil.rmtree(self.dir, ignore_errors=True)


class SessaoGravada:
    """requests.Session que lê das respostas trazidas pelo n8n (sondar: regista o que falta)."""

    def __init__(self, respostas: Respostas, *, sondar: bool, tolerante: bool = False) -> None:
        self.respostas = respostas
        self.sondar = sondar
        # tolerante: ao sondar, o que falta responde 599 em vez de interromper (o código segue para o item
        # seguinte e pede tudo de uma vez: os 300 VMs de um vCenter numa ronda, não em 300)
        self.tolerante = tolerante
        self.faltam: dict[str, dict[str, Any]] = {}
        self.headers: CaseInsensitiveDict[str] = CaseInsensitiveDict()

    def request(
        self,
        method: str,
        url: str,
        params: Any = None,
        headers: dict[str, str] | None = None,
        data: Any = None,
        json: Any = None,  # noqa: A002 - mesmo nome do requests
        **_: Any,
    ) -> requests.Response:
        prep = requests.Request(method.upper(), url, params=params, headers=headers, data=data, json=json).prepare()
        corpo = prep.body.encode() if isinstance(prep.body, str) else prep.body
        chave = _chave(prep.method or "GET", prep.url or url, corpo)
        r = self.respostas.resposta(chave)
        if r is None:
            pedido = {
                "chave": chave,
                "metodo": prep.method,
                "url": prep.url,
                "cabecalhos": {k: v for k, v in prep.headers.items() if k.lower() in _PEDIDO_OK},
                "corpo": corpo.decode("utf-8", "replace") if corpo else "",
            }
            if self.sondar:
                self.faltam[chave] = pedido
                if not self.tolerante:
                    raise PorObter(pedido)
                resp = requests.Response()
                resp.status_code, resp._content, resp._content_consumed = 599, b"{}", True  # noqa: SLF001
                resp.url, resp.request = prep.url or url, prep
                return resp
            raise requests.ConnectionError(f"{prep.url}: o n8n não trouxe esta resposta")
        meta, conteudo = r
        if meta["estado"] == 0:
            erro = (meta.get("cabecalhos") or {}).get("erro") or "sem descrição do n8n"
            raise requests.ConnectionError(f"o n8n não conseguiu obter {prep.url}: {erro}")
        resp = requests.Response()
        resp.status_code = meta["estado"]
        resp._content = conteudo  # noqa: SLF001
        resp._content_consumed = True  # noqa: SLF001
        resp.headers = CaseInsensitiveDict(meta.get("cabecalhos") or {})
        resp.url = prep.url or url
        resp.encoding = None
        resp.reason = "OK" if resp.status_code < 400 else "erro"
        resp.request = prep
        return resp

    def get(self, url: str, **kw: Any) -> requests.Response:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> requests.Response:
        return self.request("HEAD", url, **kw)

    def post(self, url: str, **kw: Any) -> requests.Response:
        return self.request("POST", url, **kw)

    def delete(self, url: str, **kw: Any) -> requests.Response:  # ex.: libertar um resultado em blocos da UCMDB
        return self.request("DELETE", url, **kw)

    def put(self, url: str, **kw: Any) -> requests.Response:
        return self.request("PUT", url, **kw)

    def patch(self, url: str, **kw: Any) -> requests.Response:
        return self.request("PATCH", url, **kw)

    def mount(self, *_: Any) -> None:  # compatível com quem configura adaptadores
        return None

    def close(self) -> None:
        return None

    def __enter__(self) -> SessaoGravada:
        return self

    def __exit__(self, *_: Any) -> None:
        return None


# ---------------------------------------------------------------------------- tarefas da ponte
# Cada tarefa tem uma sonda: corre as leituras com a sessão gravada (sondar=True) e devolve o que falta.
Sonda = Callable[[JsonStore, Settings, SessaoGravada], None]
SONDAS: dict[str, Sonda] = {}
TOLERANTES: set[str] = set()


def tarefa(nome: str, *, tolerante: bool = False) -> Callable[[Sonda], Sonda]:
    def reg(fn: Sonda) -> Sonda:
        SONDAS[nome] = fn
        if tolerante:
            TOLERANTES.add(nome)
        return fn

    return reg


def _tentar(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except (PorObter, requests.RequestException):
        return None


def _grupo(auth: str) -> str:
    """Os pedidos que precisam de uma credencial do n8n vão por um nó próprio (Defender: OAuth2; Wordfence:
    a chave no cabeçalho); os outros pelo nó comum."""
    return auth if auth in ("defender", "wordfence") else "geral"


def pedidos(
    store: JsonStore, settings: Settings, nome: str, *, recomecar: bool = False, grupo: str | None = None
) -> dict[str, Any]:
    """O que o n8n tem de ir buscar agora (vazio = pronto para processar). Com `grupo`, só os desse grupo."""
    if nome not in SONDAS:
        raise KeyError(nome)
    resp = Respostas(settings, nome)
    if recomecar:
        resp.recomecar()
    else:
        resp.marcar_nao_obtidos(grupo)
    est = resp.estado()
    if int(est.get("ronda") or 0) >= MAX_RONDAS:
        return {"tarefa": nome, "pronto": True, "ronda": est["ronda"], "pedidos": [], "nota": "limite de rondas"}
    sess = SessaoGravada(resp, sondar=True, tolerante=nome in TOLERANTES)
    t0 = time.monotonic()
    SONDAS[nome](store, settings, sess)
    dur = time.monotonic() - t0
    (_log.warning if dur > 30 else _log.info)(
        "ponte %s: ronda %s refeita em %.1f s (%d respostas, %d por obter)",
        nome,
        est.get("ronda"),
        dur,
        len(est.get("respostas") or {}),
        len(sess.faltam),
    )
    lista = list(sess.faltam.values())
    for p in lista:
        p["auth"] = autenticacao(settings, p["url"])
        p["inseguro"] = sem_tls(settings, p["auth"])
    if grupo is not None:
        lista = [p for p in lista if _grupo(p["auth"]) == grupo]
    lista = lista[:MAX_PEDIDOS]
    ronda = resp.registar_pedidos(lista) if lista else int(est.get("ronda") or 0)
    return {
        "tarefa": nome,
        "grupo": grupo or "",
        "pronto": not lista,
        "ronda": ronda,
        "pedidos": lista,
        "recebidas": len(resp.estado()["respostas"]),
    }


@tarefa("feeds")
def _sonda_feeds(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    from datetime import UTC, datetime, timedelta

    from vulnflux.risk.feeds import FeedCache

    hoje = datetime.now(UTC).date()
    for fid, url in FeedCache.urls_for(settings).items():
        if not url or url.startswith("file:"):
            continue
        if fid == "epss":  # o ficheiro do dia sai ao longo do dia: hoje, senão ontem, senão anteontem
            for d in range(3):
                try:
                    r = sess.get(url.replace("{date}", (hoje - timedelta(days=d)).isoformat()), stream=True)
                except PorObter:
                    break
                except requests.RequestException:
                    continue
                if r.status_code == 200:
                    break
            continue
        _tentar(lambda url=url: sess.get(url, stream=True))


@tarefa("radar")
def _sonda_radar(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    from vulnflux.radar import fontes as fx
    from vulnflux.radar import servico

    servico.sondar(store, settings, sess, agora=_inicio(settings, "radar"))
    del fx


@tarefa("conhecidas", tolerante=True)
def _sonda_conhecidas(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    """Os pedidos das vulnerabilidades já conhecidas (KEV, endoflife.date, NVD, OSV), para um workflow futuro."""
    from vulnflux.conhecidas import servico

    servico.executar(store, settings, sess, pausa=False, guardar=False)


@tarefa("cmdb", tolerante=True)
def _sonda_cmdb(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    """Só a UCMDB: os relatórios, os IPs e o SO e o software dos servidores registados (workflow «CMDB»)."""
    from vulnflux.inventario import servico

    servico.sondar(store, settings, sess, so="ucmdb")


@tarefa("defender", tolerante=True)
def _sonda_defender(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    """Só o Defender, para os servidores registados: as máquinas de cada um (workflow «Defender»)."""
    from vulnflux.defender import servico

    servico.procurar(store, settings, sess, guardar=False)


@tarefa("inventario", tolerante=True)
def _sonda_inventario(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    from vulnflux.inventario import servico

    servico.sondar(store, settings, sess)


@tarefa("watch", tolerante=True)
def _sonda_watch(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    from vulnflux.watch import watcher
    from vulnflux.wordpress import inventory

    estado = dict(store.get_state(watcher.STATE, {}) or {})
    tok = SESSAO.set(sess)
    try:
        watcher.gather(store, _sem_wpscan(settings), inventory.load(store), estado, None)
    except PorObter:
        pass
    finally:
        SESSAO.reset(tok)


@tarefa("perimetro", tolerante=True)
def _sonda_perimetro(store: JsonStore, settings: Settings, sess: SessaoGravada) -> None:
    from vulnflux import perimetro

    perimetro.discover(store, settings, session=sess, sleep=lambda _s: None, gravar=False)  # type: ignore[arg-type]


def _sem_wpscan(settings: Settings) -> Settings:
    """Com o n8n, o vigilante não consulta a API do WPScan (a cache é alimentada pelos scans)."""
    return settings.model_copy(update={"watch_wpscan_refresh": 0})


def sem_tls(settings: Settings, auth: str) -> bool:
    """O n8n não valida o certificado deste destino (o Vigia também não: VF_UCMDB_VERIFY_TLS=false…)."""
    if auth == "ucmdb":
        return not settings.ucmdb_verify_tls
    if auth.startswith("vcenter:"):
        return not settings.vcenter_verify_tls
    return False


def _e_defender(url: str) -> bool:
    """A API do Defender noutro servidor regional (um @odata.nextLink pode vir de outro anfitrião)."""
    from urllib.parse import urlparse

    h = (urlparse(url).hostname or "").lower()
    return url.startswith("https://") and (
        h.endswith(".security.microsoft.com") or h.endswith(".securitycenter.microsoft.com")
    )


def sob(url: str, base: str) -> bool:
    """O URL está debaixo desta base, com fronteira: «https://api.x.com» cobre https://api.x.com/… mas não
    https://api.x.com.atacante.tld/… (um startswith sozinho dava a credencial a outro servidor)."""
    u, b = url.lower(), base.lower().rstrip("/")
    if not b or not u.startswith(b):
        return False
    resto = u[len(b) :]
    return resto == "" or resto[0] in "/?#"


def autenticacao(settings: Settings, url: str) -> str:
    """Que credencial do n8n acompanha este pedido (o n8n acrescenta o token que obteve)."""
    from vulnflux.inventario.conectores.vcenter import _urls

    if settings.watch_wordfence_url and sob(url, settings.watch_wordfence_url):
        return "wordfence"
    if settings.ucmdb_url:
        from vulnflux.inventario.conectores.ucmdb import origem, rest_api

        if sob(url, rest_api(settings.ucmdb_url)) or (
            origem(settings.ucmdb_url) and sob(url, origem(settings.ucmdb_url))
        ):
            return "ucmdb"
    if (settings.defender_api and sob(url, settings.defender_api)) or _e_defender(url.lower()):
        return "defender"
    for base in _urls(settings.vcenter_urls):
        if sob(url, base):
            return f"vcenter:{base}"
    return ""


def _inicio(settings: Settings, nome: str) -> Any:
    """O instante em que a tarefa começou: as sondas e o processamento calculam as mesmas datas."""
    from datetime import datetime

    ini = Respostas(settings, nome).estado().get("inicio") or ""
    return datetime.fromisoformat(ini) if ini else None


def processar_com(settings: Settings, nome: str) -> SessaoGravada:
    """A sessão para o processamento final (passo 4)."""
    return SessaoGravada(Respostas(settings, nome), sondar=False)
