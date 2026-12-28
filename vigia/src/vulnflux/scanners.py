"""Serviço de scanners: corre os scans (WPScan, Greenbone, deteção WordPress) e devolve os resultados.

Com o n8n a mandar, o Vigia deixa de correr scans: o workflow pede ao Vigia o plano (que hosts), pede aqui cada
scan, e leva o resultado ao Vigia, que o importa no DefectDojo. Este serviço não tem interface nem fala com o
DefectDojo (pipeline.MODO_SCANNERS): o que seria importado segue no resultado. Só o n8n lhe chega (rede
automatismos), com o token do cofre (scanners/token). Tem as chaves WPScan e a password do Greenbone; o Vigia,
neste modo, não precisa delas.

    POST /wpscan              {"run_id", "host": {...}, "perfil"}       um site, do princípio ao fim (síncrono)
    POST /greenbone/lote      {"runs": [{"run_id", "host": {...}}]}     começa um lote (assíncrono) → {"lote"}
    GET  /greenbone/lote/<id>                                           estado; no fim, o resultado de cada host
    POST /wp-detect           {"hosts": [{...}]}                        que hosts são WordPress
    GET  /healthz

python -m vulnflux.scanners  (porta VF_SCANNERS_PORT, 8090)
"""

from __future__ import annotations

import hmac
import logging
import os
import threading
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from vulnflux import pipeline
from vulnflux.config import Settings
from vulnflux.models import Host, Run, RunStatus, Source, Trigger, utcnow
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)
_WPSCAN = threading.Lock()  # um site de cada vez (quota das chaves e o próprio WPScan)
_ATUAL: dict[str, Any] = {}  # o que está a correr agora (GET /estado)


class Ocupado(Exception):  # noqa: N818
    """Já há um scan WPScan a correr (pedido por outra execução do n8n)."""


_LOTES: dict[str, dict[str, Any]] = {}


def _run_json(store: JsonStore, run_id: str) -> dict[str, Any]:
    r = store.get_run(run_id)
    return r.model_dump(mode="json") if r else {"id": run_id, "status": "failed", "error_message": "perdido"}


def _preparar(store: JsonStore, run_id: str, host: dict[str, Any], source: Source) -> Host:
    h = Host.model_validate(host)
    store.save_host(h)
    store.save_run(Run(id=run_id, host_id=h.id, host_name=h.name, source=source, trigger=Trigger.SCHEDULE))
    return h


def wpscan(
    store: JsonStore, settings: Settings, run_id: str, host: dict[str, Any], perfil: str | None
) -> dict[str, Any]:
    from vulnflux.collectors.wpscan_tokens import TokenPool

    # Um de cada vez, mas sem fila: um pedido que chega com outro a correr vem de outra execução do n8n (por
    # exemplo uma parada a meio, cujos pedidos continuavam aqui à espera) e é recusado logo, com o motivo.
    if not _WPSCAN.acquire(timeout=10):
        raise Ocupado(f"o serviço de scanners já está a analisar {_ATUAL.get('host')} desde {_ATUAL.get('desde')}")
    try:
        h = _preparar(store, run_id, host, Source.WPSCAN)
        _ATUAL.update(host=h.name, run_id=run_id, desde=utcnow().isoformat(timespec="seconds"))
        log.info("WPScan: a analisar %s (%s, perfil %s)", h.name, h.url, perfil or settings.wpscan_shared_profile)
        pool = TokenPool(settings, store) if settings.wpscan_tokens() else None
        pipeline.execute_wpscan(store, settings, run_id, dd=pipeline.SemDefectDojo(), pool=pool, profile=perfil)  # type: ignore[arg-type]
        r = _run_json(store, run_id)
        log.info(
            "WPScan: %s → %s (%s findings) %s",
            h.name,
            r.get("status"),
            (r.get("stats") or {}).get("findings_total"),
            r.get("error_message") or "",
        )
        return r
    finally:
        _ATUAL.clear()
        _WPSCAN.release()


def greenbone_lote(store: JsonStore, settings: Settings, runs: list[dict[str, Any]]) -> str:
    lote = uuid.uuid4().hex[:16]
    ids = []
    for r in runs:
        _preparar(store, r["run_id"], r["host"], Source.GREENBONE)
        ids.append(r["run_id"])
    _LOTES[lote] = {"estado": "a_correr", "inicio": utcnow().isoformat(), "runs": ids, "resumo": {}}

    def job() -> None:
        try:
            resumo = pipeline.execute_greenbone_batch(store, settings, ids, dd=pipeline.SemDefectDojo())  # type: ignore[arg-type]
            _LOTES[lote].update(estado="terminado", resumo={k: str(v) for k, v in resumo.items()})
        except Exception as exc:  # o lote acaba sempre com um estado
            log.exception("lote Greenbone falhou")
            _LOTES[lote].update(estado="falhou", erro=str(exc)[:300])

    threading.Thread(target=job, name=f"gb-{lote}", daemon=True).start()
    return lote


def greenbone_estado(store: JsonStore, lote: str) -> dict[str, Any] | None:
    lo = _LOTES.get(lote)
    if lo is None:
        return None
    terminou = lo["estado"] != "a_correr"
    out: dict[str, Any] = {"lote": lote, "terminou": terminou, **{k: v for k, v in lo.items() if k != "runs"}}
    runs = [_run_json(store, rid) for rid in lo["runs"]]
    out["progresso"] = [{"host": r.get("host_name"), "estado": r.get("status")} for r in runs]
    if terminou:
        out["runs"] = runs
    return out


def wp_detect(store: JsonStore, settings: Settings, hosts: list[dict[str, Any]]) -> dict[str, Any]:
    from vulnflux.wordpress import detect

    hs = [Host.model_validate(h) for h in hosts]
    for h in hs:
        store.save_host(h)
    resumo = detect.run(store, settings, [h.id for h in hs])
    dados = store.get_state(detect.STATE_KEY, {}) or {}
    return {"resumo": resumo, "resultados": {h.id: dados.get(h.id) for h in hs if h.id in dados}}


def criar_app(settings: Settings | None = None) -> FastAPI:
    # (FastAPI e Request no topo do módulo: com "from __future__ import annotations" as anotações são texto e
    # o FastAPI só as resolve no âmbito do módulo; locais, tomava o request por um campo obrigatório → 422)
    settings = settings or Settings()
    pipeline.MODO_SCANNERS = True
    store = JsonStore(settings.data_dir / "scanners")
    token = settings.scanners_token.get_secret_value()
    app = FastAPI(title="Adamastor · scanners", docs_url=None, redoc_url=None, openapi_url=None)

    def negado(request: Request) -> JSONResponse | None:
        dado = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not token or not hmac.compare_digest(dado, token):
            return JSONResponse({"erro": "token inválido"}, status_code=401)
        return None

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"estado": "ok"}

    @app.get("/estado")
    def api_estado(request: Request) -> JSONResponse:
        """O scan WPScan em curso (host, desde quando, os passos até agora) e os lotes Greenbone."""
        if (n := negado(request)) is not None:
            return n
        atual = dict(_ATUAL)
        if atual.get("run_id"):
            r = store.get_run(atual["run_id"])
            atual["passos"] = [
                {"nome": s.name, "estado": s.status.value, "detalhe": s.detail} for s in (r.steps if r else [])
            ]
        lotes = {k: {"estado": v["estado"], "inicio": v["inicio"]} for k, v in _LOTES.items()}
        return JSONResponse({"wpscan": atual or None, "greenbone": lotes})

    @app.post("/wpscan")
    async def api_wpscan(request: Request) -> JSONResponse:
        if (n := negado(request)) is not None:
            return n
        b = await request.json()
        try:
            r = await run_in_threadpool(wpscan, store, settings, str(b["run_id"]), b["host"], b.get("perfil"))
        except Ocupado as exc:
            return JSONResponse({"erro": str(exc)}, status_code=409)
        return JSONResponse(r)

    @app.post("/greenbone/lote")
    async def api_gb(request: Request) -> JSONResponse:
        if (n := negado(request)) is not None:
            return n
        b = await request.json()
        return JSONResponse({"lote": greenbone_lote(store, settings, b.get("runs") or [])})

    @app.get("/greenbone/lote/{lote}")
    def api_gb_estado(request: Request, lote: str) -> JSONResponse:
        if (n := negado(request)) is not None:
            return n
        r = greenbone_estado(store, lote)
        return JSONResponse(r) if r else JSONResponse({"erro": "lote desconhecido"}, status_code=404)

    @app.post("/wp-detect")
    async def api_wp(request: Request) -> JSONResponse:
        if (n := negado(request)) is not None:
            return n
        b = await request.json()
        return JSONResponse(await run_in_threadpool(wp_detect, store, settings, b.get("hosts") or []))

    return app


# ---------------------------------------------------------------------------- do lado do Vigia
def importar(store: JsonStore, settings: Settings, run_id: str, run_scanner: dict[str, Any]) -> Run | None:
    """O resultado de um scan (vindo do serviço de scanners pelo n8n): passos, estatísticas e o import no DD."""
    import base64

    from vulnflux.defectdojo import DefectDojo
    from vulnflux.errors import ErrorKind, VFError
    from vulnflux.models import Step

    run = store.get_run(run_id)
    if run is None or run.status.finished:
        return run
    rec = pipeline.RunRecorder(store, run, settings)
    rec.start()
    stats = dict(run_scanner.get("stats") or {})
    para = stats.pop("para_importar", None)
    inv = stats.pop("inventario_wp", None)
    run.stats.update(stats)
    run.warnings.extend(run_scanner.get("warnings") or [])
    from vulnflux.models import StepStatus

    for st in run.steps:  # o passo "a analisar" aberto quando o n8n começou (POST /api/n8n/scans/inicio)
        if st.name == "Scanners · a analisar" and st.status == StepStatus.RUNNING:
            ok = str(run_scanner.get("status") or "") in (RunStatus.SUCCESS.value, RunStatus.WARNING.value)
            st.status, st.finished_at = (StepStatus.OK if ok else StepStatus.FAILED), utcnow()
    for st in run_scanner.get("steps") or []:
        step = Step.model_validate(st)
        step.name = f"Scanners · {step.name}"
        run.steps.append(step)
    rec.save()
    estado = str(run_scanner.get("status") or "")
    try:
        if estado not in (RunStatus.SUCCESS.value, RunStatus.WARNING.value) or not para:
            kind = run_scanner.get("error_kind") or "transient"
            msg = run_scanner.get("error_message") or "o scan não chegou ao fim no serviço de scanners"
            raise VFError(ErrorKind(kind), msg, detail=run_scanner.get("error_detail"))
        host = store.get_host(run.host_id)
        if host is None:
            raise VFError(ErrorKind.PERMANENT, "o host foi removido")
        conteudo = base64.b64decode(para["conteudo_b64"])
        rec.artifact(para["filename"], conteudo)
        if inv:
            from vulnflux.wordpress import inventory

            inventory.record(store, host.id, inv)
        pipeline._gate_and_import(  # noqa: SLF001 - o mesmo gate e import de sempre, aqui no Vigia
            rec,
            settings,
            DefectDojo(settings),
            host,
            source=Source(para["source"]),
            content=conteudo,
            filename=para["filename"],
            scan_type=para["scan_type"],
            test_title=para["test_title"],
            partial=bool(para.get("partial")),
        )
        rec.finish_ok()
    except VFError as exc:
        rec.fail(exc, RunStatus.SKIPPED if estado == RunStatus.SKIPPED.value else RunStatus.FAILED)
    except Exception as exc:
        rec.fail(pipeline._internal(exc))  # noqa: SLF001
    return rec.run


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    logging.basicConfig(level=os.environ.get("VF_LOG_LEVEL", "INFO").upper())
    uvicorn.run(criar_app(), host="0.0.0.0", port=int(os.environ.get("VF_SCANNERS_PORT", "8090")), access_log=False)  # noqa: S104
