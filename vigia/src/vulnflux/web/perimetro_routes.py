"""Rotas da página Perímetro: domínios e redes da organização, sugestões da descoberta e exposição."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool

from vulnflux import perimetro
from vulnflux.config import Settings
from vulnflux.engine import Engine
from vulnflux.store import JsonStore
from vulnflux.web import audit


def register(
    app: FastAPI,
    *,
    settings: Settings,
    store: JsonStore,
    engine: Engine,
    render: Callable[..., Any],
    toast_headers: Callable[..., dict[str, str]],
    auth: list,
    auth_post: list,
) -> None:
    def ctx(request: Request, **extra: Any) -> dict[str, Any]:
        data = perimetro.load(store)
        items = (data["exposicao"] or {}).get("itens") or []
        return {
            "per": data,
            "fora": [e for e in items if e["problemas"]],
            "dentro": [e for e in items if not e["problemas"]],
            "exposicao_em": (data["exposicao"] or {}).get("em"),
            "TIPOS_REDE": perimetro.TIPOS_REDE,
            "ORIGENS": perimetro.ORIGENS,
            "a_correr": engine._perimetro_busy,
            "next_run": next((j["next"] for j in engine.next_runs() if j["id"] == "perimetro"), None),
            **extra,
        }

    def user(request: Request) -> str:
        return str(request.session.get("user") or "")

    async def form(request: Request) -> dict[str, str]:
        return {k: str(v) for k, v in (await request.form()).items()}

    def refreshed(request: Request, msg: str, level: str = "ok") -> Response:
        return Response(status_code=204, headers=toast_headers(msg, level, **{"HX-Refresh": "true"}))

    @app.get("/perimetro", dependencies=auth)
    def perimetro_page(request: Request) -> Response:
        return render(request, "perimetro.html", ctx(request))

    @app.post("/perimetro/dominios", dependencies=auth_post)
    async def perimetro_add_domain(request: Request) -> Response:
        f = await form(request)
        try:
            item = await run_in_threadpool(
                perimetro.add_domain, store, f.get("nome", ""), evidencia=f.get("evidencia", ""), por=user(request)
            )
        except perimetro.PerimetroError as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        audit.note(request, target=item["nome"], detail={"evidencia": item["evidencia"]})
        await run_in_threadpool(perimetro.refresh_exposure, store)
        return refreshed(request, f"{item['nome']} entrou no perímetro.")

    @app.post("/perimetro/redes", dependencies=auth_post)
    async def perimetro_add_network(request: Request) -> Response:
        f = await form(request)
        try:
            item = await run_in_threadpool(
                lambda: perimetro.add_network(
                    store,
                    f.get("cidr", ""),
                    nome=f.get("nome", ""),
                    tipo=f.get("tipo", "propria"),
                    evidencia=f.get("evidencia", ""),
                    por=user(request),
                )
            )
        except perimetro.PerimetroError as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        audit.note(request, target=item["cidr"], detail={"tipo": item["tipo"], "evidencia": item["evidencia"]})
        await run_in_threadpool(perimetro.refresh_exposure, store)
        return refreshed(request, f"{item['cidr']} entrou no perímetro.")

    @app.post("/perimetro/{kind}/{item_id}/remover", dependencies=auth_post)
    def perimetro_remove(request: Request, kind: str, item_id: str) -> Response:
        found = perimetro.remove(store, kind, item_id)
        if found is None:
            raise HTTPException(404, "não existe")
        audit.note(request, target=found.get("nome") if kind == "dominio" else found.get("cidr"))
        perimetro.refresh_exposure(store)
        return refreshed(request, "Removido do perímetro.", "warn")

    @app.post("/perimetro/identificadores", dependencies=auth_post)
    async def perimetro_ids(request: Request) -> Response:
        f = await form(request)
        try:
            ids = perimetro.set_identifiers(store, f.get("orgs", ""), f.get("mnts", ""), f.get("asns", ""))
        except perimetro.PerimetroError as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        audit.note(request, detail=ids)
        return refreshed(request, "Identificadores gravados: usados na próxima descoberta.")

    @app.post("/perimetro/sugestoes/{sid}/{acao}", dependencies=auth_post)
    async def perimetro_decide(request: Request, sid: str, acao: str) -> Response:
        if acao not in ("aceitar", "rejeitar"):
            raise HTTPException(404)
        f = await form(request)
        try:
            sug = await run_in_threadpool(
                perimetro.decide, store, sid, acao == "aceitar", user(request), f.get("tipo", "")
            )
        except perimetro.PerimetroError as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        if sug is None:
            raise HTTPException(404, "sugestão já tratada")
        audit.note(request, target=sug["valor"], detail={"origem": sug["origem"], "evidencia": sug["evidencia"]})
        if acao == "aceitar":
            await run_in_threadpool(perimetro.refresh_exposure, store)
        return refreshed(request, f"{sug['valor']}: {'aceite' if acao == 'aceitar' else 'rejeitada'}.")

    @app.post("/perimetro/descobrir", dependencies=auth_post)
    def perimetro_discover(request: Request) -> Response:
        if engine.via_n8n:
            return request.app.state.pedir_n8n(request, "perimetro", "Descoberta do perímetro")
        started = engine.trigger_perimetro()
        msg = "Descoberta em curso: as sugestões aparecem aqui quando terminar." if started else "Já está a correr."
        return Response(status_code=204, headers=toast_headers(msg, "ok" if started else "warn"))

    @app.post("/perimetro/reavaliar", dependencies=auth_post)
    async def perimetro_reevaluate(request: Request) -> Response:
        items = await run_in_threadpool(perimetro.refresh_exposure, store)
        fora = sum(1 for e in items if e["problemas"])
        return refreshed(request, f"{len(items)} nomes avaliados, {fora} fora do perímetro.", "warn" if fora else "ok")

    @app.get("/perimetro/alvos.txt", dependencies=auth)
    def perimetro_targets(tipo: str = "propria") -> Response:
        if tipo not in ("propria", "terceiro", "todas"):
            raise HTTPException(400)
        return PlainTextResponse(
            perimetro.export_targets(perimetro.load(store), tipo),
            headers={"Content-Disposition": f'attachment; filename="perimetro-{tipo}.txt"'},
        )
