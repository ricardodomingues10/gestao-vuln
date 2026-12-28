"""Rotas da página Servidores (painel, detalhe, ligar um servidor, ciclos) e a API dos agentes."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile

from vulnflux.config import Settings
from vulnflux.engine import Engine
from vulnflux.errors import VFError
from vulnflux.hosts import PATCH_MODES
from vulnflux.models import Host, Source, Trigger
from vulnflux.servers import agent, cycles, view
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
    flash: Callable[..., None],
    auth: list,
    auth_post: list,
    get_host: Callable[[str], Any],
) -> None:

    def agent_url(request: Request) -> str:
        return (settings.servers_agent_url or str(request.base_url)).rstrip("/")

    def connect_ctx(request: Request) -> dict[str, Any]:
        return {"agent_url": agent_url(request)}

    def board_ctx(request: Request) -> dict[str, Any]:
        return {
            **view.board(store, settings),
            **connect_ctx(request),
            "PATCH_MODES": PATCH_MODES,
            "next_runs": {j["id"]: j["next"] for j in engine.next_runs()},
        }

    @app.get("/servers", dependencies=auth)
    def servers_page(request: Request, partial: str | None = None) -> Response:
        ctx = board_ctx(request)
        if partial == "board":
            return render(request, "partials/servers_board.html", ctx)
        return render(request, "servers.html", ctx)

    @app.get("/servers/agente/instalar.sh", dependencies=auth)
    def servers_installer(request: Request) -> Response:
        try:
            body = agent.installer(agent_url(request))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        return PlainTextResponse(body, headers={"Content-Disposition": 'attachment; filename="instalar.sh"'})

    @app.get("/servers/new", dependencies=auth)
    def server_new(request: Request) -> Response:
        blank = {
            "server_enabled": True,
            "wpscan_enabled": False,
            "greenbone_enabled": False,
            "enabled": True,
            "environment": settings.dd_default_product_type,
            "patch_ring": 2,
            "patch_mode": "verificar",
            "exposure": "interno",
        }
        return render(request, "partials/host_form.html", {"host": None, "values": blank, "errors": {}})

    @app.get("/servers/{host_id}", dependencies=auth)
    def server_detail(request: Request, host_id: str) -> Response:
        host = get_host(host_id)
        if not host.server_enabled:
            flash(request, f"{host.name} ainda não tem o agente: ligue 'Servidor (agente)' no host.", "warn")
        return render(
            request,
            "server_detail.html",
            {
                **view.detail(store, settings, host),
                **connect_ctx(request),
                "PATCH_MODES": PATCH_MODES,
                "ring_names": dict(cycles.RINGS),
            },
        )

    @app.post("/servers/{host_id}/agente", dependencies=auth_post)
    def server_agent_token(request: Request, host_id: str) -> Response:
        """Token novo para o agente deste servidor: mostrado uma só vez (o Vigia só guarda o hash)."""
        host = get_host(host_id)
        if not host.server_enabled:
            raise HTTPException(409, f"{host.name}: ligue primeiro 'Servidor (agente)' no host")
        token = agent.issue_token(store, host.id)
        audit.note(request, target=host.name, detail={"acao": "token do agente gerado"})
        return render(request, "partials/agent_token.html", {"host": host, "token": token, **connect_ctx(request)})

    @app.post("/servers/{host_id}/agente/revogar", dependencies=auth_post)
    def server_agent_revoke(request: Request, host_id: str) -> Response:
        host = get_host(host_id)
        agent.revoke(store, host.id)
        audit.note(request, target=host.name, detail={"acao": "token do agente revogado"})
        return Response(
            status_code=204,
            headers=toast_headers(f"Token do agente de {host.name} revogado.", "warn", **{"HX-Refresh": "true"}),
        )

    @app.post("/servers/{host_id}/check", dependencies=auth_post)
    def server_check(request: Request, host_id: str) -> Response:
        host = get_host(host_id)
        if not host.source_enabled(Source.SERVER):
            return Response(status_code=409, headers=toast_headers(f"{host.name}: sem agente.", "error"))
        engine.request_server_reports([host.id])
        return Response(
            status_code=204,
            headers=toast_headers(f"Relatório pedido a {host.name}: chega na próxima consulta do agente (até 15 min)."),
        )

    @app.post("/actions/servers/check", dependencies=auth_post)
    def servers_check_all(request: Request) -> Response:
        ids = engine.request_server_reports()
        msg = f"Relatório pedido a {len(ids)} servidores (até 15 min)." if ids else "Nenhum servidor com agente."
        return Response(status_code=204, headers=toast_headers(msg, "ok" if ids else "warn"))

    @app.post("/servers/{host_id}/ring", dependencies=auth_post)
    async def server_ring(request: Request, host_id: str) -> Response:
        """Mudar de anel / modo diretamente no painel (arrastar ou selecionar)."""
        host = get_host(host_id)
        form = await request.form()

        def work() -> Response:
            update: dict[str, Any] = {}
            if "patch_ring" in form:
                try:
                    ring = int(str(form["patch_ring"]))
                except ValueError:
                    ring = -1
                if ring not in (0, 1, 2, 3):
                    raise HTTPException(400, "anel de 0 a 3")
                update["patch_ring"] = ring
            if "patch_mode" in form:
                if form["patch_mode"] not in PATCH_MODES:
                    raise HTTPException(400, "modo inválido")
                update["patch_mode"] = str(form["patch_mode"])
            store.save_host(host.model_copy(update=update))
            mode = PATCH_MODES[update.get("patch_mode", host.patch_mode)]
            label = f"anel {update.get('patch_ring', host.patch_ring)} · {mode}"
            return Response(
                status_code=204,
                headers=toast_headers(f"{host.name}: {label}.", **{"HX-Trigger-After-Settle": "refresh-board"}),
            )

        return await run_in_threadpool(work)

    # ---------------------------------------------------------------- ciclos
    @app.post("/patch/cycles", dependencies=auth_post)
    def cycle_start(request: Request) -> Response:
        user = request.session.get("user", "?")
        cyc = engine.start_patch_cycle(Trigger.MANUAL, user)
        if cyc is None:
            return Response(status_code=409, headers=toast_headers("Já há um ciclo a decorrer.", "warn"))
        msg = cyc.get("note") or "Ciclo iniciado: o anel 0 começa agora."
        return Response(
            status_code=204,
            headers=toast_headers(msg, "ok" if cyc["status"] == "a_decorrer" else "warn", **{"HX-Refresh": "true"}),
        )

    @app.post("/patch/cycles/{cycle_id}/approve/{ring}", dependencies=auth_post)
    def cycle_approve(request: Request, cycle_id: str, ring: int) -> Response:
        if not 0 <= ring <= 3 or not cycles.approve(store, cycle_id, ring, request.session.get("user", "?")):
            return Response(status_code=409, headers=toast_headers("Este anel já não aguarda aprovação.", "warn"))
        engine.advance_patch()
        return Response(status_code=204, headers=toast_headers(f"Anel {ring} aprovado.", **{"HX-Refresh": "true"}))

    @app.post("/patch/cycles/{cycle_id}/cancel", dependencies=auth_post)
    def cycle_cancel(request: Request, cycle_id: str) -> Response:
        if not cycles.cancel(store, cycle_id, request.session.get("user", "?")):
            return Response(
                status_code=409, headers=toast_headers("Não é possível cancelar com um anel a atualizar.", "warn")
            )
        return Response(status_code=204, headers=toast_headers("Ciclo cancelado.", "warn", **{"HX-Refresh": "true"}))

    @app.post("/patch/cycles/{cycle_id}/resume", dependencies=auth_post)
    def cycle_resume(request: Request, cycle_id: str) -> Response:
        if not cycles.resume(store, cycle_id, request.session.get("user", "?")):
            return Response(status_code=409, headers=toast_headers("Não foi possível retomar este ciclo.", "warn"))
        engine.advance_patch()
        return Response(
            status_code=204,
            headers=toast_headers("Ciclo retomado: a repetir o anel que falhou.", **{"HX-Refresh": "true"}),
        )

    # ---------------------------------------------------------------- API dos agentes (sem sessão: token)
    def agent_host(request: Request) -> Host:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else ""
        host = agent.host_for_token(store, token) if token else None
        if host is None:
            audit.note(request, user="agente", outcome="recusado")
            raise HTTPException(401, "token do agente inválido ou revogado")
        agent.touch(
            store,
            host,
            version=request.headers.get("x-agente-versao", ""),
            ip=request.client.host if request.client else "",
        )
        audit.note(request, user=f"agente:{host.name}", target=host.name)
        return host

    async def read_files(request: Request, names: tuple[str, ...]) -> dict[str, bytes]:
        form = await request.form(max_files=8, max_fields=8)
        out: dict[str, bytes] = {}
        for name in names:
            item = form.get(name)
            if item is None:
                continue
            limit = agent.MAX_FILE.get(name, 2_000_000)
            data = await item.read(limit + 1) if isinstance(item, UploadFile) else str(item).encode()
            if len(data) > limit:
                raise HTTPException(413, f"{name} demasiado grande")
            out[name] = data
        return out

    @app.get("/api/agente/politica")
    def agent_policy(request: Request) -> Response:
        host = agent_host(request)
        audit.note(request, skip=True)  # consulta de 15 em 15 min: só as ações ficam no registo
        lines = agent.policy(store, settings, host)
        return PlainTextResponse("".join(f"{k}\t{v}\n" for k, v in lines))

    @app.post("/api/agente/relatorio")
    async def agent_report(request: Request) -> Response:
        host = agent_host(request)
        files = await read_files(request, ("recolha", "pacotes", "lynis", "sbom"))

        def work() -> Response:
            try:
                run = agent.accept_report(store, host, files)
            except VFError as exc:
                raise HTTPException(400, exc.message) from exc
            if run is None:
                return JSONResponse({"erro": "já há um relatório deste servidor a ser avaliado"}, status_code=409)
            engine.ingest_server_report(run.id)
            return JSONResponse({"execucao": run.id}, status_code=202)

        return await run_in_threadpool(work)

    @app.post("/api/agente/atualizacao/{run_id}")
    async def agent_patch_result(request: Request, run_id: str) -> Response:
        host = agent_host(request)
        files = await read_files(request, ("antes", "saida", "depois"))

        def work() -> Response:
            run = agent.accept_patch(store, settings, host, run_id, files)
            if run is None:
                raise HTTPException(404, "esta atualização não está à espera deste servidor")
            engine.advance_patch()
            return JSONResponse({"estado": run.status.value})

        return await run_in_threadpool(work)
