"""Rotas das páginas Inventário (ativos, fontes, certificados → scans, correções para a CMDB) e Radar."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from vulnflux.config import Settings
from vulnflux.conhecidas import servico as conhecidas
from vulnflux.engine import Engine
from vulnflux.inventario import candidatos as cand
from vulnflux.inventario import reconciliar as rec
from vulnflux.inventario import servico as inv
from vulnflux.inventario import vista as vst_ativo
from vulnflux.inventario.conectores import todos
from vulnflux.inventario.modelo import TIPOS
from vulnflux.models import Source, Trigger
from vulnflux.radar import correspondencia as corr
from vulnflux.radar import fontes as rfx
from vulnflux.radar import servico as radar
from vulnflux.store import JsonStore
from vulnflux.web import audit

MAX_LINHAS = 500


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
    def user(request: Request) -> str:
        return str(request.session.get("user") or "")

    def refreshed(msg: str, level: str = "ok") -> Response:
        return Response(status_code=204, headers=toast_headers(msg, level, **{"HX-Refresh": "true"}))

    # ------------------------------------------------------------------ inventário
    @app.get("/inventario/servidores", dependencies=auth)
    def inventario_servidores_pagina(
        request: Request, vista: str = "servidor", q: str = "", ambiente: str = "", filtro: str = ""
    ) -> Response:
        from vulnflux.defender import servico as dfs
        from vulnflux.inventario import unificado as uni

        vista = vista if vista in uni.VISTAS else "servidor"
        filtro = filtro if filtro in uni.FILTROS else ""
        return render(
            request,
            "inventario_servidores.html",
            {
                "m": uni.lista(store, q, ambiente, filtro),
                "vista": vista,
                "q": q,
                "ambiente": ambiente,
                "filtro": filtro,
                "VISTAS": uni.VISTAS,
                "FILTROS": uni.FILTROS,
                "a_correr": engine.busy("inventario"),
                "a_correr_defender": engine.busy("defender"),
                "defender_configurado": dfs.configurado(settings)[0],
                "cmdb_configurada": bool(settings.ucmdb_url),
                "aba": "servidores",
                "so_hosts": settings.inventario_so_hosts,
            },
        )

    @app.get("/inventario/servidor/{host_id}", dependencies=auth)
    def inventario_servidor(request: Request, host_id: str) -> Response:
        from vulnflux import triagem as tri
        from vulnflux.inventario import unificado as uni

        r = uni.servidor(store, host_id)
        if r is None:
            raise HTTPException(404, "Servidor não registado em Hosts")
        triagem = tri.itens(store, settings, host_id)
        cmp = None
        if any(sc["ultimo"] for sc in r["scans"]):  # só depois de um scan: não perguntar ao DefectDojo à toa
            from vulnflux import comparacao_scans

            cmp = comparacao_scans.comparar(store, settings, r["host"])
            cves_scan = set(cmp.get("cves_scan") or [])
            for it in triagem:
                it["scan"] = bool(cves_scan & set(it["cves"]))
        return render(
            request,
            "inventario_servidor.html",
            {
                "r": r,
                "CERTEZA": corr.CERTEZA,
                "aba": "servidores",
                "so_hosts": settings.inventario_so_hosts,
                "triagem": triagem,
                "cmp": cmp,
                "JUSTIFICACOES": tri.JUSTIFICACOES,
                "ESTADOS": tri.ESTADOS,
                "SUGESTOES": tri.SUGESTOES,
            },
        )

    @app.get("/inventario", dependencies=auth)
    def inventario_page(
        request: Request,
        v: str = "ativos",
        tipo: str = "",
        lacuna: str = "",
        q: str = "",
        fonte: str = "",
        estado: str = "",
    ) -> Response:
        if settings.inventario_so_hosts and not request.query_params:
            # só os registados: a vista principal é servidor → SO → componentes
            return RedirectResponse("/inventario/servidores", status_code=303)
        res = inv.resultado(store)
        ativos = res.get("ativos") or []
        t = q.strip().lower()
        filtrados = [
            a
            for a in ativos
            if (not tipo or a["tipo"] == tipo)
            and (not lacuna or lacuna in a["lacunas"])
            and (not fonte or any(rec.familia(f) == fonte for f in a["fontes"]))
            and (not t or t in f"{a['nome']} {a['fqdn']} {' '.join(a['ips'])} {a['so']} {a['dono']}".lower())
        ]
        candidatos = [c for c in res.get("candidatos") or [] if not estado or c["estado"] == estado]
        conectores = [c.descricao() for c in todos(settings, store=store)]
        return render(
            request,
            "inventario.html",
            {
                "v": v if v in ("ativos", "certificados", "servidores", "cmdb", "fontes") else "ativos",
                "aba": v if v in ("ativos", "certificados", "servidores", "cmdb", "fontes") else "ativos",
                "so_hosts": settings.inventario_so_hosts,
                "servidores": [c for c in res.get("servidores") or [] if not estado or c["estado"] == estado],
                "res": res,
                "ativos": filtrados[:MAX_LINHAS],
                "total_filtrados": len(filtrados),
                "f": {"tipo": tipo, "lacuna": lacuna, "q": q, "fonte": fonte, "estado": estado},
                "TIPOS": TIPOS,
                "LACUNAS": rec.LACUNAS,
                "ESTADOS": cand.ESTADOS,
                "candidatos": candidatos,
                "conectores": conectores,
                "conectores_estado": inv.conectores_estado(store),
                "fontes": inv.fontes(store),
                "a_correr": engine.busy("inventario"),
                "em_curso": dict(inv.EM_CURSO),
                "envs": settings.environment_list,
                "escrita": settings.ucmdb_escrita,
                "next_run": next((j["next"] for j in engine.next_runs() if j["id"] == "inventario"), None),
            },
        )

    @app.get("/inventario/ativo/{ativo_id}", dependencies=auth)
    def inventario_ativo(request: Request, ativo_id: str, sw: str = "") -> Response:
        a = next((x for x in inv.resultado(store).get("ativos") or [] if x["id"] == ativo_id), None)
        if a is None:
            raise HTTPException(404, "ativo desconhecido (o inventário pode ter sido recalculado)")
        if a.get("host_id") and not sw:  # um servidor registado: a página única do servidor
            return RedirectResponse(f"/inventario/servidor/{a['host_id']}", status_code=303)
        t = sw.strip().lower()
        software = [s for s in a["software"] if not t or t in f"{s['nome']} {s['fabricante']} {s['versao']}".lower()]
        return render(
            request,
            "inventario_ativo.html",
            {
                "a": a,
                "software": software[:MAX_LINHAS],
                "sw": sw,
                "TIPOS": TIPOS,
                "LACUNAS": rec.LACUNAS,
                "avisos": radar.ativos_afetados(store, ativo_id),
                "conhecidas": conhecidas.do_ativo(store, ativo_id),
                "grupos": vst_ativo.vulnerabilidades_do_ativo(store, ativo_id),
                "CERTEZA": corr.CERTEZA,
                "host": store.get_host(a["host_id"]) if a.get("host_id") else None,
            },
        )

    @app.get("/inventario/correspondencia", dependencies=auth)
    def inventario_correspondencia(request: Request, q: str = "", filtro: str = "") -> Response:
        from vulnflux.conhecidas import identidades as idm

        return render(
            request,
            "inventario_correspondencia.html",
            {
                "m": idm.lista(store, q, filtro),
                "q": q,
                "filtro": filtro,
                "aba": "correspondencia",
                "so_hosts": settings.inventario_so_hosts,
            },
        )

    @app.post("/inventario/correspondencia", dependencies=auth_post)
    async def inventario_correspondencia_mudar(request: Request) -> Response:
        from vulnflux.conhecidas import identidades as idm

        form = await request.form()
        nome, acao, cpe = str(form.get("nome") or ""), str(form.get("acao") or ""), str(form.get("cpe") or "")
        if not nome.strip():
            raise HTTPException(400, "falta o nome do componente")
        if acao == "confirmar":
            try:
                idm.definir(store, nome, cpe, user(request), origem=str(form.get("origem") or "analista"))
            except ValueError as exc:
                return Response(status_code=400, headers=toast_headers(str(exc), "error"))
            msg = f"«{nome}» é {cpe}. Vai ser pesquisado no NVD na próxima procura de vulnerabilidades."
        elif acao == "ignorar":
            idm.ignorar(store, nome, user(request))
            msg = f"«{nome}» não vai ser pesquisado."
        elif acao == "remover":
            idm.remover(store, nome)
            msg = f"«{nome}» volta à tabela do Vigia (ou fica sem identidade)."
        else:
            raise HTTPException(400, "ação desconhecida")
        audit.note(request, target=nome, action=f"correspondência: {acao}", detail=cpe)
        return refreshed(msg)

    @app.post("/inventario/correspondencia/procurar", dependencies=auth_post)
    async def inventario_correspondencia_procurar(request: Request) -> Response:
        import requests as rq

        from vulnflux.conhecidas import identidades as idm

        form = await request.form()
        nome = str(form.get("nome") or "")
        try:
            cands = await run_in_threadpool(
                idm.procurar_nvd, rq.Session(), settings.conhecidas_nvd, nome, settings.nvd_api_key.get_secret_value()
            )
            erro = ""
        except (rq.RequestException, ValueError) as exc:
            cands, erro = [], f"o NVD não respondeu ({exc})"
        return render(request, "_cpe_candidatos.html", {"nome": nome, "cands": cands, "erro": erro})

    @app.post("/triagem", dependencies=auth_post)
    async def triagem_decidir(request: Request) -> Response:
        from vulnflux import triagem as tri

        f = await request.form()
        g = lambda k: str(f.get(k) or "")  # noqa: E731
        try:
            d = await run_in_threadpool(
                tri.decidir,
                store,
                settings,
                g("host_id"),
                g("vid"),
                g("estado"),
                user(request),
                g("justificacao"),
                g("nota"),
                g("ambito") or "servidor",
                g("ate"),
            )
        except tri.Recusada as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        audit.note(
            request,
            target=f"{g('vid')} em {g('host_id')}",
            action=f"triagem: {d['estado']}",
            detail=d.get("justificacao") or d.get("nota") or "",
        )
        extra = " Regra criada para todos os servidores com este componente e versão." if d["ambito"] == "todos" else ""
        # o DefectDojo acompanha a decisão (um verdadeiro entra; um que deixou de o ser fecha)
        todos_hosts = None if d["ambito"] == "todos" else [g("host_id")]
        if engine.trigger_envio_dd(todos_hosts):
            extra += " O DefectDojo é atualizado a seguir."
        return refreshed(f"{g('vid')}: {tri.ESTADOS[d['estado']].lower()}.{extra}")

    @app.post("/triagem/enviar", dependencies=auth_post)
    async def triagem_enviar(request: Request) -> Response:
        if not settings.dd_configured:
            return Response(status_code=409, headers=toast_headers("O DefectDojo não está configurado.", "warn"))
        engine.trigger_envio_dd(None)
        audit.note(request, target="todos os servidores")
        return Response(
            status_code=204,
            headers=toast_headers("A enviar os verdadeiros positivos ao DefectDojo… a página mostra o resultado."),
        )

    @app.get("/inventario/defender", dependencies=auth)
    def inventario_defender_pagina(request: Request) -> Response:
        return RedirectResponse("/inventario/servidores", status_code=303)

    @app.get("/inventario/defender/{host_id}", dependencies=auth)
    def inventario_defender_servidor(request: Request, host_id: str) -> Response:
        return RedirectResponse(f"/inventario/servidor/{host_id}", status_code=303)

    @app.post("/inventario/defender/ler", dependencies=auth_post)
    async def inventario_defender_ler(request: Request) -> Response:
        from vulnflux.defender import servico as dfs

        ok, texto = dfs.configurado(settings)
        if not ok:
            return Response(status_code=409, headers=toast_headers(f"Defender por configurar: {texto}", "warn"))
        audit.note(request, target="defender")
        if engine.via_n8n:
            return request.app.state.pedir_n8n(request, "defender", "Defender (servidores registados)")
        if not engine.trigger_defender():
            return Response(status_code=409, headers=toast_headers("Já há uma leitura do Defender em curso.", "warn"))
        return Response(status_code=204, headers=toast_headers("A ler o Defender… a página atualiza quando acabar."))

    @app.post("/inventario/recolher", dependencies=auth_post)
    async def inventario_recolher(request: Request, so: str = "") -> Response:
        ids = {c.id for c in todos(settings, store=store)}
        if so and so not in ids:
            raise HTTPException(400, "fonte desconhecida")
        if engine.via_n8n:
            if so == "ucmdb":  # só a CMDB: o workflow «CMDB (UCMDB)»
                return request.app.state.pedir_n8n(request, "cmdb", "CMDB (UCMDB)")
            return request.app.state.pedir_n8n(request, "inventario", "Inventário")
        if not engine.trigger_inventario(so or None):
            return Response(status_code=409, headers=toast_headers("Já há uma recolha em curso.", "warn"))
        audit.note(request, target=so or "todas")
        return Response(
            status_code=204,
            headers=toast_headers(
                "A recolher" + (f" de {so}" if so else " de todas as fontes ligadas") + "… a página atualiza sozinha."
            ),
        )

    @app.post("/inventario/ficheiro", dependencies=auth_post)
    async def inventario_ficheiro(request: Request) -> Response:
        form = await request.form()
        up = form.get("ficheiro")
        if up is None or not hasattr(up, "read"):
            return Response(status_code=400, headers=toast_headers("Escolha um ficheiro CSV ou JSON.", "error"))
        conteudo = await up.read()
        try:
            r = await run_in_threadpool(
                inv.importar_ficheiro,
                store,
                settings,
                str(form.get("nome") or ""),
                conteudo,
                str(up.filename or ""),
                str(form.get("tipo") or ""),
            )
        except (ValueError, UnicodeError) as exc:
            return Response(status_code=400, headers=toast_headers(f"Não foi possível importar: {exc}", "error"))
        audit.note(request, target=r["fonte"], detail={"registos": r["registos"]})
        return refreshed(f"{r['registos']} registos importados em {r['fonte']}.")

    @app.post("/inventario/fonte/remover", dependencies=auth_post)
    async def inventario_fonte_remover(request: Request) -> Response:
        fonte = str((await request.form()).get("fonte") or "")
        if not fonte.startswith("ficheiro:"):
            raise HTTPException(400, "só as listas importadas de ficheiro se removem à mão")
        if not await run_in_threadpool(inv.remover_fonte, store, fonte):
            raise HTTPException(404, "fonte desconhecida")
        await run_in_threadpool(inv.reconciliar, store, settings)
        audit.note(request, target=fonte)
        return refreshed(f"{fonte} removida do inventário.")

    @app.post("/inventario/servidores", dependencies=auth_post)
    async def inventario_servidores(request: Request) -> Response:
        form = await request.form()
        nomes = [str(n) for n in form.getlist("nome")]
        if not nomes:
            return Response(status_code=400, headers=toast_headers("Escolha pelo menos um servidor.", "warn"))
        wpscan = form.get("wpscan") == "1"
        feitos = await run_in_threadpool(
            inv.acrescentar_servidores, store, nomes, str(form.get("ambiente") or ""), wpscan, user(request)
        )
        if feitos and wpscan:
            engine.trigger_wp_detect([h.id for h in store.list_hosts() if h.name in feitos])
        await run_in_threadpool(inv.reconciliar, store, settings)
        audit.note(request, target=", ".join(feitos)[:300], detail={"n": len(feitos)})
        return refreshed(f"{len(feitos)} servidor(es) acrescentados com o Greenbone ligado.")

    @app.post("/inventario/candidatos", dependencies=auth_post)
    async def inventario_candidatos(request: Request) -> Response:
        form = await request.form()
        nomes = [str(n) for n in form.getlist("nome")]
        if not nomes:
            return Response(status_code=400, headers=toast_headers("Escolha pelo menos um nome.", "warn"))
        feitos = await run_in_threadpool(
            inv.acrescentar_candidatos,
            store,
            nomes,
            str(form.get("ambiente") or ""),
            form.get("greenbone") == "1",
            user(request),
        )
        if feitos:
            engine.trigger_wp_detect([h.id for h in store.list_hosts() if h.name in feitos])
        await run_in_threadpool(inv.reconciliar, store, settings)
        audit.note(request, target=", ".join(feitos)[:300], detail={"n": len(feitos)})
        return refreshed(f"{len(feitos)} host(s) acrescentados; a deteção WordPress decide onde corre o WPScan.")

    @app.post("/inventario/propostas/{pid}", dependencies=auth_post)
    async def inventario_proposta(request: Request, pid: str) -> Response:
        aplicar = str((await request.form()).get("acao") or "") == "aplicar"
        try:
            d = await run_in_threadpool(inv.decidir, store, settings, pid, aplicar, user(request))
        except ValueError as exc:
            return Response(status_code=400, headers=toast_headers(str(exc), "error"))
        audit.note(request, target=pid, detail={"estado": d["estado"], "resposta": d.get("detalhe", "")})
        return refreshed("Aplicada na UCMDB." if aplicar else "Proposta rejeitada.")

    @app.get("/inventario/cmdb.csv", dependencies=auth)
    def inventario_cmdb_csv(request: Request) -> Response:
        audit.note(request, target="propostas")
        return PlainTextResponse(
            inv.exportar_propostas_csv(store),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="correcoes-cmdb.csv"'},
        )

    @app.get("/inventario/ativos.csv", dependencies=auth)
    def inventario_ativos_csv(request: Request) -> Response:
        audit.note(request, target="ativos")
        return PlainTextResponse(
            inv.exportar_ativos_csv(store),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="inventario.csv"'},
        )

    # ------------------------------------------------------------------ radar
    def radar_ctx(filtro: str, dias: int, q: str) -> dict[str, Any]:
        filtro = filtro if filtro in radar.FILTROS else "afetam"
        dias = dias if dias in (1, 7, 30) else 1
        return {
            "r": radar.consultar(store, filtro, dias, q),
            "filtro": filtro,
            "dias": dias,
            "q": q,
            "FILTROS": radar.FILTROS,
            "CERTEZA": corr.CERTEZA,
        }

    @app.get("/radar", dependencies=auth)
    def radar_page(request: Request, filtro: str = "afetam", dias: int = 1, q: str = "") -> Response:
        nomes = ["KEV (CISA)", "CVE List", "EUVD", "GitHub"] + [n for n, _ in rfx.rss_lista(settings.radar_rss)]
        return render(
            request,
            "radar.html",
            {
                **radar_ctx(filtro, dias, q),
                "fontes": store.get_state("radar.fontes", {}) or {},
                "nomes_fontes": nomes,
                "ronda": store.get_state("radar.ronda", {}) or {},
                "a_correr": bool(radar.A_CORRER["desde"]) or engine.busy("radar"),
                "inventario_em": inv.resultado(store).get("gerado_em"),
                "ativos_n": len(inv.resultado(store).get("ativos") or []),
                "metricas": radar.metricas(store),
            },
        )

    @app.get("/radar/lista", dependencies=auth)
    def radar_lista(request: Request, filtro: str = "afetam", dias: int = 1, q: str = "") -> Response:
        return render(request, "partials/radar_lista.html", radar_ctx(filtro, dias, q))

    # ------------------------------------------------------------------ radar → já conhecidas
    @app.get("/radar/conhecidas", dependencies=auth)
    def radar_conhecidas(request: Request, filtro: str = "todas", q: str = "") -> Response:
        filtro = filtro if filtro in conhecidas.FILTROS else "todas"
        a_correr = conhecidas.A_CORRER["passo"] if conhecidas.A_CORRER["desde"] else ""
        return render(
            request,
            "conhecidas.html",
            {
                "r": conhecidas.consultar(store, filtro, q),
                "filtro": filtro,
                "q": q,
                "FILTROS": conhecidas.FILTROS,
                "CERTEZA": corr.CERTEZA,
                "a_correr": a_correr or ("a começar" if engine.busy("conhecidas") else ""),
            },
        )

    @app.post("/radar/conhecidas/atualizar", dependencies=auth_post)
    async def radar_conhecidas_atualizar(request: Request) -> Response:
        if not engine.trigger_conhecidas():
            return Response(status_code=409, headers=toast_headers("Já está a correr.", "warn"))
        audit.note(request, target="conhecidas")
        return Response(
            status_code=204,
            headers=toast_headers(
                "A procurar as vulnerabilidades já conhecidas do inventário… atualize a página daqui a pouco."
            ),
        )

    @app.post("/radar/ronda", dependencies=auth_post)
    async def radar_ronda(request: Request) -> Response:
        if engine.via_n8n:
            return request.app.state.pedir_n8n(request, "radar", "Radar")
        if not engine.trigger_radar():
            return Response(status_code=409, headers=toast_headers("Já há uma ronda em curso.", "warn"))
        return Response(status_code=204, headers=toast_headers("A consultar as fontes… a lista atualiza sozinha."))

    @app.post("/radar/verificar/{aviso_id}", dependencies=auth_post)
    async def radar_verificar(request: Request, aviso_id: str) -> Response:
        a = radar.avisos(store).get(aviso_id)
        if a is None:
            raise HTTPException(404, "aviso desconhecido")
        feitos: list[str] = []
        for m in a.get("afeta") or []:
            h = store.get_host(m["host_id"]) if m.get("host_id") else None
            if h is None or not h.enabled:
                continue
            if h.server_enabled:
                engine.request_server_reports([h.id])
                feitos.append(f"{h.name} (agente)")
            if h.greenbone_enabled:
                engine.trigger_greenbone_batch(Trigger.MANUAL, [h.id])
                feitos.append(f"{h.name} (Greenbone)")
            if h.source_enabled(Source.WPSCAN):
                engine.run_host(h, Source.WPSCAN)
                feitos.append(f"{h.name} (WPScan)")
        audit.note(request, target=aviso_id, detail={"verificacoes": feitos[:50]})
        if not feitos:
            return Response(
                status_code=400,
                headers=toast_headers(
                    "Nenhum ativo afetado está no Vigia com scans ligados: acrescente-o em Hosts.", "warn"
                ),
            )
        return Response(
            status_code=204,
            headers=toast_headers(f"Verificação pedida: {', '.join(feitos[:6])}" + ("…" if len(feitos) > 6 else "")),
        )
