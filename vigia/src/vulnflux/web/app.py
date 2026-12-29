"""Aplicação web (FastAPI + Jinja2 + HTMX). Sem build de frontend: HTML, CSS e JS simples."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from vulnflux import __version__
from vulnflux.collectors.wpscan_tokens import UNLIMITED, TokenPool
from vulnflux.config import Settings, get_settings
from vulnflux.engine import Engine
from vulnflux.errors import ERROR_LABELS, ErrorKind, VFError
from vulnflux.hosts import PATCH_MODES, HostValidationError, host_from_form, parse_bulk
from vulnflux.models import Host, RunStatus, Source, utcnow
from vulnflux.risk.context import CRITICALITY, DATA_CLASS, EXPOSURE
from vulnflux.risk.feeds import FEED_NAMES, FeedCache
from vulnflux.risk.score import CLASS_HELP as RISK_CLASS_HELP
from vulnflux.risk.score import CLASSES as RISK_CLASSES
from vulnflux.risk.score import CRITICALITY_FACTOR as RISK_CRITICALITY
from vulnflux.risk.score import EXPLOIT_LEVEL as RISK_EXPLOIT
from vulnflux.risk.score import EXPOSURE_FACTOR as RISK_EXPOSURE
from vulnflux.risk.score import MODEL as RISK_MODEL
from vulnflux.risk.score import W_CVSS, W_EPSS, W_EXPLOIT, W_KEV
from vulnflux.status import build_status
from vulnflux.store import DuplicateHostError, JsonStore
from vulnflux.web import audit, briefing
from vulnflux.web.identidade import IdentidadeProxy, SessoesRevogadas
from vulnflux.web.security import (
    BodyLimit,
    LoginRequired,
    LoginThrottle,
    ProxyCheck,
    SecurityHeaders,
    check_credentials,
    csrf_token,
    login_redirect,
    require_user,
    safe_equal,
    safe_next,
    verify_csrf,
)

log = logging.getLogger(__name__)
RISK_W = (W_CVSS, W_EPSS, W_EXPLOIT, W_KEV)
HERE = Path(__file__).parent
PAGE_SIZE = 50


# ---------------------------------------------------------------------------
# Filtros de template
# ---------------------------------------------------------------------------


# Nome visível do produto (o pacote, as variáveis VF_* e as imagens continuam a chamar-se vulnflux).
PRODUCT_NAME = "Vigia"

# Nome legível de cada ação no registo de auditoria (o grupo "alvo" vai para o campo target)
AUDIT_LABELS = audit.labels(
    (r"^/login$", "login"),
    (r"^/logout$", "logout"),
    (r"^/hosts$", "host criado"),
    (r"^/hosts/bulk$", "hosts importados"),
    (r"^/hosts/export\.json$", "hosts exportados"),
    (r"^/hosts/remover$", "hosts apagados"),
    (r"^/hosts/etiquetar$", "hosts etiquetados"),
    (r"^/hosts/(?P<alvo>[^/]+)/toggle$", "host ligado/desligado"),
    (r"^/hosts/(?P<alvo>[^/]+)/delete$", "host apagado"),
    (r"^/hosts/(?P<alvo>[^/]+)/run/(?P<fonte>[^/]+)$", "análise lançada"),
    (r"^/hosts/(?P<alvo>[^/]+)$", "host alterado"),
    (r"^/settings/agenda$", "agenda alterada"),
    (r"^/actions/risk$", "prioridades recalculadas"),
    (r"^/inventario/recolher$", "inventário recolhido"),
    (r"^/inventario/defender/ler$", "Defender lido (servidores registados)"),
    (r"^/inventario/correspondencia$", "identidade de componente mudada"),
    (r"^/triagem$", "vulnerabilidade triada"),
    (r"^/triagem/enviar$", "verdadeiros positivos enviados ao DefectDojo"),
    (r"^/inventario/correspondencia/procurar$", "CPE procurado no NVD"),
    (r"^/inventario/ficheiro$", "lista importada no inventário"),
    (r"^/inventario/fonte/remover$", "lista removida do inventário"),
    (r"^/inventario/candidatos$", "nomes dos certificados acrescentados aos hosts"),
    (r"^/inventario/propostas/(?P<alvo>[^/]+)$", "correção para a CMDB decidida"),
    (r"^/inventario/cmdb\.csv$", "correções para a CMDB exportadas"),
    (r"^/inventario/ativos\.csv$", "inventário exportado"),
    (r"^/radar/ronda$", "ronda do radar lançada"),
    (r"^/radar/verificar/(?P<alvo>[^/]+)$", "verificação pedida a partir do radar"),
    (r"^/actions/wordpress/detect$", "deteção WordPress lançada"),
    (r"^/actions/wordpress/(?P<alvo>[^/]+)/ativar$", "WPScan ativado"),
    (r"^/actions/wordpress/(?P<alvo>[^/]+)/desativar$", "WPScan desativado"),
    (r"^/actions/watch/test$", "alerta de teste enviado"),
    (r"^/actions/watch$", "vigilante lançado"),
    (r"^/actions/health$", "verificação de saúde"),
    (r"^/actions/batch/(?P<alvo>[^/]+)$", "lote lançado"),
    (r"^/servers/(?P<alvo>[^/]+)/check$", "relatório pedido ao agente"),
    (r"^/actions/servers/check$", "relatório pedido a todos os agentes"),
    (r"^/servers/(?P<alvo>[^/]+)/agente$", "token do agente gerado"),
    (r"^/servers/(?P<alvo>[^/]+)/agente/revogar$", "token do agente revogado"),
    (r"^/servers/agente/instalar\.sh$", "instalador do agente descarregado"),
    (r"^/api/agente/politica$", "consulta do agente"),
    (r"^/api/automatismos/_falha$", "falha de um automatismo (n8n)"),
    (r"^/api/automatismos/(?P<alvo>[^/]+)$", "automatismo pedido"),
    (r"^/api/agente/relatorio$", "relatório do agente recebido"),
    (r"^/api/agente/atualizacao/(?P<alvo>[^/]+)$", "resultado de atualização recebido"),
    (r"^/servers/(?P<alvo>[^/]+)/ring$", "anel de patches alterado"),
    (r"^/patch/cycles$", "ciclo de patches criado"),
    (r"^/patch/cycles/(?P<alvo>[^/]+)/approve/", "anel de patches aprovado"),
    (r"^/patch/cycles/(?P<alvo>[^/]+)/cancel$", "ciclo de patches cancelado"),
    (r"^/patch/cycles/(?P<alvo>[^/]+)/resume$", "ciclo de patches retomado"),
    (r"^/perimetro/dominios$", "domínio adicionado ao perímetro"),
    (r"^/perimetro/redes$", "rede adicionada ao perímetro"),
    (r"^/perimetro/dominio/(?P<alvo>[^/]+)/remover$", "domínio removido do perímetro"),
    (r"^/perimetro/rede/(?P<alvo>[^/]+)/remover$", "rede removida do perímetro"),
    (r"^/perimetro/identificadores$", "identificadores do perímetro alterados"),
    (r"^/perimetro/sugestoes/(?P<alvo>[^/]+)/aceitar$", "sugestão do perímetro aceite"),
    (r"^/perimetro/sugestoes/(?P<alvo>[^/]+)/rejeitar$", "sugestão do perímetro rejeitada"),
    (r"^/perimetro/descobrir$", "descoberta do perímetro lançada"),
    (r"^/perimetro/reavaliar$", "exposição reavaliada"),
    (r"^/auditoria/exportar", "auditoria exportada"),
)


def asset_version(static_dir: Path) -> str:
    """Impressão digital dos ficheiros estáticos: muda sempre que o CSS ou o JS mudam.

    Vai no ?v= dos <link> e <script>. Com o número da versão da aplicação, um browser que já tinha o
    CSS em cache continuava a usar o antigo depois de uma atualização (páginas novas com estilos velhos).
    """
    digest = hashlib.sha256()
    for path in sorted(static_dir.rglob("*")):
        if path.is_file() and path.suffix in (".css", ".js"):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def _make_filters(settings: Settings) -> dict[str, Any]:
    tz = ZoneInfo(settings.timezone)

    def to_dt(value: Any) -> datetime | None:
        if value is None or value == "":
            return None
        if isinstance(value, str):
            try:
                value = datetime.fromisoformat(value)
            except ValueError:
                return None
        if isinstance(value, datetime) and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value

    def dt(value: Any, fmt: str = "%d/%m/%Y %H:%M") -> str:
        d = to_dt(value)
        return d.astimezone(tz).strftime(fmt) if d else "—"

    def ago(value: Any) -> str:
        d = to_dt(value)
        if not d:
            return "nunca"
        secs = (datetime.now(UTC) - d).total_seconds()
        future = secs < 0
        secs = abs(secs)
        if secs < 60:
            text = "segundos"
        elif secs < 3600:
            text = f"{int(secs // 60)} min"
        elif secs < 86400:
            text = f"{int(secs // 3600)} h"
        elif secs < 86400 * 60:
            text = f"{int(secs // 86400)} d"
        else:
            return dt(d, "%d/%m/%Y")
        return f"daqui a {text}" if future else f"há {text}"

    def duration(seconds: float | None) -> str:
        if seconds is None:
            return "—"
        seconds = int(seconds)
        if seconds < 60:
            return f"{seconds}s"
        if seconds < 3600:
            return f"{seconds // 60}m {seconds % 60:02d}s"
        return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"

    return {
        "dt": dt,
        "ago": ago,
        "duration": duration,
        "tojson_pretty": lambda v: json.dumps(v, indent=2, ensure_ascii=False, default=str),
    }


# ---------------------------------------------------------------------------
# Fábrica da aplicação
# ---------------------------------------------------------------------------


def create_app(
    settings: Settings | None = None,
    store: JsonStore | None = None,
    engine: Engine | None = None,
    *,
    start_engine: bool = True,
) -> FastAPI:
    settings = settings or get_settings()
    store = store or JsonStore(settings.data_dir)
    engine = engine or Engine(settings, store, start_scheduler=start_engine)

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # noqa: ANN202
        from vulnflux.inventario import servico as inv_servico

        try:  # o inventário guardado segue já as opções atuais (ex.: só os hosts registados)
            inv_servico.aplicar_opcoes(store, settings)
        except Exception:  # nunca impede o arranque
            logging.getLogger(__name__).exception("inventário: aplicar as opções ao arrancar")
        engine.start()
        yield
        engine.shutdown()

    app = FastAPI(title="VulnFlux", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.revogacoes = SessoesRevogadas(settings.data_dir / "sessoes_terminadas.json")
    app.state.settings, app.state.store, app.state.engine = settings, store, engine
    throttle = LoginThrottle()
    proxy_check = ProxyCheck("VF_FORWARDED_ALLOW_IPS")

    audit_log = audit.AuditLog(settings.data_dir / "auditoria", "vigia", settings.audit_syslog)
    app.state.audit = audit_log
    app.add_middleware(SecurityHeaders, hsts=settings.cookie_secure)
    # /api/n8n: as respostas que o n8n trouxe (o feed do Metasploit, o deltaLog…) e os reports dos scans; só com
    # o token dos automatismos e nunca pela entrada
    app.add_middleware(BodyLimit, max_bytes=1_000_000, overrides={"/api/agente/": 25_000_000, "/api/n8n/": 450_000_000})
    # Dentro da sessão (adicionado antes dela): vê o utilizador depois de a rota correr
    app.add_middleware(
        audit.AuditMiddleware,
        audit=audit_log,
        table=AUDIT_LABELS,
        sensitive_get=(
            "/hosts/export.json",
            "/auditoria/exportar",
            "/servers/agente/instalar.sh",
            "/api/agente/politica",
        ),
    )
    # Entrada única (Entra ID pela entrada, modo proxy): por dentro da sessão, por fora da auditoria
    app.add_middleware(
        IdentidadeProxy,
        modo=settings.auth_modo,
        segredo=lambda: settings.entrada_segredo.get_secret_value(),
        horas=settings.session_hours,
        grupo_escrita=settings.auth_grupo_escrita,
        isentos=("/api/", "/servers/agente/"),
    )
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.resolved_secret_key(),
        session_cookie="vulnflux_session",
        max_age=settings.session_hours * 3600,
        same_site="strict",
        https_only=settings.cookie_secure,
    )
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters.update(_make_filters(settings))
    templates.env.globals.update(
        wave_path=briefing.wave_path,
        PRODUCT=PRODUCT_NAME,
        PORTAL_URL=settings.portal_url,
        Source=Source,
        RunStatus=RunStatus,
        ErrorKind=ErrorKind,
        ERROR_LABELS=ERROR_LABELS,
        settings=settings,
        app_version=__version__,
        asset_v=asset_version(HERE / "static"),
        CRITICALITY=CRITICALITY,
        EXPOSURE=EXPOSURE,
        DATA_CLASS=DATA_CLASS,
        UNLIMITED=UNLIMITED,
        PATCH_MODES=PATCH_MODES,
    )

    def render(
        request: Request,
        name: str,
        ctx: dict[str, Any] | None = None,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HTMLResponse:
        context = {
            "request": request,
            "csrf": csrf_token(request),
            "user": request.session.get("user"),
            "flashes": request.session.pop("flash", []),
            "health": store.get_state("health", {}) or {},
            "path": request.url.path,
        }
        context.update(ctx or {})
        return templates.TemplateResponse(request, name, context, status_code=status_code, headers=headers)

    def flash(request: Request, message: str, level: str = "ok") -> None:
        request.session.setdefault("flash", []).append({"message": message, "level": level})

    def toast_headers(message: str, level: str = "ok", **extra: str) -> dict[str, str]:
        headers = {"HX-Trigger": json.dumps({"toast": {"message": message, "level": level}})}
        headers.update(extra)
        return headers

    def pedir_n8n(request: Request, aid: str, o_que: str, dados: dict[str, Any] | None = None) -> Response:
        """Com o n8n a mandar, os botões pedem o workflow em vez de correr aqui."""
        ok, detalhe = engine.pedir_n8n(aid, {"por": getattr(request.state, "user", "") or "", **(dados or {})})
        if not ok:
            return Response(status_code=502, headers=toast_headers(f"{o_que}: {detalhe}.", "error"))
        return Response(
            status_code=204,
            headers=toast_headers(f"{o_que}: pedido ao n8n. O resultado chega aqui quando o workflow acabar."),
        )

    app.state.pedir_n8n = pedir_n8n

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, exc: LoginRequired) -> Response:
        return login_redirect(request, exc.next_url)

    @app.exception_handler(HTTPException)
    async def _http_error(request: Request, exc: HTTPException) -> Response:
        if request.headers.get("hx-request"):
            return Response(status_code=exc.status_code, headers=toast_headers(str(exc.detail), "error"))
        if exc.status_code == 404:
            return render(request, "error.html", {"code": 404, "message": "Página não encontrada"}, status_code=404)
        return render(
            request, "error.html", {"code": exc.status_code, "message": exc.detail}, status_code=exc.status_code
        )

    auth = [Depends(require_user)]
    auth_post = [Depends(require_user), Depends(verify_csrf)]

    def get_host_or_404(host_id: str) -> Host:
        host = store.get_host(host_id)
        if host is None:
            raise HTTPException(404, "Host não encontrado")
        return host

    # ------------------------------------------------------------------ saúde
    @app.get("/healthz", include_in_schema=False)
    def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok", "time": utcnow().isoformat()})

    def _bearer_denied(request: Request, expected: str, variable: str) -> JSONResponse | None:
        """None se o pedido traz o token certo; senão a resposta de recusa (404 se o endpoint está desligado)."""
        if not expected:
            return JSONResponse({"error": f"desligado: define {variable}"}, status_code=404)
        supplied = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not supplied or not safe_equal(supplied, expected):
            return JSONResponse({"error": "token inválido"}, status_code=401)
        return None

    @app.get("/api/status", include_in_schema=False)
    def api_status(request: Request) -> JSONResponse:
        """Contrato soc-status/1 para o Portal SOC (Authorization: Bearer <VF_STATUS_TOKEN>)."""
        denied = _bearer_denied(request, settings.status_token.get_secret_value(), "VF_STATUS_TOKEN")
        if denied:
            return denied
        return JSONResponse(build_status(settings, store, engine.next_runs(), engine.schedule_errors))

    # ------------------------------------------------------------------ automatismos (n8n)
    @app.get("/api/automatismos", include_in_schema=False)
    def api_automatismos(request: Request) -> JSONResponse:
        """Lista dos automatismos, a agenda de partida e o último pedido de cada um (para o n8n e o CI)."""
        from vulnflux import automatismos as auto

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        ult = auto.ultimos(store)
        return JSONResponse(
            {
                "agendador": settings.agendador,
                "automatismos": [
                    {
                        "id": a.id,
                        "nome": a.nome,
                        "descricao": a.descricao,
                        "agenda": a.cron,
                        "ativo": a.ativo,
                        "ultimo": ult.get(a.id),
                    }
                    for a in auto.registo(engine).values()
                ],
                "falhas": (store.get_state("automatismos.falhas", []) or [])[-20:],
            }
        )

    @app.post("/api/automatismos/_falha", include_in_schema=False)
    async def api_automatismo_falha(request: Request) -> JSONResponse:
        """O workflow de falhas do n8n avisa aqui: fica registado e segue para o SIEM como evento."""
        from vulnflux import automatismos as auto
        from vulnflux import events

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        try:
            body = await request.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        info = {k: str(body.get(k) or "")[:300] for k in ("workflow", "workflow_id", "execucao", "url", "erro", "no")}
        info["em"] = utcnow().isoformat()
        falhas = (store.get_state("automatismos.falhas", []) or [])[-199:]
        store.set_state("automatismos.falhas", [*falhas, info])
        aid = next((a.id for a in auto.registo(engine).values() if info["workflow"].endswith(a.nome)), "")
        if aid:
            auto.registar(store, aid, "erro", "n8n", info["erro"])
        ev = events._event(
            "automatismo",
            "high",
            f"Automatismo falhou no n8n: {info['workflow'] or '?'}",
            data={"automatismo": info},
            category="process",
            settings=settings,
        )
        await run_in_threadpool(events.emit, store, settings, f"n8n:{info['workflow_id']}:{info['execucao']}", ev)
        return JSONResponse({"registado": True})

    @app.post("/api/automatismos/{aid}", include_in_schema=False)
    async def api_automatismo(request: Request, aid: str) -> JSONResponse:
        """Um workflow do n8n pede para correr um automatismo agora (Authorization: Bearer <token>)."""
        from vulnflux import automatismos as auto

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        por = (request.headers.get("x-automatismo-por") or "api")[:30]
        r = await run_in_threadpool(auto.correr, engine, aid, por)
        status = {"desconhecido": 404, "erro": 500}.get(r["resultado"], 200)
        return JSONResponse(r, status_code=status)

    @app.get("/api/automatismos/{aid}/execucoes/{eid}", include_in_schema=False)
    def api_automatismo_execucao(request: Request, aid: str, eid: str) -> JSONResponse:
        """Onde está uma execução pedida pelo n8n; quando acaba, o resultado real (resumo, itens, DefectDojo)."""
        from vulnflux import automatismos as auto

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        r = auto.estado(engine, aid, eid)
        if r is None:
            return JSONResponse({"erro": "execução desconhecida"}, status_code=404)
        return JSONResponse(r)

    # ------------------------------------------------------------------ ponte com o n8n (vulnflux/ponte.py)
    @app.post("/api/n8n/scans/{fonte}/plano", include_in_schema=False)
    async def api_scans_plano(request: Request, fonte: str) -> JSONResponse:
        """Que hosts analisar agora (cria as execuções, em fila); o n8n pede cada scan ao serviço de scanners."""
        from vulnflux import pipeline
        from vulnflux.models import Trigger

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        if fonte == "wp_detect":
            hosts = [h.model_dump(mode="json") for h in store.list_hosts() if h.enabled and not h.passivo]
            return JSONResponse({"fonte": fonte, "hosts": hosts})
        try:
            pedido = await request.json()
        except ValueError:
            pedido = {}
        so = pedido.get("host_ids") if isinstance(pedido, dict) and isinstance(pedido.get("host_ids"), list) else None
        # execuções que um workflow começou e nunca entregou (n8n parado a meio): não bloqueiam o plano seguinte
        fonte_src = Source.GREENBONE if fonte == "greenbone" else Source.WPSCAN
        horas = 24 if fonte == "greenbone" else 8
        for r_ in store.list_runs(source=fonte_src, statuses=[RunStatus.QUEUED, RunStatus.RUNNING]):
            if (utcnow() - r_.created_at).total_seconds() > horas * 3600:
                r_.status, r_.finished_at = RunStatus.INTERRUPTED, utcnow()
                r_.error_message = f"o workflow do n8n não entregou o resultado em {horas} h"
                store.save_run(r_)
        if fonte in ("wpscan", "wpscan_completo"):
            perfil = "completo" if fonte == "wpscan_completo" else None
            if so:  # um host pedido no Vigia (botão no host)
                ids = []
                for h in [store.get_host(str(i)) for i in so]:
                    run_ = pipeline.create_run(store, h, Source.WPSCAN, Trigger.MANUAL) if h else None
                    if run_:
                        ids.append(run_.id)
            else:
                ids = await run_in_threadpool(pipeline.plan_wpscan_batch, store, settings, Trigger.SCHEDULE)
        elif fonte == "greenbone":
            trig = Trigger.MANUAL if so else Trigger.SCHEDULE
            ids = await run_in_threadpool(
                pipeline.plan_greenbone_batch, store, trig, [str(i) for i in so] if so else None
            )
            perfil = None
        else:
            return JSONResponse({"erro": "fonte desconhecida"}, status_code=404)
        store.set_state(f"n8n.scans.{fonte}", ids)
        runs = []
        for rid in ids:
            r = store.get_run(rid)
            h = store.get_host(r.host_id) if r else None
            if r and h:
                runs.append({"run_id": rid, "host": h.model_dump(mode="json"), "perfil": perfil})
        return JSONResponse({"fonte": fonte, "runs": runs, "total": len(runs)})

    @app.post("/api/n8n/scans/inicio", include_in_schema=False)
    async def api_scans_inicio(request: Request) -> JSONResponse:
        """O n8n começou o scan deste host no serviço de scanners: a execução passa a "a correr" no Vigia."""
        from vulnflux import pipeline
        from vulnflux.models import Step, StepStatus

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        b = await request.json()
        run = store.get_run(str((b or {}).get("run_id") or ""))
        if run is None:
            return JSONResponse({"erro": "execução desconhecida"}, status_code=404)
        if not run.status.finished:
            rec = pipeline.RunRecorder(store, run, settings)
            rec.start()
            run.steps.append(Step(name="Scanners · a analisar", status=StepStatus.RUNNING, started_at=utcnow()))
            rec.save()
        return JSONResponse({"run_id": run.id, "estado": run.status.value})

    @app.post("/api/n8n/scans/resultado", include_in_schema=False)
    async def api_scans_resultado(request: Request) -> JSONResponse:
        """O resultado de um scan (do serviço de scanners): o Vigia regista e importa no DefectDojo."""
        from vulnflux import scanners

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        b = await request.json()
        if not isinstance(b, dict) or not b.get("run_id") or not isinstance(b.get("run"), dict):
            return JSONResponse({"erro": "esperava {run_id, run}"}, status_code=400)
        r = await run_in_threadpool(scanners.importar, store, settings, str(b["run_id"]), b["run"])
        if r is None:
            return JSONResponse({"erro": "execução desconhecida"}, status_code=404)
        return JSONResponse(
            {
                "run_id": r.id,
                "host": r.host_name,
                "estado": r.status.value,
                "findings": r.findings_total,
                "defectdojo": r.stats.get("dd") or {},
                "erro": r.error_message or "",
            }
        )

    @app.post("/api/n8n/scans/wp_detect/resultado", include_in_schema=False)
    async def api_scans_wp_detect(request: Request) -> JSONResponse:
        """Que hosts são WordPress (verificado pelo serviço de scanners)."""
        from vulnflux.wordpress import detect

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        b = await request.json()
        res = b.get("resultados") if isinstance(b, dict) else None
        if not isinstance(res, dict):
            return JSONResponse({"erro": "esperava {resumo, resultados}"}, status_code=400)
        conhecidos = {h.id for h in store.list_hosts()}
        with store.locked():
            dados = store.get_state(detect.STATE_KEY, {}) or {}
            dados.update({k: v for k, v in res.items() if k in conhecidos and isinstance(v, dict)})
            store.set_state(detect.STATE_KEY, dados)
        store.set_state("wp_detect_last", b.get("resumo") or {})
        return JSONResponse({"guardados": len(res)})

    @app.get("/api/n8n/inventario/config", include_in_schema=False)
    def api_ponte_inventario_config(request: Request) -> JSONResponse:
        """O que o workflow do inventário lê (fontes ligadas, endereços; as credenciais estão no n8n)."""
        from vulnflux.inventario import servico as inv

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        return JSONResponse(inv.config_n8n(settings, store))

    @app.post("/api/n8n/inventario/ad", include_in_schema=False)
    async def api_ponte_inventario_ad(request: Request) -> JSONResponse:
        """As entradas da AD que o n8n leu (nó LDAP, só leitura): {"entradas": [...]}."""
        from vulnflux.inventario import servico as inv

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        try:
            body = await request.json()
        except ValueError:
            body = {}
        entradas = body.get("entradas") if isinstance(body, dict) else None
        if not isinstance(entradas, list):
            return JSONResponse({"erro": 'esperava {"entradas": [...]}'}, status_code=400)
        n = await run_in_threadpool(inv.receber_ad, store, settings, [e for e in entradas if isinstance(e, dict)])
        return JSONResponse({"computadores": n})

    @app.post("/api/n8n/{tarefa}/pedidos", include_in_schema=False)
    async def api_ponte_pedidos(request: Request, tarefa: str) -> JSONResponse:
        """O que o n8n tem de ir buscar lá fora para esta tarefa ({"recomecar": true} no início)."""
        from vulnflux import ponte

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        try:
            body = await request.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        grupo = str(body["grupo"]) if body.get("grupo") in ("geral", "defender") else None
        try:
            r = await run_in_threadpool(
                ponte.pedidos, store, settings, tarefa, recomecar=bool(body.get("recomecar")), grupo=grupo
            )
        except (KeyError, ValueError):
            return JSONResponse({"erro": "tarefa desconhecida"}, status_code=404)
        return JSONResponse(r)

    @app.post("/api/n8n/{tarefa}/respostas", include_in_schema=False)
    async def api_ponte_resposta(request: Request, tarefa: str) -> JSONResponse:
        """Uma resposta trazida pelo n8n: o corpo tal como veio; chave, estado e cabeçalhos em X-Ponte-*."""
        from urllib.parse import unquote

        from vulnflux import ponte

        denied = _bearer_denied(request, settings.automatismos_token.get_secret_value(), "VF_AUTOMATISMOS_TOKEN")
        if denied:
            return denied
        if tarefa not in ponte.SONDAS:
            return JSONResponse({"erro": "tarefa desconhecida"}, status_code=404)
        chave = request.headers.get("x-ponte-chave", "")
        try:
            estado = int(request.headers.get("x-ponte-estado") or 0)
            cab = json.loads(unquote(request.headers.get("x-ponte-cabecalhos") or "{}") or "{}")
        except ValueError:
            return JSONResponse({"erro": "cabeçalhos X-Ponte-* inválidos"}, status_code=400)
        corpo = await request.body()
        if estado == 0:  # o n8n não conseguiu obter: o corpo é a descrição do erro, não a resposta
            erro = unquote(request.headers.get("x-ponte-erro") or "")
            if not erro and "json" in (request.headers.get("content-type") or ""):
                try:
                    erro = str((json.loads(corpo or b"{}") or {}).get("erro") or "")
                except (ValueError, AttributeError):
                    erro = ""
            corpo = b""
            if isinstance(cab, dict):
                cab = {**cab, "erro": erro[:500]} if erro else cab
        try:
            r = await run_in_threadpool(
                ponte.Respostas(settings, tarefa).guardar, chave, estado, cab if isinstance(cab, dict) else {}, corpo
            )
        except KeyError as exc:
            return JSONResponse({"erro": str(exc)}, status_code=409)
        except ValueError as exc:
            return JSONResponse({"erro": str(exc)}, status_code=413)
        return JSONResponse(r)

    def _token_ok(request: Request) -> JSONResponse | None:
        # Token próprio: a lista de vulnerabilidades exploráveis por host não é dada a quem só lê o estado.
        return _bearer_denied(request, settings.exposure_token.get_secret_value(), "VF_EXPOSURE_TOKEN")

    @app.get("/api/exposure", include_in_schema=False)
    def api_exposure(request: Request, formato: str = "json") -> Response:
        """Exposição atual (P1, P2 e KEV por host) para a watchlist / reference set do SIEM.

        Authorization: Bearer <VF_EXPOSURE_TOKEN> (diferente do token de estado do portal).

        O SIEM cruza esta lista com os alertas de WAF, IDS e EDR: uma tentativa de exploração
        contra um host que tem mesmo essa vulnerabilidade aberta passa a incidente de alta gravidade.
        """
        denied = _token_ok(request)
        if denied:
            return denied
        exposure = store.get_state("exposure", {}) or {}
        rows = exposure.get("rows", [])
        if formato == "csv":
            import io

            buf = io.StringIO()
            cols = ["host", "cve", "prioridade", "kev", "epss_percentil", "corrigir_ate", "finding_id", "titulo"]
            from vulnflux import csv_seguro

            w = csv_seguro.EscritorDict(buf, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
            return Response(buf.getvalue(), media_type="text/csv; charset=utf-8")
        return JSONResponse({"schema": "adamastor-exposure/1", "updated_at": exposure.get("updated_at"), "rows": rows})

    @app.get("/api/events", include_in_schema=False)
    def api_events(request: Request) -> Response:
        """Últimos eventos enviados (para o portal e para verificar a entrega ao SIEM)."""
        denied = _token_ok(request)
        if denied:
            return denied
        return JSONResponse({"events": list(reversed(store.get_state("events", []) or []))[:100]})

    # ------------------------------------------------------------------ login
    @app.get("/login")
    def login_page(request: Request, next: str = "/") -> Response:  # noqa: A002
        if request.session.get("user"):
            return RedirectResponse(safe_next(next), status_code=303)
        return render(
            request,
            "login.html",
            {"next": safe_next(next), "configured": bool(settings.admin_password.get_secret_value())},
        )

    @app.post("/login", dependencies=[Depends(verify_csrf)])
    async def login_submit(request: Request) -> Response:
        form = await request.form()

        def work() -> Response:
            username, password = str(form.get("username", "")), str(form.get("password", ""))
            next_url = safe_next(str(form.get("next", "/")))
            proxy_check(request)
            ip = request.client.host if request.client else "?"
            ctx = {
                "next": next_url,
                "username": username,
                "configured": bool(settings.admin_password.get_secret_value()),
            }
            if throttle.blocked(ip):
                audit.note(request, action="login", user=username, outcome="bloqueado")
                return render(
                    request, "login.html", {**ctx, "error": "Demasiadas tentativas. Tenta daqui a 15 minutos."}, 429
                )
            if not check_credentials(settings, username, password):
                throttle.fail(ip)
                log.warning("login falhado para '%s' a partir de %s", username, ip)
                audit.note(request, action="login", user=username, outcome="falhou")
                return render(request, "login.html", {**ctx, "error": "Utilizador ou password incorretos."}, 401)
            throttle.reset(ip)
            audit.note(request, action="login", user=username, outcome="ok")
            request.session.clear()
            request.session["user"] = username
            request.session["iat"] = time.time()
            request.session["expires"] = time.time() + settings.session_hours * 3600
            return RedirectResponse(next_url, status_code=303)

        return await run_in_threadpool(work)

    @app.post("/logout", dependencies=[Depends(verify_csrf)])
    def logout(request: Request) -> Response:
        audit.note(request, action="logout", user=request.session.get("user") or "")
        if request.session.get("user"):
            app.state.revogacoes.revogar(str(request.session["user"]))  # também as cópias do cookie
        request.session.clear()
        return RedirectResponse("/login", status_code=303)

    # ------------------------------------------------------------------ dashboard
    def _dashboard_ctx() -> dict[str, Any]:
        hosts = store.list_hosts()
        matrix = store.latest_matrix()
        since = utcnow() - timedelta(hours=24)
        recent = [r for r in store.list_runs(limit=500) if r.created_at >= since]
        failed_recent = [r for r in store.list_runs(statuses=[RunStatus.FAILED, RunStatus.INTERRUPTED], limit=8)]
        active = store.list_runs(statuses=[RunStatus.QUEUED, RunStatus.RUNNING])
        stale_cut = utcnow() - timedelta(days=7)
        stale = 0
        for h in hosts:
            for src in (Source.WPSCAN, Source.GREENBONE, Source.SERVER):
                if h.source_enabled(src):
                    good = store.last_run(h.id, src, good_only=True)
                    if good is None or (good.finished_at and good.finished_at < stale_cut and src is Source.WPSCAN):
                        stale += 1
        quota = (store.get_state("health", {}) or {}).get("wpscan_api", {}).get("details", {}).get("requests_remaining")
        servers = []
        for h in hosts:
            if h.enabled and h.server_enabled:
                rep = (store.get_server(h.id) or {}).get("report") or {}
                if rep:
                    servers.append(
                        {"status": rep.get("status"), "security_updates": (rep.get("updates") or {}).get("security", 0)}
                    )
        kpi = {
            "hosts_active": sum(1 for h in hosts if h.enabled),
            "hosts_total": len(hosts),
            "ok_24h": sum(1 for r in recent if r.status.good),
            "failed_24h": sum(1 for r in recent if r.status in (RunStatus.FAILED, RunStatus.INTERRUPTED)),
            "skipped_24h": sum(1 for r in recent if r.status is RunStatus.SKIPPED),
            "active": len(active),
            "stale": stale,
            "quota": quota,
        }
        brief = briefing.build(
            kpi=kpi,
            health=store.get_state("health", {}) or {},
            risk_summary=store.get_state("risk_summary", {}) or {},
            watch_events=store.get_state("watch_events", []) or [],
            servers=servers,
        )
        return {
            "brief": brief,
            "hosts": hosts,
            "matrix": matrix,
            "kpi": kpi,
            "failed_recent": failed_recent,
            "active_runs": active,
            "next_runs": engine.next_runs(),
            "batch_wpscan": store.get_state("batch_wpscan"),
            "batch_greenbone": store.get_state("batch_greenbone"),
            "gb_state": store.get_state("greenbone", {}) or {},
        }

    @app.get("/", dependencies=auth)
    def dashboard(request: Request, partial: str | None = None) -> Response:
        ctx = _dashboard_ctx()
        if partial == "matrix":
            return render(request, "partials/matrix.html", ctx)
        if partial == "mare":
            return render(request, "partials/mare.html", ctx)
        return render(request, "dashboard.html", ctx)

    # ------------------------------------------------------------------ hosts
    @app.get("/hosts", dependencies=auth)
    def hosts_page(request: Request) -> Response:
        hosts = store.list_hosts()
        return render(request, "hosts.html", {"hosts": hosts, "matrix": store.latest_matrix()})

    @app.get("/hosts/export.json", dependencies=auth)
    def hosts_export() -> Response:
        data = [h.model_dump(mode="json") for h in store.list_hosts()]
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        return Response(
            json.dumps({"version": 1, "hosts": data}, indent=2, ensure_ascii=False),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="vulnflux-hosts-{stamp}.json"'},
        )

    @app.get("/hosts/new", dependencies=auth)
    def host_new(request: Request) -> Response:
        blank = {
            "wpscan_enabled": True,
            "greenbone_enabled": False,
            "enabled": True,
            "environment": settings.dd_default_product_type,
        }
        return render(request, "partials/host_form.html", {"host": None, "values": blank, "errors": {}})

    @app.post("/hosts", dependencies=auth_post)
    async def host_create(request: Request) -> Response:
        form = dict((await request.form()).items())

        def work() -> Response:
            try:
                host = host_from_form(form)
                store.save_host(host)
            except HostValidationError as exc:
                return render(
                    request, "partials/host_form.html", {"host": None, "values": form, "errors": exc.errors}, 422
                )
            except DuplicateHostError as exc:
                return render(
                    request,
                    "partials/host_form.html",
                    {"host": None, "values": form, "errors": {"name": str(exc)}},
                    422,
                )
            flash(request, f"Host {host.name} adicionado.")
            return Response(status_code=204, headers={"HX-Redirect": "/hosts"})

        return await run_in_threadpool(work)

    @app.post("/hosts/etiquetar", dependencies=auth_post)
    async def hosts_etiquetar(request: Request) -> Response:
        form = await request.form()
        etiqueta = re.sub(r"[^\w.-]+", "-", str(form.get("etiqueta") or "").strip().lower()).strip("-")[:40]
        if not etiqueta:
            return Response(status_code=400, headers=toast_headers("Escreva a etiqueta.", "warn"))
        feitos = []
        for hid in [str(i) for i in form.getlist("host_ids")]:
            h = store.get_host(hid)
            if h and etiqueta not in h.tags:
                store.save_host(h.model_copy(update={"tags": [*h.tags, etiqueta]}))
                feitos.append(h.name)
        if not form.getlist("host_ids"):
            return Response(status_code=400, headers=toast_headers("Nenhum host selecionado.", "warn"))
        audit.note(request, target=etiqueta, detail={"n": len(feitos)})
        flash(request, f"Etiqueta «{etiqueta}» acrescentada a {len(feitos)} hosts.")
        return Response(status_code=204, headers={"HX-Redirect": "/hosts"})

    @app.post("/hosts/remover", dependencies=auth_post)
    async def hosts_remover(request: Request) -> Response:
        form = await request.form()
        ids = [str(i) for i in form.getlist("host_ids")]
        removidos = [h.name for h in (store.get_host(i) for i in ids) if h and store.delete_host(h.id)]
        if not removidos:
            return Response(status_code=400, headers=toast_headers("Nenhum host selecionado.", "warn"))
        audit.note(request, target=", ".join(removidos)[:300], detail={"n": len(removidos)})
        flash(request, f"{len(removidos)} hosts removidos. O histórico de execuções mantém-se.")
        return Response(status_code=204, headers={"HX-Redirect": "/hosts"})

    @app.get("/hosts/bulk", dependencies=auth)
    def host_bulk_form(request: Request, tipo: str = "") -> Response:
        if tipo == "registo":
            values = {"modo": "registo", "criticality": "critico", "exposure": "internet", "tags": "exposto"}
        else:
            values = {"environment": settings.dd_default_product_type, "wpscan_enabled": True}
        return render(request, "partials/bulk_form.html", {"values": values, "result": None})

    @app.post("/hosts/bulk", dependencies=auth_post)
    async def host_bulk(request: Request) -> Response:
        form = dict((await request.form()).items())

        def work() -> Response:
            truthy = {"on", "true", "1"}
            registo = form.get("modo") == "registo"
            result = parse_bulk(
                str(form.get("lines", "")),
                default_environment=str(form.get("environment", "")).strip()
                or ("" if registo else settings.dd_default_product_type),
                wpscan=str(form.get("wpscan_enabled", "")).lower() in truthy,
                greenbone=str(form.get("greenbone_enabled", "")).lower() in truthy,
                existing_names={h.name for h in store.list_hosts()},
                registo=registo,
                default_tags=str(form.get("tags", "")) if registo else "",
                default_criticality=str(form.get("criticality", "")) if registo else "",
                default_exposure=str(form.get("exposure", "")) if registo else "",
            )
            if result.errors or not result.hosts:
                if not result.hosts and not result.errors:
                    result.errors.append("Nenhum host novo para importar.")
                ctx = {"values": form, "result": result}
                return render(request, "partials/bulk_form.html", ctx, 422)
            store.save_hosts(result.hosts)
            msg = f"{len(result.hosts)} hosts importados."
            if registo:
                msg = (
                    f"{len(result.hosts)} servidores registados (só registo: o Vigia não os contacta). "
                    "O SO e o software vêm da CMDB na próxima recolha do inventário (Inventário → Recolher)."
                )
            if result.duplicates:
                msg += f" {len(result.duplicates)} já existiam e foram ignorados."
            flash(request, msg)
            return Response(status_code=204, headers={"HX-Redirect": "/hosts"})

        return await run_in_threadpool(work)

    @app.get("/hosts/{host_id}", dependencies=auth)
    def host_detail(request: Request, host_id: str) -> Response:
        host = get_host_or_404(host_id)
        runs = store.list_runs(host_id=host_id, limit=100)
        summary = store.get_state("risk_summary", {}) or {}
        risk = {
            "counts": (summary.get("stats") or {}).get("per_host", {}).get(host.name),
            "top": [t for t in summary.get("top", []) if t["host"] == host.name][:10],
        }
        ativo = next(
            (
                a
                for a in (store.get_state("inventario.resultado", {}) or {}).get("ativos") or []
                if a.get("host_id") == host.id
            ),
            None,
        )
        return render(
            request,
            "host_detail.html",
            {
                "host": host,
                "ativo": ativo,
                "cmdb": (store.get_state("inventario.ucmdb_detalhe", {}) or {}).get(host.id),
                "runs": runs,
                "matrix": store.latest_matrix(),
                "risk": risk,
                "dd_url": settings.dd_browser_url,
            },
        )

    @app.get("/hosts/{host_id}/edit", dependencies=auth)
    def host_edit(request: Request, host_id: str) -> Response:
        host = get_host_or_404(host_id)
        values = host.model_dump()
        values["tags"] = ", ".join(host.tags)
        return render(request, "partials/host_form.html", {"host": host, "values": values, "errors": {}})

    @app.post("/hosts/{host_id}", dependencies=auth_post)
    async def host_update(request: Request, host_id: str) -> Response:
        existing = get_host_or_404(host_id)
        form = dict((await request.form()).items())

        def work() -> Response:
            try:
                host = host_from_form(form, existing)
                store.save_host(host)
            except HostValidationError as exc:
                return render(
                    request, "partials/host_form.html", {"host": existing, "values": form, "errors": exc.errors}, 422
                )
            except DuplicateHostError as exc:
                return render(
                    request,
                    "partials/host_form.html",
                    {"host": existing, "values": form, "errors": {"name": str(exc)}},
                    422,
                )
            if existing.name != host.name:
                flash(
                    request,
                    f"Nome alterado de {existing.name} para {host.name}: no DefectDojo será um product novo.",
                    "warn",
                )
            flash(request, f"Host {host.name} atualizado.")
            return Response(status_code=204, headers={"HX-Redirect": request.headers.get("hx-current-url") or "/hosts"})

        return await run_in_threadpool(work)

    @app.post("/hosts/{host_id}/toggle", dependencies=auth_post)
    def host_toggle(request: Request, host_id: str) -> Response:
        host = get_host_or_404(host_id)
        host = store.save_host(host.model_copy(update={"enabled": not host.enabled}))
        state = "ativado" if host.enabled else "desativado"
        return render(
            request,
            "partials/host_row.html",
            {"h": host, "matrix": store.latest_matrix()},
            headers=toast_headers(f"{host.name} {state}."),
        )

    @app.post("/hosts/{host_id}/delete", dependencies=auth_post)
    def host_delete(request: Request, host_id: str) -> Response:
        host = get_host_or_404(host_id)
        store.delete_host(host_id)
        if request.headers.get("hx-target", "").startswith("host-"):
            return Response("", headers=toast_headers(f"{host.name} removido. O histórico de execuções mantém-se."))
        flash(request, f"{host.name} removido. O histórico de execuções mantém-se.")
        return Response(status_code=204, headers={"HX-Redirect": "/hosts"})

    @app.post("/hosts/{host_id}/run/{source}", dependencies=auth_post)
    def host_run(request: Request, host_id: str, source: Source) -> Response:
        host = get_host_or_404(host_id)
        if not host.source_enabled(source):
            return Response(
                status_code=409, headers=toast_headers(f"{source.label} não está ativo para {host.name}.", "error")
            )
        if engine.via_n8n and source in (Source.WPSCAN, Source.GREENBONE):
            aid = "wpscan_batch" if source is Source.WPSCAN else "greenbone_batch"
            return pedir_n8n(request, aid, f"{source.label} de {host.name}", {"host_ids": [host.id]})
        run = engine.run_host(host, source)
        if run is None:
            return Response(
                status_code=409,
                headers=toast_headers(f"Já há uma execução {source.label} em curso para {host.name}.", "warn"),
            )
        extra = " O Greenbone pode demorar a arrancar." if source is Source.GREENBONE else ""
        return Response(
            status_code=204,
            headers=toast_headers(f"{source.label} em fila para {host.name}.{extra}", **{"X-Run-Id": run.id}),
        )

    # ------------------------------------------------------------------ execuções
    from vulnflux.web import servers_routes

    servers_routes.register(
        app,
        settings=settings,
        store=store,
        engine=engine,
        render=render,
        toast_headers=toast_headers,
        flash=flash,
        auth=auth,
        auth_post=auth_post,
        get_host=get_host_or_404,
    )

    from vulnflux.web import inventario_routes

    inventario_routes.register(
        app,
        settings=settings,
        store=store,
        engine=engine,
        render=render,
        toast_headers=toast_headers,
        auth=auth,
        auth_post=auth_post,
    )

    from vulnflux.web import perimetro_routes

    perimetro_routes.register(
        app,
        settings=settings,
        store=store,
        engine=engine,
        render=render,
        toast_headers=toast_headers,
        auth=auth,
        auth_post=auth_post,
    )

    @app.get("/runs", dependencies=auth)
    def runs_page(
        request: Request,
        source: str = "",
        status: str = "",
        kind: str = "",
        host: str = "",
        page: int = 1,
    ) -> Response:
        filters: dict[str, Any] = {}
        try:
            if source:
                filters["source"] = Source(source)
            if status:
                filters["statuses"] = [RunStatus(status)]
            if kind:
                filters["error_kind"] = ErrorKind(kind)
        except ValueError as exc:
            raise HTTPException(400, "Filtro inválido") from exc
        if host:
            filters["host_id"] = host
        page = max(1, page)
        total = store.count_runs(**filters)
        runs = store.list_runs(**filters, limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE)
        ctx = {
            "runs": runs,
            "total": total,
            "page": page,
            "pages": max(1, -(-total // PAGE_SIZE)),
            "f": {"source": source, "status": status, "kind": kind, "host": host},
            "hosts": store.list_hosts(),
        }
        if request.headers.get("hx-request") and request.headers.get("hx-target") == "runs-table":
            return render(request, "partials/runs_table.html", ctx)
        return render(request, "runs.html", ctx)

    @app.get("/runs/{run_id}.json", dependencies=auth)
    def run_json(run_id: str) -> Response:
        run = store.get_run(run_id)
        if run is None:
            raise HTTPException(404, "Execução não encontrada")
        return Response(run.model_dump_json(), media_type="application/json")

    @app.get("/runs/{run_id}", dependencies=auth)
    def run_detail(request: Request, run_id: str, partial: str | None = None) -> Response:
        run = store.get_run(run_id)
        if run is None:
            raise HTTPException(404, "Execução não encontrada")
        ctx = {"run": run, "host": store.get_host(run.host_id)}
        if partial:
            # 286 = o htmx deixa de fazer polling quando a execução termina
            return render(request, "partials/run_body.html", ctx, status_code=286 if run.status.finished else 200)
        return render(request, "run_detail.html", ctx)

    @app.get("/runs/{run_id}/artifacts/{name}", dependencies=auth)
    def run_artifact(run_id: str, name: str) -> Response:
        path = store.artifact_path(run_id, name)
        if path is None:
            raise HTTPException(404, "Artefacto não encontrado")
        media = (
            "application/json"
            if name.endswith(".json")
            else "application/xml"
            if name.endswith(".xml")
            else "text/plain"
        )
        return FileResponse(path, media_type=media, filename=name)

    # ------------------------------------------------------------------ erros
    @app.get("/errors", dependencies=auth)
    def errors_page(request: Request, days: int = 7) -> Response:
        days = min(max(days, 1), 180)
        since = utcnow() - timedelta(days=days)
        failed = [
            r
            for r in store.list_runs(statuses=[RunStatus.FAILED, RunStatus.INTERRUPTED, RunStatus.SKIPPED])
            if r.created_at >= since
        ]
        groups: dict[str, dict[str, Any]] = {}
        for r in failed:
            key = f"{r.source.value}|{(r.error_kind or ErrorKind.TRANSIENT).value}|{(r.error_message or '')[:120]}"
            g = groups.setdefault(
                key,
                {
                    "source": r.source,
                    "kind": r.error_kind,
                    "message": r.error_message,
                    "count": 0,
                    "hosts": set(),
                    "last": r,
                },
            )
            g["count"] += 1
            g["hosts"].add(r.host_name)
            if r.created_at > g["last"].created_at:
                g["last"] = r
        by_kind: dict[str, int] = {}
        for r in failed:
            k = (r.error_kind or ErrorKind.TRANSIENT).value
            by_kind[k] = by_kind.get(k, 0) + 1
        ordered = sorted(groups.values(), key=lambda g: g["last"].created_at, reverse=True)
        return render(
            request, "errors.html", {"groups": ordered, "by_kind": by_kind, "days": days, "total": len(failed)}
        )

    # ------------------------------------------------------------------ definições e ações
    def agenda_rows() -> list[dict[str, Any]]:
        from vulnflux import schedules

        nxt = {j["id"]: j["next"] for j in engine.next_runs()}
        saved = store.get_state(schedules.STATE_KEY, {}) or {}
        rows = []
        for e in schedules.EDITABLE:
            expr = getattr(settings, e.setting)
            rows.append(
                {
                    "e": e,
                    "expr": expr,
                    "text": schedules.describe(expr),
                    "next": nxt.get(e.job_id),
                    "changed": e.setting in saved,
                    "env": schedules.env_value(settings, e.setting),
                    "error": engine.schedule_errors.get(e.job_id),
                }
            )
        return rows

    @app.post("/settings/agenda", dependencies=auth_post)
    async def agenda_save(request: Request) -> Response:
        from vulnflux import schedules

        form = dict((await request.form()).items())

        def work() -> Response:
            if settings.agendador == "n8n":
                return Response(
                    status_code=409,
                    headers=toast_headers("A agenda está no n8n: muda-se no workflow do automatismo.", "warn"),
                )
            setting = str(form.get("setting", ""))
            try:
                if form.get("acao") == "repor":
                    expr = schedules.reset(settings, store, setting)
                else:
                    expr = schedules.save(settings, store, setting, str(form.get("expr", "")))
            except ValueError as exc:
                return Response(status_code=422, headers=toast_headers(f"Agenda inválida: {exc}", "error"))
            edit = next(e for e in schedules.EDITABLE if e.setting == setting)
            engine.reschedule(edit.job_id)
            msg = f"{edit.label}: {schedules.describe(expr)}."
            return Response(status_code=204, headers={**toast_headers(msg), "HX-Refresh": "true"})

        return await run_in_threadpool(work)

    # ------------------------------------------------------------------ auditoria
    @app.get("/auditoria", dependencies=auth)
    def audit_page(request: Request, user: str = "", q: str = "", outcome: str = "") -> Response:
        ctx = audit.page_context(audit_log, user=user[:100], q=q[:200], outcome=outcome[:20])
        return render(request, "auditoria.html", ctx)

    @app.get("/auditoria/exportar.jsonl", dependencies=auth)
    def audit_export() -> Response:
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M")
        return StreamingResponse(
            audit_log.export_lines(),
            media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="auditoria-vigia-{stamp}.jsonl"'},
        )

    @app.get("/settings", dependencies=auth)
    def settings_page(request: Request) -> Response:
        return render(
            request,
            "settings.html",
            {
                "config": settings.public_view(),
                "next_runs": engine.next_runs(),
                "schedule_errors": engine.schedule_errors,
                "gb_state": store.get_state("greenbone", {}) or {},
                "lanes": {name: engine.busy(name) for name in engine.lanes},
                "wp_keys": TokenPool(settings, store).summary(),
                "agenda": agenda_rows(),
            },
        )

    # ------------------------------------------------------------------ prioridades
    @app.get("/risk", dependencies=auth)
    def risk_page(
        request: Request, p: str = "", c: str = "", estado: str = "abertas", origem: str = "", q: str = ""
    ) -> Response:
        from vulnflux import triagem as tri

        todos = tri.itens(store, settings)
        abertas = [it for it in todos if it["decisao"]["estado"] in ("por_triar", "verdadeiro")]
        por_prio = {k: sum(1 for it in abertas if it["prioridade"] == k) for k in ("P1", "P2", "P3", "P4")}
        contagem = tri.contar(todos)
        estado = estado if estado in ("abertas", "todas", *tri.ESTADOS) else "abertas"
        lista = (
            todos
            if estado == "todas"
            else abertas
            if estado == "abertas"
            else [it for it in todos if it["decisao"]["estado"] == estado]
        )
        f_p = p.upper() if p.upper() in ("P1", "P2", "P3", "P4") else ""
        if f_p:
            lista = [it for it in lista if it["prioridade"] == f_p]
        if origem == "vigia":
            lista = [it for it in lista if it["vigia"]]
        elif origem == "defender":
            lista = [it for it in lista if it["defender"]]
        elif origem == "duas":
            lista = [it for it in lista if it["vigia"] and it["defender"]]
        t = q.strip().lower()
        if t:
            lista = [
                it
                for it in lista
                if t
                in " ".join(
                    [it["servidor"], it["vid"], *it["cves"], it["componente"], it["versao"], it.get("titulo") or ""]
                ).lower()
            ]
        summary = store.get_state("risk_summary", {}) or {}
        top = summary.get("top", [])
        f_p = p.upper() if p.upper() in ("P1", "P2", "P3", "P4") else ""
        f_c = c if c in RISK_CLASSES else ""
        if f_p:
            top = [t for t in top if t["priority"] == f_p]
        if f_c:
            top = [t for t in top if t.get("classe") == f_c]
        cache = FeedCache(settings, store)
        next_risk = next((j["next"] for j in engine.next_runs() if j["id"] == "risk_daily"), None)
        return render(
            request,
            "risk.html",
            {
                "summary": summary or None,
                "top": top,
                "f_p": f_p,
                "f_c": f_c,
                "classes": RISK_CLASSES,
                "class_help": RISK_CLASS_HELP,
                "weights": {"cvss": RISK_W[0], "epss": RISK_W[1], "exploit": RISK_W[2], "kev": RISK_W[3]},
                "exposure_f": RISK_EXPOSURE,
                "criticality_f": RISK_CRITICALITY,
                "exploit_levels": RISK_EXPLOIT,
                "feeds": cache.metas(),
                "feed_urls": cache.urls(),
                "feed_names": FEED_NAMES,
                "runs": store.list_runs(source=Source.RISK, limit=10),
                "sla": settings.sla_days(),
                "model": RISK_MODEL,
                "dd_url": settings.dd_browser_url,
                "next_risk": next_risk,
                "itens": lista[:500],
                "total_itens": len(lista),
                "por_prio": por_prio,
                "contagem": contagem,
                "estado": estado,
                "origem": origem,
                "q": q,
                "ESTADOS": tri.ESTADOS,
                "JUSTIFICACOES": tri.JUSTIFICACOES,
                "SUGESTOES": tri.SUGESTOES,
                "envios_dd": store.get_state("triagem.dd", {}) or {},
            },
        )

    @app.post("/actions/risk", dependencies=auth_post)
    def action_risk(request: Request, download: int = 1) -> Response:
        if engine.via_n8n:
            return pedir_n8n(request, "risk_daily", "Feeds e prioridades")
        run = engine.trigger_risk(download=bool(download))
        if run is None:
            return Response(status_code=409, headers=toast_headers("Já há um cálculo de prioridades em curso.", "warn"))
        msg = "A descarregar feeds e a recalcular…" if download else "A recalcular com os feeds em cache…"
        return Response(
            status_code=204, headers=toast_headers(msg + " Acompanha em Execuções.", **{"X-Run-Id": run.id})
        )

    # ------------------------------------------------------------------ WordPress e vigilante
    @app.get("/wordpress", dependencies=auth)
    def wordpress_page(request: Request, f: str = "") -> Response:
        from vulnflux.watch import notify
        from vulnflux.watch.watcher import EVENTS, LAST, STATE
        from vulnflux.wordpress import inventory, wordfence
        from vulnflux.wordpress.vulndb import VulnCache, affects

        inv = inventory.load(store)
        cache = VulnCache(settings)
        wfi = wordfence.WordfenceIndex(settings)
        wf_on = bool(settings.watch_wordfence_token.get_secret_value()) and wfi.available()
        versions = (store.get_state(STATE, {}) or {}).get("versions", {})
        latest = {tuple(k.split(":", 1)): v for k, v in versions.items()}
        comps = []
        for (kind, slug), hids in inventory.unique_components(inv).items():
            entry = cache.get(kind, slug)
            if kind == "wordpress":
                installed = [slug]
                new = versions.get("wordpress:core")
            else:
                key = "themes" if kind == "theme" else "plugins"
                installed = [((inv[h].get(key) or {}).get(slug) or {}).get("version") for h in hids]
                new = latest.get((kind, slug)) or (entry or {}).get("latest_version")
            vulns = [v for v in (entry or {}).get("vulnerabilities") or [] if any(affects(i, v) for i in installed)]
            wf_vulns = (
                [
                    v
                    for v in wfi.lookup(kind, slug)
                    if any(wordfence.in_ranges(i, v.get("ranges") or []) for i in installed)
                ]
                if wf_on
                else []
            )
            known = {f"CVE-{c}".upper() for v in vulns for c in (v.get("references") or {}).get("cve") or []}
            only_wf = [v for v in wf_vulns if not v.get("cve") or v["cve"].upper() not in known]
            comps.append(
                {
                    "kind": kind,
                    "slug": slug,
                    "sites": len(hids),
                    "latest": new,
                    "age": cache.age_hours(entry),
                    "fresh": cache.fresh(entry),
                    "not_found": bool((entry or {}).get("not_found")),
                    "vulns": len(vulns) + len(only_wf),
                    "wordfence": len(wf_vulns),
                }
            )
        comps.sort(key=lambda c: (-c["vulns"], -c["sites"], c["kind"], c["slug"]))
        outdated = inventory.outdated(inv, {**latest, ("wordpress", "core"): versions.get("wordpress:core", "")})
        per_site: dict[str, int] = {}
        for row in outdated:
            per_site[row["host_id"]] = per_site.get(row["host_id"], 0) + 1
        hosts_wp = [h for h in store.list_hosts() if h.source_enabled(Source.WPSCAN)]
        pool = TokenPool(settings, store)
        from vulnflux.wordpress.detect import STATE_KEY as DETECT_KEY
        from vulnflux.wordpress.detect import target_url

        detected = store.get_state(DETECT_KEY, {}) or {}
        detect_rows = []
        for h in store.list_hosts():
            if not h.enabled:
                continue
            res = detected.get(h.id)
            url = target_url(h)
            if res is None and not url:
                continue
            detect_rows.append({"host": h, "res": res, "url": url})
        order = {True: 0, None: 1, False: 2}
        detect_rows.sort(key=lambda r: (order.get((r["res"] or {}).get("is_wp"), 1), r["host"].name))
        events = store.get_state(EVENTS, []) or []
        if f in ("vulnerabilidade", "versão", "aviso"):
            events = [e for e in events if e.get("kind") == f]
        return render(
            request,
            "wordpress.html",
            {
                "inv": sorted(
                    inv.items(), key=lambda kv: (-(kv[1].get("vulnerabilities") or 0), kv[1].get("name") or "")
                ),
                "per_site": per_site,
                "hosts_wp": hosts_wp,
                "missing": [h for h in hosts_wp if h.id not in inv],
                "comps": comps,
                "to_fetch": sum(1 for c in comps if not c["fresh"]),
                "quota": pool.total_remaining(),
                "wordfence": {
                    "key": bool(settings.watch_wordfence_token.get_secret_value()),
                    "updated": wfi.updated_at() if wfi.available() else None,
                    "count": int(wfi.meta().get("count", 0) or 0) if wfi.available() else 0,
                },
                "keys": len(pool),
                "events": events[:60],
                "f": f,
                "last": store.get_state(LAST, {}) or {},
                "email_ok": notify.email_configured(settings),
                "ticket_ok": notify.ticket_configured(settings),
                "routes": notify.parse_routes(settings.watch_routes),
                "watch_busy": engine.busy("watch"),
                "sev_pt": notify.SEV_PT,
                "detect_rows": detect_rows,
                "detect_last": store.get_state("wp_detect_last", {}) or {},
                "detect_busy": engine.busy("wpdetect"),
            },
        )

    @app.post("/actions/wordpress/detect", dependencies=auth_post)
    def action_wp_detect(request: Request) -> Response:
        if engine.via_n8n:
            return pedir_n8n(request, "wp_detect", "Deteção WordPress")
        if not engine.trigger_wp_detect():
            return Response(status_code=409, headers=toast_headers("Já há uma deteção em curso.", "warn"))
        return Response(
            status_code=204,
            headers=toast_headers("A verificar que hosts são WordPress… atualiza a página daqui a um minuto."),
        )

    @app.post("/actions/wordpress/{host_id}/{what}", dependencies=auth_post)
    def action_wp_host(request: Request, host_id: str, what: str) -> Response:
        from vulnflux.wordpress.detect import STATE_KEY

        host = store.get_host(host_id)
        if host is None or what not in ("ativar", "desativar"):
            raise HTTPException(404, "Host não encontrado")
        if what == "ativar":
            from vulnflux.hosts import normalize_url
            from vulnflux.wordpress.detect import same_site

            found = (store.get_state(STATE_KEY, {}) or {}).get(host_id) or {}
            if found.get("offsite"):
                return Response(
                    status_code=409,
                    headers=toast_headers(
                        f"{host.name} redireciona para {found['offsite']}: confirma o endereço e põe-no à mão no host.",
                        "warn",
                    ),
                )
            candidate = host.url or found.get("final_url") or found.get("url")
            base = found.get("url") or f"https://{host.name}/"
            try:
                url = normalize_url(candidate)
            except ValueError:
                url = None
            # Nunca apontar o WPScan a um domínio que não é o do host (ex.: depois de um redirecionamento)
            if not url or not (host.url or same_site(url, base)):
                return Response(
                    status_code=409,
                    headers=toast_headers(f"Endereço de {host.name} por confirmar: define-o à mão no host.", "warn"),
                )
            host = store.save_host(host.model_copy(update={"wpscan_enabled": True, "url": url}))
            msg = f"WPScan ativo em {host.name} ({url}): entra no próximo lote."
        else:
            host = store.save_host(host.model_copy(update={"wpscan_enabled": False}))
            msg = f"WPScan desativado em {host.name}."
        return Response(status_code=204, headers={**toast_headers(msg), "HX-Refresh": "true"})

    @app.post("/actions/watch", dependencies=auth_post)
    def action_watch(request: Request) -> Response:
        if engine.via_n8n:
            return pedir_n8n(request, "watch", "Vigilante")
        if not engine.trigger_watch():
            return Response(status_code=409, headers=toast_headers("Já há uma verificação em curso.", "warn"))
        return Response(status_code=204, headers=toast_headers("A verificar novas versões e vulnerabilidades…"))

    @app.post("/actions/watch/test", dependencies=auth_post)
    def action_watch_test(request: Request) -> Response:
        from vulnflux.watch.watcher import send_test

        try:
            done = send_test(settings)
        except VFError as exc:
            return Response(status_code=502, headers=toast_headers(f"Envio falhou: {exc.message}", "error"))
        if not done:
            return Response(
                status_code=409,
                headers=toast_headers("Nenhum canal configurado (VF_SMTP_* ou VF_TICKET_*).", "warn"),
            )
        return Response(status_code=204, headers=toast_headers("Teste enviado: " + ", ".join(done) + "."))

    @app.post("/actions/health", dependencies=auth_post)
    def action_health(request: Request) -> Response:
        if engine.via_n8n:
            return pedir_n8n(request, "health", "Saúde das dependências")
        engine.refresh_health()
        return Response(
            status_code=204, headers=toast_headers("A verificar dependências… atualiza daqui a uns segundos.")
        )

    @app.post("/actions/batch/{source}", dependencies=auth_post)
    def action_batch(request: Request, source: Source, perfil: str = "") -> Response:
        if engine.via_n8n:
            if source is Source.WPSCAN:
                aid = "wpscan_deep" if perfil == "completo" else "wpscan_batch"
                return pedir_n8n(request, aid, "Lote WPScan")
            return pedir_n8n(request, "greenbone_batch", "Lote Greenbone")
        if source is Source.WPSCAN:
            profile = perfil if perfil in ("rapido", "completo") else None
            ids = engine.trigger_wpscan_batch(profile=profile)
            msg = f"Lote WPScan em fila com {len(ids)} host(s)." if ids else "Nenhum host elegível para WPScan."
        else:
            ids = engine.trigger_greenbone_batch()
            msg = f"Lote Greenbone em fila com {len(ids)} host(s)." if ids else "Nenhum host com Greenbone ativo."
        return Response(status_code=204, headers=toast_headers(msg, "ok" if ids else "warn"))

    return app
