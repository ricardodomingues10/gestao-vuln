"""Ciclos de atualização por anéis.

    Anel 0 · Canário   servidores que se pode partir (laboratório, testes)
    Anel 1 · Piloto    uma amostra representativa
    Anel 2 · Geral     o resto
    Anel 3 · Críticos  só com aprovação de uma pessoa

Um anel só começa quando o anterior terminou bem e passou o tempo de observação
(VF_PATCH_SOAK_HOURS). Começar um anel é autorizar: o agente de cada servidor vê a autorização na
consulta seguinte, aplica as atualizações localmente e relata. Se um servidor falha (atualização com
erro, serviços que deixam de arrancar, agente que não responde em VF_PATCH_AGENT_TIMEOUT_HOURS), o
ciclo para: os anéis seguintes não são tocados até alguém ver o que aconteceu. Servidores em
"só verificar" nunca são atualizados.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from vulnflux.config import Settings
from vulnflux.models import RunStatus, Source, Trigger, new_id, utcnow
from vulnflux.pipeline import create_run
from vulnflux.store import JsonStore

RINGS = [(0, "Canário"), (1, "Piloto"), (2, "Geral"), (3, "Críticos")]
RING_HELP = {
    0: "Os primeiros: servidores de laboratório ou de testes, que se pode partir.",
    1: "Uma amostra de cada tipo de servidor, para apanhar problemas antes do geral.",
    2: "A maioria dos servidores.",
    3: "Produção crítica: só avança com aprovação explícita.",
}
ACTIVE = "a_decorrer"


def _dt(v: Any) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v))
    except ValueError:
        return None


def _atomic(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Ler o ciclo, decidir e gravar sem que outra thread (agendamento, botão, fim de anel) o faça pelo meio."""

    @functools.wraps(fn)
    def wrapper(store: JsonStore, *args: Any, **kwargs: Any) -> Any:
        with store.locked():
            return fn(store, *args, **kwargs)

    return wrapper


def active_cycle(store: JsonStore) -> dict[str, Any] | None:
    return next((c for c in store.list_cycles() if c.get("status") == ACTIVE), None)


@_atomic
def new_cycle(
    store: JsonStore, settings: Settings, trigger: Trigger, actor: str = "agendamento"
) -> dict[str, Any] | None:
    """Cria um ciclo com os servidores de cada anel (fotografia do momento). None se já houver um a decorrer."""
    if active_cycle(store):
        return None
    hosts = [h for h in store.list_hosts() if h.source_enabled(Source.SERVER)]
    rings = []
    for idx, name in RINGS:
        members = [h for h in hosts if h.patch_ring == idx]
        servers = [
            {
                "host_id": h.id,
                "name": h.name,
                "mode": h.patch_mode,
                "status": "pendente" if h.source_enabled(Source.PATCH) else "so_verificar",
                "run_id": None,
                "detail": "",
            }
            for h in sorted(members, key=lambda x: x.name)
        ]
        patchable = any(s["status"] == "pendente" for s in servers)
        rings.append(
            {
                "ring": idx,
                "name": name,
                "status": "por_iniciar" if patchable else "vazio",
                "servers": servers,
                "started_at": None,
                "finished_at": None,
                "opens_at": None,
                "approved_by": None,
            }
        )
    cycle = {
        "id": new_id(),
        "created_at": utcnow().isoformat(),
        "trigger": trigger.value,
        "created_by": actor,
        "status": ACTIVE,
        "soak_hours": settings.patch_soak_hours,
        "rings": rings,
        "finished_at": None,
        "note": "",
    }
    if not any(r["status"] == "por_iniciar" for r in rings):
        cycle.update(
            status="concluido",
            finished_at=utcnow().isoformat(),
            note="Nenhum servidor em modo de atualização (todos em 'só verificar').",
        )
    store.save_cycle(cycle)
    return cycle


@_atomic
def advance(
    store: JsonStore, settings: Settings, start_ring: Callable[[str, int], None], now: datetime | None = None
) -> dict[str, Any] | None:
    """Avança o ciclo a decorrer: começa o próximo anel quando o portão abre. Idempotente."""
    cycle = active_cycle(store)
    if cycle is None:
        return None
    now = now or utcnow()
    soak = timedelta(hours=float(cycle.get("soak_hours") or settings.patch_soak_hours))
    last_done: datetime | None = None
    for idx, ring in enumerate(cycle["rings"]):
        st = ring["status"]
        if st == "vazio":
            continue
        if st == "ok":
            last_done = _dt(ring["finished_at"]) or last_done
            continue
        if st == "falhou":
            cycle.update(
                status="parado",
                note=f"Parado: o anel {ring['ring']} ({ring['name']}) falhou. Os anéis seguintes não foram tocados.",
            )
            store.save_cycle(cycle)
            return cycle
        if st == "a_correr":
            if _close_ring(store, settings, cycle, idx, now) == "a_correr":
                store.save_cycle(cycle)
                return cycle
            store.save_cycle(cycle)
            if ring["status"] == "ok":
                last_done = _dt(ring["finished_at"]) or now
                continue
            cycle.update(
                status="parado",
                note=f"Parado: o anel {ring['ring']} ({ring['name']}) falhou. Os anéis seguintes não foram tocados.",
            )
            store.save_cycle(cycle)
            return cycle
        # por_iniciar · aguarda_observacao · aguarda_aprovacao
        if last_done and now - last_done < soak:
            ring.update(status="aguarda_observacao", opens_at=(last_done + soak).isoformat())
            store.save_cycle(cycle)
            return cycle
        if ring["ring"] == 3 and settings.patch_ring3_approval and not ring.get("approved_by"):
            ring.update(status="aguarda_aprovacao", opens_at=None)
            store.save_cycle(cycle)
            return cycle
        ring.update(status="a_correr", started_at=now.isoformat(), opens_at=None)
        store.save_cycle(cycle)
        start_ring(cycle["id"], idx)
        return cycle
    cycle.update(status="concluido", finished_at=now.isoformat())
    store.save_cycle(cycle)
    return cycle


@_atomic
def approve(store: JsonStore, cycle_id: str, ring_index: int, user: str) -> bool:
    cycle = store.get_cycle(cycle_id)
    if not cycle or cycle.get("status") != ACTIVE:
        return False
    ring = cycle["rings"][ring_index]
    if ring["status"] not in ("aguarda_aprovacao", "por_iniciar", "aguarda_observacao"):
        return False
    ring["approved_by"] = user
    ring["approved_at"] = utcnow().isoformat()
    store.save_cycle(cycle)
    return True


@_atomic
def cancel(store: JsonStore, cycle_id: str, user: str) -> bool:
    cycle = store.get_cycle(cycle_id)
    if not cycle or cycle.get("status") not in (ACTIVE, "parado"):
        return False
    if any(r["status"] == "a_correr" for r in cycle["rings"]):
        return False  # não se cancela a meio de um anel: espera que acabe
    cycle.update(status="cancelado", finished_at=utcnow().isoformat(), note=f"Cancelado por {user}.")
    store.save_cycle(cycle)
    return True


@_atomic
def resume(store: JsonStore, cycle_id: str, user: str) -> bool:
    """Depois de ver o que falhou: repetir o anel que falhou."""
    cycle = store.get_cycle(cycle_id)
    if not cycle or cycle.get("status") != "parado" or active_cycle(store):
        return False
    for ring in cycle["rings"]:
        if ring["status"] == "falhou":
            ring.update(status="por_iniciar", finished_at=None)
            for s in ring["servers"]:
                if s["status"] in ("falhou", "nao_tentado"):
                    s.update(status="pendente", run_id=None, detail="")
    cycle.update(status=ACTIVE, note=f"Retomado por {user}.")
    store.save_cycle(cycle)
    return True


def request_ring(
    store: JsonStore,
    settings: Settings,
    cycle_id: str,
    ring_index: int,
    trigger: Trigger = Trigger.SCHEDULE,
) -> dict[str, Any] | None:
    """Autoriza a atualização dos servidores de um anel: uma execução "à espera do agente" por servidor."""
    from vulnflux.servers import agent

    with store.locked():
        cycle = store.get_cycle(cycle_id)
        if cycle is None:
            return None
        ring = cycle["rings"][ring_index]
        for s in ring["servers"]:
            if s["status"] != "pendente":
                continue
            host = store.get_host(s["host_id"])
            if host is None or not host.source_enabled(Source.PATCH):
                s.update(status="so_verificar", detail="mudou para 'só verificar' ou foi removido")
                continue
            run = create_run(store, host, Source.PATCH, trigger)
            if run is None:
                s.update(status="falhou", detail="já havia uma atualização em curso neste servidor")
                continue
            run.stats.update(cycle_id=cycle_id, ring=ring["ring"])
            agent.request_patch(store, settings, run)
            s.update(status="a_correr", run_id=run.id, detail="à espera do agente")
        store.save_cycle(cycle)
        return cycle


def _close_ring(store: JsonStore, settings: Settings, cycle: dict[str, Any], ring_index: int, now: datetime) -> str:
    """Fecha o anel quando todos os agentes relataram (ou o prazo acabou). Devolve o estado do anel."""
    from vulnflux.errors import ErrorKind, VFError
    from vulnflux.pipeline import RunRecorder

    ring = cycle["rings"][ring_index]
    started = _dt(ring.get("started_at")) or now
    timeout = timedelta(hours=settings.patch_agent_timeout_hours)
    waiting = 0
    failed = 0
    ended: list[datetime] = []  # a observação conta a partir do fim real das atualizações
    for s in ring["servers"]:
        if s["status"] != "a_correr":
            failed += s["status"] == "falhou"
            continue
        run = store.get_run(s["run_id"]) if s.get("run_id") else None
        if run is not None and not run.status.finished and now - started > timeout:
            hours = int(timeout.total_seconds() // 3600)
            RunRecorder(store, run, settings).fail(
                VFError(ErrorKind.TRANSIENT, f"o agente não aplicou a atualização em {hours} h (servidor sem rede?)")
            )
            run = store.get_run(run.id)
        if run is None:
            failed += 1
            s.update(status="falhou", detail="execução perdida")
        elif not run.status.finished:
            waiting += 1
            if run.stats.get("agent_state") == "entregue":
                s["detail"] = "atualização entregue ao agente"
        elif run.status in (RunStatus.SUCCESS, RunStatus.WARNING):
            if run.finished_at:
                ended.append(run.finished_at)
            nothing = run.stats.get("nothing_to_do")
            s.update(
                status="ok",
                detail="nada a atualizar"
                if nothing
                else f"segurança {run.stats.get('before_security', '?')} → {run.stats.get('after_security', '?')}"
                + (" · a reiniciar" if run.stats.get("rebooted") else ""),
            )
        else:
            failed += 1
            s.update(status="falhou", detail=run.error_message or "falhou")
    if waiting:
        return "a_correr"
    ring.update(status="falhou" if failed else "ok", finished_at=(max(ended) if ended else now).isoformat())
    return ring["status"]
