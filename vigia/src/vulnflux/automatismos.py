"""Automatismos do Vigia: tudo o que corre sozinho, num só registo.

Quem agenda (VF_AGENDADOR):
  interno   o próprio Vigia (APScheduler), como sempre; útil sem n8n e nos testes
  n8n       cada automatismo é um workflow no n8n (deploy/n8n/workflows/), com o token do cofre
            (vigia/automatismos_token). O Vigia deixa de agendar; cada workflow faz o ciclo completo:
              1. POST /api/automatismos/<id>                 arranca e devolve o id da execução
              2. GET  /api/automatismos/<id>/execucoes/<eid> até terminar (espera entre perguntas)
              3. o resultado real: resumo, itens (avisos, sites, lacunas…) e o que foi enviado ao
                 DefectDojo (o Vigia continua a importar os findings e a escrever as prioridades lá)

Os workflows são gerados daqui (`python -m vulnflux.automatismos workflows deploy/n8n/workflows`), para o
registo e o n8n nunca divergirem; um teste confirma que os ficheiros no repositório estão atualizados.
Depois de importados, a agenda muda-se no n8n (é ele que manda); o .env só dá a agenda de partida.
"""

from __future__ import annotations

import sys
import threading
import uuid
from collections.abc import Callable
from concurrent.futures import Future
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from vulnflux.config import Settings
from vulnflux.models import utcnow
from vulnflux.store import JsonStore

ESTADO = "automatismos.ultimos"
EXECUCOES = "automatismos.execucoes"
MAX_EXECUCOES = 300
MAX_ITENS = 200
CREDENCIAL_ID = "adamastorVigiaTok"
CREDENCIAL_NOME = "Vigia (automatismos)"
WORKFLOW_ERROS = "adamastorErros00"
N8N_VIGIA_URL = "http://vulnflux:8080"


@dataclass
class Resultado:
    resumo: dict[str, Any]
    itens: list[dict[str, Any]]
    defectdojo: list[dict[str, Any]]
    ok: bool = True


@dataclass(frozen=True)
class Automatismo:
    id: str
    nome: str
    descricao: str
    cron: str  # agenda de partida (5 campos); os de intervalo também se escrevem assim
    ativo: bool
    correr: Callable[[], Any]
    grupo: str = "Vigia"
    fila: str | None = None  # fila do Engine onde o trabalho corre (None: corre logo, no pedido)
    resumo: Callable[[Any, dict[str, Any]], Resultado] | None = None
    espera: int = 10  # segundos entre perguntas do n8n
    limite: int = 60  # minutos: depois disto a execução conta como esgotada
    itens: str = "Resultados"  # nome do nó do n8n com os itens (avisos, sites, lacunas…)
    defectdojo: bool = False  # o trabalho envia para o DefectDojo: o workflow mostra o que foi
    # o que o n8n faz antes de pedir ao Vigia para processar: "" (nada: é trabalho interno do Vigia) ou
    # "ponte:<tarefa>" (vai buscar lá fora o que o Vigia pedir, vulnflux/ponte.py)
    trabalho: str = ""


def registo(engine: Any) -> dict[str, Automatismo]:
    """Todos os automatismos do Vigia, pela ordem em que aparecem."""
    from vulnflux.models import Trigger

    s: Settings = engine.settings
    lista = [
        Automatismo(
            "wpscan_batch",
            "Lote WPScan",
            "Análise diária dos sites WordPress (lote rápido)",
            s.wpscan_cron,
            True,
            (lambda: engine.store.get_state("n8n.scans.wpscan", []))
            if s.agendador == "n8n"
            else (lambda: engine.trigger_wpscan_batch(Trigger.SCHEDULE)),
            fila=None if s.agendador == "n8n" else "wpscan",
            trabalho="scan:wpscan",
            resumo=_r_scan,
            espera=60,
            limite=8 * 60,
            itens="Sites analisados",
            defectdojo=True,
        ),
        Automatismo(
            "wpscan_deep",
            "Lote WPScan completo",
            "Análise semanal com os plugins populares",
            s.wpscan_deep_cron,
            s.wpscan_mode == "partilhado",
            (lambda: engine.store.get_state("n8n.scans.wpscan_completo", []))
            if s.agendador == "n8n"
            else (lambda: engine.trigger_wpscan_batch(Trigger.SCHEDULE, profile="completo")),
            fila=None if s.agendador == "n8n" else "wpscan",
            trabalho="scan:wpscan_completo",
            resumo=_r_scan,
            espera=120,
            limite=12 * 60,
            itens="Sites analisados",
            defectdojo=True,
        ),
        Automatismo(
            "wp_detect",
            "Deteção WordPress",
            "Que hosts são WordPress (antes do lote diário)",
            s.wp_detect_cron,
            True,
            (lambda: engine.store.get_state("wp_detect_last", {}))
            if s.agendador == "n8n"
            else engine.trigger_wp_detect,
            fila=None if s.agendador == "n8n" else "wpdetect",
            trabalho="scan:wp_detect",
            resumo=_r_wp_detect,
            espera=15,
            limite=60,
            itens="Hosts verificados",
        ),
        Automatismo(
            "greenbone_batch",
            "Lote Greenbone",
            "Scan de rede de todos os hosts com Greenbone",
            s.greenbone_cron,
            s.greenbone_enabled,
            (lambda: engine.store.get_state("n8n.scans.greenbone", []))
            if s.agendador == "n8n"
            else (lambda: engine.trigger_greenbone_batch(Trigger.SCHEDULE)),
            fila=None if s.agendador == "n8n" else "greenbone",
            trabalho="scan:greenbone",
            resumo=_r_scan,
            espera=300,
            limite=20 * 60,
            itens="Hosts analisados",
            defectdojo=True,
        ),
        Automatismo(
            "risk_daily",
            "Prioridades por risco",
            "Descarrega KEV, EPSS e exploits e recalcula",
            s.risk_cron,
            s.risk_enabled,
            (lambda: engine.trigger_risk_n8n(Trigger.SCHEDULE))
            if s.agendador == "n8n"
            else (lambda: engine.trigger_risk(Trigger.SCHEDULE)),
            fila="risk",
            trabalho="ponte:feeds",
            resumo=_r_risk,
            espera=30,
            limite=3 * 60,
            itens="P1 e P2",
            defectdojo=True,
        ),
        Automatismo(
            "radar",
            "Radar de vulnerabilidades",
            "Consulta as fontes e cruza com o inventário",
            f"*/{max(10, s.radar_minutos)} * * * *",
            s.radar_enabled,
            engine.trigger_radar_n8n if s.agendador == "n8n" else engine.trigger_radar,
            fila="radar",
            trabalho="ponte:radar",
            resumo=_r_radar,
            espera=15,
            limite=45,
            itens="Avisos que afetam ativos",
        ),
        Automatismo(
            "inventario",
            "Inventário",
            "Lê a CMDB, o Defender, o vCenter e a AD e reconcilia",
            s.inventario_cron,
            True,
            engine.trigger_inventario_n8n if s.agendador == "n8n" else engine.trigger_inventario,
            fila="inventario",
            trabalho="inventario",
            resumo=_r_inventario,
            espera=5,
            limite=90,
            itens="Fontes",
        ),
        Automatismo(
            "cmdb",
            "CMDB (UCMDB)",
            "Só a UCMDB: relatórios, IPs e o SO e o software dos servidores registados",
            s.inventario_cron,
            bool(s.ucmdb_url),
            engine.trigger_cmdb_n8n if s.agendador == "n8n" else (lambda: engine.trigger_inventario("ucmdb")),
            fila="inventario",
            trabalho="cmdb",
            resumo=_r_inventario,
            espera=5,
            limite=60,
            itens="Fontes",
        ),
        Automatismo(
            "defender",
            "Defender (servidores registados)",
            "Procura no Defender cada servidor registado em Hosts (só leitura, guardado à parte da CMDB)",
            s.inventario_cron,
            _defender_ok(s),
            engine.trigger_defender_n8n if s.agendador == "n8n" else engine.trigger_defender,
            fila="defender",
            trabalho="ponte:defender",
            resumo=_r_defender,
            espera=5,
            limite=30,
            itens="Servidores",
        ),
        Automatismo(
            "watch",
            "Vigilante de atualizações",
            "Versões e vulnerabilidades novas dos componentes",
            f"*/{max(5, s.watch_interval_minutes)} * * * *",
            s.watch_enabled,
            engine.trigger_watch_n8n if s.agendador == "n8n" else engine.trigger_watch,
            fila="watch",
            trabalho="ponte:watch",
            resumo=_r_watch,
            espera=10,
            limite=30,
            itens="Novidades",
        ),
        Automatismo(
            "servers_check",
            "Agentes em silêncio",
            "Assinala os servidores cujo agente deixou de reportar",
            s.servers_cron,
            s.servers_enabled,
            lambda: engine.trigger_servers_check(Trigger.SCHEDULE),
            resumo=_r_silencio,
            espera=2,
            itens="Servidores em silêncio",
        ),
        Automatismo(
            "patch_cycle",
            "Ciclo de atualizações",
            "Começa um ciclo de atualizações por anéis",
            s.patch_cron,
            s.servers_enabled,
            lambda: engine.start_patch_cycle(Trigger.SCHEDULE),
            resumo=_r_ciclo,
            espera=2,
            itens="Anéis",
        ),
        Automatismo(
            "patch_advance",
            "Portões dos anéis",
            "Avança o ciclo de atualizações quando o anel anterior acaba",
            "*/10 * * * *",
            s.servers_enabled,
            engine.advance_patch,
            resumo=_r_ciclo,
            espera=2,
            itens="Anéis",
        ),
        Automatismo(
            "perimetro",
            "Descoberta do perímetro",
            "RIPE, ASN, certificados e DNS: só sugere",
            s.perimetro_cron,
            True,
            engine.trigger_perimetro_n8n if s.agendador == "n8n" else engine.trigger_perimetro,
            fila="misc",
            trabalho="ponte:perimetro",
            resumo=_r_perimetro,
            espera=30,
            limite=90,
            itens="Sugestões novas",
        ),
        Automatismo(
            "health",
            "Saúde das dependências",
            "DefectDojo, Greenbone, WPScan, cofre",
            "*/10 * * * *",
            True,
            engine.refresh_health,
            fila="misc",
            resumo=_r_saude,
            espera=5,
            limite=15,
            itens="Dependências",
        ),
        Automatismo(
            "purge",
            "Limpeza",
            "Apaga as execuções mais antigas do que a retenção",
            "11 4 * * *",
            True,
            lambda: engine.store.purge_older_than(s.retention_days),
            resumo=_r_limpeza,
            espera=2,
            itens="Limpeza",
        ),
    ]
    return {a.id: a for a in lista}


def ultimos(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state(ESTADO, {}) or {}


def registar(store: JsonStore, aid: str, resultado: str, por: str, detalhe: str = "") -> dict[str, Any]:
    u = ultimos(store)
    e = {"em": utcnow().isoformat(), "resultado": resultado, "por": por, "detalhe": detalhe[:300]}
    anterior = u.get(aid) or {}
    e["contagem"] = int(anterior.get("contagem") or 0) + 1
    if resultado == "erro":
        e["ultimo_ok"] = anterior.get("ultimo_ok") or ""
    else:
        e["ultimo_ok"] = e["em"]
    u[aid] = e
    store.set_state(ESTADO, u)
    return e


# ---------------------------------------------------------------------------- execuções
_FUTUROS: dict[str, Future[Any]] = {}  # execução → trabalho em curso (só em memória: um reinício perde-as)
_FIM: dict[str, str] = {}  # execução → quando o trabalho acabou de facto (não quando o n8n perguntou)
_LOCK = threading.Lock()


def _execucoes(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state(EXECUCOES, {}) or {}


def _guardar(store: JsonStore, ex: dict[str, Any]) -> None:
    with _LOCK:
        todas = _execucoes(store)
        todas[ex["execucao"]] = ex
        if len(todas) > MAX_EXECUCOES:
            for velho in sorted(todas, key=lambda k: todas[k]["inicio"])[: len(todas) - MAX_EXECUCOES]:
                todas.pop(velho, None)
        store.set_state(EXECUCOES, todas)


def _serial(r: Any) -> Any:
    """O que o arranque devolveu (ids de execuções, um Run, um ciclo…), em JSON."""
    if r is None or isinstance(r, bool | int | float | str):
        return r
    if isinstance(r, list | tuple):
        return [_serial(x) for x in r]
    if isinstance(r, dict):
        return {str(k): _serial(v) for k, v in r.items()}
    rid = getattr(r, "id", None)
    return {"id": rid} if rid else str(r)


def correr(engine: Any, aid: str, por: str) -> dict[str, Any]:
    """Arranca um automatismo agora e devolve o id da execução. Nunca lança: o resultado diz o que aconteceu."""
    reg = registo(engine)
    a = reg.get(aid)
    if a is None:
        return {"id": aid, "resultado": "desconhecido"}
    eid = uuid.uuid4().hex[:16]
    ex: dict[str, Any] = {
        "id": aid,
        "nome": a.nome,
        "execucao": eid,
        "por": por,
        "inicio": utcnow().isoformat(),
        "fim": None,
        "estado": "a_correr",
    }
    if not a.ativo:
        detalhe = "o serviço desta tarefa está desligado na configuração"
        registar(engine.store, aid, "desligado", por, detalhe)
        ex.update(estado="desligado", fim=ex["inicio"], resumo={"nota": detalhe}, itens=[], defectdojo=[])
        _guardar(engine.store, ex)
        return {**_publico(ex, a), "resultado": "desligado"}
    antes = engine.futuros.get(a.fila) if a.fila else None
    try:
        r = a.correr()
    except Exception as exc:  # o n8n vê o erro e o workflow de erros avisa
        registar(engine.store, aid, "erro", por, f"{exc.__class__.__name__}: {exc}")
        ex.update(estado="falhou", fim=utcnow().isoformat(), erro=str(exc)[:300])
        _guardar(engine.store, ex)
        return {**_publico(ex, a), "resultado": "erro", "detalhe": str(exc)[:300]}
    ex["retorno"] = _serial(r)
    fut = engine.futuros.get(a.fila) if a.fila else None
    if fut is antes or (a.resumo is _r_scan and r == []):
        fut = None  # nada novo nesta fila, ou um lote sem hosts: não há nada a esperar
    if r is False or (r is None and aid == "risk_daily"):
        registar(engine.store, aid, "ocupado", por, "já havia uma igual a correr")
        nota = {"nota": "já havia uma igual a correr"}
        ex.update(estado="ocupado", fim=utcnow().isoformat(), resumo=nota, itens=[], defectdojo=[])
        _guardar(engine.store, ex)
        return {**_publico(ex, a), "resultado": "ocupado"}
    registar(engine.store, aid, "aceite", por, "")
    if fut is not None:
        with _LOCK:
            _FUTUROS[eid] = fut
        fut.add_done_callback(lambda _f, e=eid: _FIM.__setitem__(e, utcnow().isoformat()))
        _guardar(engine.store, ex)
        return {**_publico(ex, a), "resultado": "aceite"}
    _concluir(engine, a, ex, r)  # corre logo (ou não havia nada para fazer, ex.: lote sem hosts)
    return {**_publico(ex, a), "resultado": "aceite"}


def estado(engine: Any, aid: str, eid: str) -> dict[str, Any] | None:
    """Onde está uma execução; quando acaba, o resultado real (fica guardado)."""
    reg = registo(engine)
    a = reg.get(aid)
    ex = _execucoes(engine.store).get(eid)
    if a is None or ex is None or ex.get("id") != aid:
        return None
    if ex["estado"] == "a_correr":
        with _LOCK:
            fut = _FUTUROS.get(eid)
        if fut is None:
            ex.update(estado="perdida", fim=utcnow().isoformat(), erro="o Vigia reiniciou a meio desta execução")
            registar(engine.store, aid, "erro", ex["por"], ex["erro"])
            _guardar(engine.store, ex)
        elif fut.done():
            with _LOCK:
                _FUTUROS.pop(eid, None)
            exc = fut.exception()
            if exc is not None:
                fim = _FIM.pop(eid, None) or utcnow().isoformat()
                ex.update(estado="falhou", fim=fim, erro=f"{exc.__class__.__name__}: {exc}"[:300])
                registar(engine.store, aid, "erro", ex["por"], ex["erro"])
                _guardar(engine.store, ex)
            else:
                _concluir(engine, a, ex, fut.result())
        elif (utcnow() - datetime.fromisoformat(ex["inicio"])).total_seconds() > a.limite * 60:
            ex.update(estado="esgotada", fim=utcnow().isoformat(), erro=f"ainda a correr ao fim de {a.limite} min")
            registar(engine.store, aid, "erro", ex["por"], ex["erro"])
            _guardar(engine.store, ex)
    return _publico(ex, a)


def _concluir(engine: Any, a: Automatismo, ex: dict[str, Any], valor: Any) -> None:
    ctx = {"retorno": ex.get("retorno"), "valor": valor, "inicio": ex["inicio"]}
    try:
        res = a.resumo(engine, ctx) if a.resumo else Resultado({}, [], [])
    except Exception as exc:  # um resumo com um bug não esconde que o trabalho correu
        res = Resultado({"nota": f"o trabalho acabou, mas o resumo falhou: {exc}"}, [], [], ok=True)
    ex.update(
        estado="concluida" if res.ok else "falhou",
        fim=_FIM.pop(ex["execucao"], None) or utcnow().isoformat(),
        resumo=res.resumo,
        itens=res.itens[:MAX_ITENS],
        defectdojo=res.defectdojo[:MAX_ITENS],
    )
    if not res.ok:
        ex["erro"] = str(res.resumo.get("nota") or "o trabalho acabou com falhas")
    frase = ", ".join(f"{k} {v}" for k, v in res.resumo.items() if isinstance(v, int | float | str))[:300]
    registar(engine.store, a.id, "concluido" if res.ok else "erro", ex["por"], frase)
    _guardar(engine.store, ex)


def _publico(ex: dict[str, Any], a: Automatismo) -> dict[str, Any]:
    terminou = ex["estado"] != "a_correr"
    dur = None
    if ex.get("fim"):
        dur = round((datetime.fromisoformat(ex["fim"]) - datetime.fromisoformat(ex["inicio"])).total_seconds(), 1)
    return {
        "id": ex["id"],
        "automatismo": a.nome,
        "execucao": ex["execucao"],
        "estado": ex["estado"],
        "terminou": terminou,
        "ok": ex["estado"] in ("concluida", "ocupado", "desligado"),
        "inicio": ex["inicio"],
        "fim": ex.get("fim"),
        "duracao_s": dur,
        "erro": ex.get("erro", ""),
        "resumo": ex.get("resumo", {}),
        "itens": ex.get("itens", []),
        "defectdojo": ex.get("defectdojo", []),
    }


# ---------------------------------------------------------------------------- resultados reais
def _runs(engine: Any, ctx: dict[str, Any]) -> list[Any]:
    ids = ctx.get("retorno") or []
    ids = [i.get("id") if isinstance(i, dict) else i for i in (ids if isinstance(ids, list) else [ids])]
    return [r for r in (engine.store.get_run(i) for i in ids if i) if r is not None]


def _r_scan(engine: Any, ctx: dict[str, Any]) -> Resultado:
    runs = _runs(engine, ctx)
    gravidades = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    dd_tot = {"created": 0, "closed": 0, "reactivated": 0, "untouched": 0}
    itens, dd = [], []
    for r in runs:
        sev = {k.capitalize(): int(v or 0) for k, v in (r.stats.get("by_severity") or {}).items()}
        for k, v in sev.items():
            gravidades[k] = gravidades.get(k, 0) + v
        itens.append(
            {
                "host": r.host_name,
                "estado": str(r.status.value if hasattr(r.status, "value") else r.status),
                "findings": r.findings_total or 0,
                "critico": sev.get("Critical", 0),
                "alto": sev.get("High", 0),
                "medio": sev.get("Medium", 0),
                "baixo": sev.get("Low", 0),
                "duracao_s": r.duration_s,
                "erro": r.error_message or "",
            }
        )
        d = r.stats.get("dd") or {}
        if d:
            for k in dd_tot:
                dd_tot[k] += int(d.get(k) or 0)
            dd.append(
                {
                    "host": r.host_name,
                    "test_id": d.get("test_id"),
                    "criados": d.get("created", 0),
                    "fechados": d.get("closed", 0),
                    "reativados": d.get("reactivated", 0),
                    "inalterados": d.get("untouched", 0),
                }
            )
    falhados = sum(1 for i in itens if i["estado"] in ("failed", "interrupted"))
    resumo = {
        "hosts": len(runs),
        "concluidos": sum(1 for i in itens if i["estado"] in ("success", "warning")),
        "falhados": falhados,
        "saltados": sum(1 for i in itens if i["estado"] == "skipped"),
        "findings": sum(i["findings"] for i in itens),
        "critico": gravidades["Critical"],
        "alto": gravidades["High"],
        "medio": gravidades["Medium"],
        "baixo": gravidades["Low"],
        "defectdojo_criados": dd_tot["created"],
        "defectdojo_fechados": dd_tot["closed"],
        "defectdojo_reativados": dd_tot["reactivated"],
    }
    if not runs:
        resumo["nota"] = "nenhum host a analisar (sem hosts com esta fonte ligada, ou já em curso)"
    ok = not runs or falhados < len(runs)
    if not ok:
        resumo["nota"] = "todas as análises falharam: ver as execuções no Vigia"
    return Resultado(resumo, itens, dd, ok)


def _r_risk(engine: Any, ctx: dict[str, Any]) -> Resultado:
    runs = _runs(engine, ctx)
    if not runs:
        return Resultado({"nota": "sem execução"}, [], [], ok=False)
    r = runs[0]
    st = r.stats
    prio = st.get("by_priority") or {}
    feeds = st.get("feeds") or {}
    resumo = {
        "recalculo": str(r.status.value if hasattr(r.status, "value") else r.status),
        "findings": st.get("findings_total", 0),
        "atualizados_no_defectdojo": st.get("updated", 0),
        **{k: int(v) for k, v in prio.items()},
        "kev": st.get("kev", 0),
        "feeds": ", ".join(f"{k} {v.get('count')}" for k, v in feeds.items()),
    }
    if r.error_message:
        resumo["nota"] = r.error_message
    top = ((engine.store.get_state("risk_summary", {}) or {}).get("top") or [])[:MAX_ITENS]
    itens = [
        {
            "prioridade": t.get("priority"),
            "host": t.get("host"),
            "titulo": t.get("title"),
            "pontuacao": t.get("score"),
            "kev": bool(t.get("kev")),
            "cves": ", ".join(t.get("cves") or [])[:200],
            "prazo": t.get("planned"),
        }
        for t in top
        if t.get("priority") in ("P1", "P2")
    ]
    dd = [
        {
            "findings_avaliados": st.get("findings_total", 0),
            "prioridade_escrita": st.get("updated", 0),
            "erros": st.get("errors", 0),
        }
    ]
    return Resultado(resumo, itens, dd, ok=resumo["recalculo"] in ("success", "warning"))


def _r_radar(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or {}
    if v.get("ocupado"):
        return Resultado({"nota": "já havia uma ronda a correr"}, [], [])
    avisos = engine.store.get_state("radar.avisos", {}) or {}
    desde = v.get("em") or ctx["inicio"]  # o instante da ronda (com o n8n, o início da tarefa)
    itens = []
    for aid, a in avisos.items():
        if not a.get("afeta") or max(a.get("mudou_em") or "", a.get("visto_em") or "") < desde:
            continue
        itens.append(
            {
                "aviso": aid,
                "titulo": (a.get("titulo") or "")[:160],
                "cvss": a.get("cvss"),
                "epss_percentil": a.get("epss_percentil"),
                "explorada": bool(a.get("explorada")),
                "exploits": bool(a.get("exploits")),
                "ativos": ", ".join(str(m.get("nome") or m.get("ativo")) for m in a["afeta"][:20]),
                "certeza": ", ".join(sorted({m.get("certeza", "") for m in a["afeta"]})),
            }
        )
    itens.sort(key=lambda x: (not x["explorada"], not x["exploits"], -(x["cvss"] or 0)))
    resumo = {
        "chegados": v.get("chegados", 0),
        "mudados": v.get("mudados", 0),
        "afetam_ativos_agora": len(itens),
        "afetam_ativos_total": v.get("afetam", 0),
        "alertas": v.get("alertas", 0),
        "fontes_com_erro": ", ".join(v.get("erros") or []),
        "duracao_s": v.get("duracao", 0),
    }
    return Resultado(resumo, itens, [])


def _r_inventario(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or {}
    res = engine.store.get_state("inventario.resultado", {}) or {}
    r = res.get("resumo") or {}
    props: dict[str, int] = {}
    for p in res.get("propostas") or []:
        props[p.get("acao", "?")] = props.get(p.get("acao", "?"), 0) + 1
    lac = r.get("lacunas") or {}
    resumo = {
        "fontes_ok": ", ".join(v.get("ok") or []) or "nenhuma",
        "fontes_com_erro": ", ".join(f"{k}: {e}" for k, e in (v.get("erros") or {}).items())[:300],
        "fontes_por_configurar": ", ".join(v.get("ignorados") or []),
        "ativos": r.get("ativos", 0),
        **{f"lacuna_{k}": n for k, n in lac.items()},
        **{f"cmdb_{k}": n for k, n in props.items()},
    }
    itens = [{"fonte": f, "observacoes": n, "estado": "lida"} for f, n in (r.get("fontes") or {}).items()]
    for f, e in (v.get("erros") or {}).items():
        itens.append({"fonte": f, "observacoes": 0, "estado": f"erro: {e}"[:200]})
    for f in v.get("ignorados") or []:
        itens.append({"fonte": f, "observacoes": 0, "estado": "por configurar"})
    return Resultado(resumo, itens, [])


def _defender_ok(s: Settings) -> bool:
    from vulnflux.defender import servico

    return servico.configurado(s)[0]


def _r_defender(engine: Any, ctx: dict[str, Any]) -> Resultado:
    from vulnflux.defender import servico

    v = ctx.get("valor") or {}
    c = v.get("contagem") or {}
    resumo = {
        "servidores": v.get("servidores", 0),
        "encontrados": c.get("encontrado", 0),
        "varias_maquinas": c.get("ambiguo", 0),
        "sem_defender": c.get("nao_encontrado", 0),
        "erros": c.get("erro", 0),
        "com_avisos": v.get("com_avisos", 0),
        "api": v.get("api", ""),
    }
    regs = engine.store.get_state(servico.MAQUINAS, {}) or {}
    itens = [
        {
            "servidor": r.get("nome"),
            "estado": servico.ESTADOS.get(r.get("estado", ""), r.get("estado")),
            "no_defender": (r.get("maquina") or {}).get("fqdn", ""),
            "avisos": "; ".join(r.get("avisos") or []) or r.get("erro", ""),
        }
        for r in regs.values()
    ]
    return Resultado(resumo, itens, [])


def _r_watch(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or {}
    n = int(v.get("new_events") or 0)
    ev = (engine.store.get_state("watch_events", []) or [])[:n]
    itens = [
        {
            "tipo": e.get("kind"),
            "gravidade": e.get("severity"),
            "titulo": e.get("title"),
            "sites": ", ".join(e.get("sites") or [])[:200],
            "acao": e.get("action", ""),
        }
        for e in ev
    ]
    resumo = {
        "novidades": n,
        "componentes": v.get("components", 0),
        "sites": v.get("sites", 0),
        "pedidos": v.get("requests", 0),
        "erros": len(v.get("errors") or []),
    }
    return Resultado(resumo, itens, [])


def _r_wp_detect(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or {}
    dados = engine.store.get_state("wp_detect", {}) or {}
    nomes = {h.id: h.name for h in engine.store.list_hosts()}
    itens = [
        {
            "host": nomes.get(k, k),
            "wordpress": d.get("is_wp"),
            "detalhe": str(d.get("error") or "; ".join(d.get("evidence") or []))[:160],
        }
        for k, d in dados.items()
    ]
    resumo = {
        "verificados": v.get("checked", 0),
        "wordpress": v.get("wordpress", 0),
        "sem_wordpress": v.get("not_wordpress", 0),
        "sem_resposta": v.get("no_answer", 0),
    }
    return Resultado(resumo, itens, [])


def _r_silencio(engine: Any, ctx: dict[str, Any]) -> Resultado:
    ids = ctx.get("retorno") or []
    nomes = {h.id: h.name for h in engine.store.list_hosts()}
    itens = [{"servidor": nomes.get(i, i)} for i in ids]
    return Resultado({"servidores_em_silencio_novos": len(ids)}, itens, [])


def _r_ciclo(engine: Any, ctx: dict[str, Any]) -> Resultado:
    ret = ctx.get("retorno")
    ciclos = sorted(engine.store.list_cycles(), key=lambda c: c.get("created_at") or "", reverse=True)
    ciclo = ret if isinstance(ret, dict) and ret.get("rings") else (ciclos[0] if ciclos else None)
    if not ciclo:
        return Resultado({"nota": "nenhum ciclo de atualizações em curso"}, [], [])
    aneis = ciclo.get("rings") or []
    itens = [
        {
            "anel": r.get("name") or i,
            "estado": r.get("status"),
            "servidores": len(r.get("servers") or []),
            "pendentes": sum(1 for x in r.get("servers") or [] if x.get("status") == "pendente"),
        }
        for i, r in enumerate(aneis)
    ]
    resumo = {"ciclo": ciclo.get("id"), "ciclo_estado": ciclo.get("status"), "aneis": len(aneis)}
    if ciclo.get("note"):
        resumo["nota"] = ciclo["note"]
    return Resultado(resumo, itens, [])


def _r_perimetro(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or {}
    n = int(v.get("sugestoes_novas") or 0)
    data = engine.store.get_state("perimetro", {}) or {}
    sug = (data.get("sugestoes") or [])[-n:] if n else []
    itens = [{"tipo": x.get("tipo"), "valor": x.get("valor"), "origem": x.get("origem")} for x in sug]
    resumo = {
        "sugestoes_novas": n,
        "nomes_avaliados": v.get("nomes_avaliados", 0),
        "fora_do_perimetro": v.get("fora_do_perimetro", 0),
        "nomes_em_certificados": v.get("nomes_ct", 0),
        "erros": len(v.get("erros") or []),
    }
    return Resultado(resumo, itens, [])


def _r_saude(engine: Any, ctx: dict[str, Any]) -> Resultado:
    v = ctx.get("valor") or engine.store.get_state("health", {}) or {}
    itens = [{"dependencia": k, "estado": d.get("status"), "detalhe": d.get("message")} for k, d in v.items()]
    contagem: dict[str, int] = {}
    for i in itens:
        contagem[str(i["estado"])] = contagem.get(str(i["estado"]), 0) + 1
    return Resultado(contagem, itens, [])


def _r_limpeza(engine: Any, ctx: dict[str, Any]) -> Resultado:
    n = ctx.get("retorno") or 0
    return Resultado({"execucoes_apagadas": n, "retencao_dias": engine.settings.retention_days}, [], [])


# ---------------------------------------------------------------------------- workflows n8n
def gerar(engine: Any, destino: Path) -> list[Path]:
    """Escreve um workflow por automatismo (e o de falhas) em `destino` (vulnflux/n8n_workflows.py)."""
    from vulnflux import n8n_workflows

    return n8n_workflows.gerar(registo(engine).values(), destino, engine.settings.timezone)


def _engine_de_omissao() -> Any:
    """Engine sem agendador e com a configuração de omissão (os workflows saem iguais em qualquer máquina)."""
    import tempfile

    from vulnflux.engine import Engine

    d = Path(tempfile.mkdtemp())
    settings = Settings(_env_file=None, data_dir=d, wpscan_mode="partilhado", greenbone_enabled=True)
    return Engine(settings, JsonStore(d), start_scheduler=False)


if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) == 3 and sys.argv[1] == "workflows":
        for f in gerar(_engine_de_omissao(), Path(sys.argv[2])):
            print(f)
    else:
        print("uso: python -m vulnflux.automatismos workflows <pasta>", file=sys.stderr)
        sys.exit(2)
