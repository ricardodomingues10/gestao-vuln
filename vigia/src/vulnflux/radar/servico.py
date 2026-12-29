"""Ronda do radar: consulta as fontes, junta os avisos do mesmo CVE, enriquece, cruza com o inventário e alerta.

Corre de VF_RADAR_MINUTOS em VF_RADAR_MINUTOS minutos (30 por omissão) e a pedido. Cada fonte tem o seu
cursor (a última coisa vista), por isso uma ronda só traz o que é novo; uma fonte que falha não para as
outras e o erro fica na página. A primeira ronda vai buscar os últimos 2 dias.

Estado (store, pasta state/):
    radar.avisos      id → aviso juntado + ativos afetados (janela de VF_RADAR_DIAS dias)
    radar.cursores    fonte → último momento visto
    radar.pendentes   CVE por ler na CVE List (os que passam do limite por ronda)
    radar.fontes      fonte → última ronda boa, erro, quantos avisos trouxe
    radar.ronda       resumo da última ronda (quando, quanto tempo, quantos novos e afetados)

Alertas (eventos para o SIEM, webhook e email do vigilante), uma vez por aviso e ativo: um aviso explorado
ou com exploit público que toca um ativo (confirmado ou provável).
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import requests

from vulnflux import events
from vulnflux.config import Settings
from vulnflux.inventario import servico as inventario
from vulnflux.radar import correspondencia as corr
from vulnflux.radar import fontes as fx
from vulnflux.radar import risco
from vulnflux.risk.feeds import FeedCache
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)
_LOCK = threading.Lock()
A_CORRER = {"desde": ""}

MAX_RESOLVIDOS = 5000  # histórico de correções para as métricas
MAX_AFETA = 200  # ativos guardados por aviso (os de maior risco); afeta_total diz quantos eram
ORDEM_FONTE = ("CVE List", "KEV (CISA)", "EUVD", "GitHub")


def avisos(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state("radar.avisos", {}) or {}


def _agora() -> datetime:
    return datetime.now(UTC)


# ---------------------------------------------------------------------------- junção
def juntar(velho: dict[str, Any] | None, novo: dict[str, Any], agora: str) -> tuple[dict[str, Any], bool]:
    """Junta o que uma fonte diz com o que já se sabia. Devolve (aviso, mudou)."""
    if velho is None:
        novo = {**novo, "visto_em": agora, "mudou_em": agora}
        return novo, True
    a = dict(velho)
    antes = (
        a.get("cvss"),
        a.get("explorada"),
        sorted(a.get("fontes", {})),
        len(a.get("afetados") or []),
        a.get("atualizado"),
    )
    oficial = "CVE List" in novo.get("fontes", {})
    if oficial or not a.get("titulo") or a.get("so_referencia"):
        for k in ("titulo", "resumo"):
            if novo.get(k) and (oficial or not a.get(k) or a.get("so_referencia")):
                a[k] = novo[k]
    a["fontes"] = {**a.get("fontes", {}), **novo.get("fontes", {})}
    a["aliases"] = list(dict.fromkeys([*a.get("aliases", []), *novo.get("aliases", [])]))[:15]
    if novo.get("publicado") and (not a.get("publicado") or novo["publicado"] < a["publicado"]):
        a["publicado"] = novo["publicado"]
    a["atualizado"] = max(a.get("atualizado") or "", novo.get("atualizado") or "")
    if novo.get("cvss") is not None and (oficial or a.get("cvss") is None):
        a["cvss"], a["cvss_versao"] = novo["cvss"], novo.get("cvss_versao") or a.get("cvss_versao", "")
    a["severidade"] = fx.severidade(a.get("cvss")) or novo.get("severidade") or a.get("severidade", "")
    a["explorada"] = bool(a.get("explorada") or novo.get("explorada"))
    a["explorada_fontes"] = list(dict.fromkeys([*a.get("explorada_fontes", []), *novo.get("explorada_fontes", [])]))
    a["ssvc"] = {**a.get("ssvc", {}), **novo.get("ssvc", {})}
    a["cwe"] = list(dict.fromkeys([*a.get("cwe", []), *novo.get("cwe", [])]))[:5]
    if novo.get("afetados"):
        if oficial or not a.get("afetados"):
            a["afetados"] = novo["afetados"]
        else:
            vistos = {(x.get("fabricante"), x.get("produto")) for x in a["afetados"]}
            a["afetados"] = a["afetados"] + [
                x for x in novo["afetados"] if (x.get("fabricante"), x.get("produto")) not in vistos
            ]
    a["palavras"] = " ".join(dict.fromkeys(f"{a.get('palavras', '')} {novo.get('palavras', '')}".split()))[:500]
    a["so_referencia"] = bool(a.get("so_referencia")) and bool(novo.get("so_referencia"))
    a["rejeitado"] = bool(novo.get("rejeitado")) if oficial else a.get("rejeitado", False)
    for k in ("kev_data", "kev_prazo", "ransomware", "acao", "cna", "epss_github", "fabricante_rss"):
        if novo.get(k):
            a[k] = novo[k]
    depois = (
        a.get("cvss"),
        a.get("explorada"),
        sorted(a.get("fontes", {})),
        len(a.get("afetados") or []),
        a.get("atualizado"),
    )
    mudou = antes != depois
    if mudou:
        a["mudou_em"] = agora
    return a, mudou


# ---------------------------------------------------------------------------- ronda
def _estado_fonte(estado: dict[str, Any], nome: str, *, erro: str = "", trouxe: int = 0) -> None:
    e = dict(estado.get(nome) or {})
    agora = _agora().isoformat()
    if erro:
        e.update(erro=erro[:300], erro_em=agora)
    else:
        e.update(erro="", ok_em=agora, trouxe=trouxe)
    estado[nome] = e


def ronda(
    store: JsonStore, settings: Settings, session: Any = None, *, agora: datetime | None = None
) -> dict[str, Any]:
    """Uma ronda pelas fontes. Com o n8n, `session` lê o que ele trouxe e `agora` é o início da tarefa."""
    if not _LOCK.acquire(blocking=False):
        return {"ocupado": True}
    A_CORRER["desde"] = _agora().isoformat()
    t0 = time.monotonic()
    try:
        return _ronda(store, settings, session or requests.Session(), t0, agora)
    finally:
        A_CORRER["desde"] = ""
        _LOCK.release()


def sondar(store: JsonStore, settings: Settings, http: Any, *, agora: datetime | None = None) -> None:
    """Com o n8n: os mesmos pedidos que a ronda faria (o que ainda não chegou fica na lista da sessão)."""
    from vulnflux.ponte import PorObter

    agora = agora or _agora()
    inicio = (agora - timedelta(days=2)).isoformat()
    cur: dict[str, str] = store.get_state("radar.cursores", {}) or {}
    pend: list[str] = store.get_state("radar.pendentes", []) or []

    def t(fn: Any) -> Any:
        try:
            return fn()
        except (PorObter, fx.ErroFonte):
            return None

    if settings.radar_kev:
        t(
            lambda: fx.kev(
                http, settings.radar_kev, cur.get("kev") or inicio, dict(store.get_state("radar.kev_http", {}) or {})
            )
        )
    if settings.radar_cvelist_delta:
        r = t(lambda: fx.cvelist_delta(http, settings.radar_cvelist_delta, cur.get("cvelist", "")))
        ids = r[0] if r else []
        for cid in list(dict.fromkeys([*pend, *ids]))[: settings.radar_max_registos]:
            try:  # pela mesma ordem da ronda: o repositório, e a API do CVE se lá não estiver
                if fx.cve_registo(http, cid) is None and settings.radar_cve_api:
                    fx.cve_registo(http, cid, settings.radar_cve_api)
            except PorObter:
                continue
    if settings.radar_euvd:
        t(lambda: fx.euvd(http, settings.radar_euvd, cur.get("euvd") or inicio))
    if settings.radar_github:
        token = settings.watch_github_token.get_secret_value()
        t(lambda: fx.github(http, settings.radar_github, cur.get("github") or inicio, token))
    for nome, url in fx.rss_lista(settings.radar_rss):
        t(lambda nome=nome, url=url: fx.rss(http, nome, url, cur.get(f"rss:{nome}") or inicio))


def _ronda(store: JsonStore, settings: Settings, http: Any, t0: float, agora: datetime | None = None) -> dict[str, Any]:
    agora = agora or _agora()
    agora_iso = agora.isoformat()
    inicio = (agora - timedelta(days=2)).isoformat()
    cur: dict[str, str] = store.get_state("radar.cursores", {}) or {}
    est: dict[str, Any] = store.get_state("radar.fontes", {}) or {}
    pend: list[str] = store.get_state("radar.pendentes", []) or []
    chegados: list[dict[str, Any]] = []

    def correr(nome: str, fn: Any) -> None:
        try:
            itens = fn()
            chegados.extend(itens)
            _estado_fonte(est, nome, trouxe=len(itens))
        except fx.ErroFonte as exc:
            _estado_fonte(est, nome, erro=str(exc))
        except Exception as exc:  # uma fonte com dados inesperados não para as outras
            log.exception("radar: fonte %s", nome)
            _estado_fonte(est, nome, erro=f"erro interno: {exc.__class__.__name__}")

    if settings.radar_kev:
        kev_cache: dict[str, str] = store.get_state("radar.kev_http", {}) or {}
        correr("KEV (CISA)", lambda: fx.kev(http, settings.radar_kev, cur.get("kev") or inicio, kev_cache))
        store.set_state("radar.kev_http", kev_cache)
    if settings.radar_cvelist_delta:

        def cvelist() -> list[dict[str, Any]]:
            ids, ultimo = fx.cvelist_delta(http, settings.radar_cvelist_delta, cur.get("cvelist", ""))
            cur["cvelist"] = ultimo
            fila = list(dict.fromkeys([*pend, *ids]))
            lidos = []
            for cid in fila[: settings.radar_max_registos]:
                rec = fx.cve_registo(http, cid) or (
                    fx.cve_registo(http, cid, settings.radar_cve_api) if settings.radar_cve_api else None
                )
                if rec:
                    lidos.append(rec)
            pend[:] = fila[settings.radar_max_registos :][:5000]
            return lidos

        correr("CVE List", cvelist)
    if settings.radar_euvd:
        correr("EUVD", lambda: fx.euvd(http, settings.radar_euvd, cur.get("euvd") or inicio))
    if settings.radar_github:
        token = settings.watch_github_token.get_secret_value()
        correr("GitHub", lambda: fx.github(http, settings.radar_github, cur.get("github") or inicio, token))
    for nome, url in fx.rss_lista(settings.radar_rss):
        correr(nome, lambda nome=nome, url=url: fx.rss(http, nome, url, cur.get(f"rss:{nome}") or inicio))

    for nome in ("kev", "euvd", "github"):
        cur[nome] = agora_iso
    for nome, _ in fx.rss_lista(settings.radar_rss):
        if not (est.get(nome) or {}).get("erro"):
            cur[f"rss:{nome}"] = agora_iso

    todos = avisos(store)
    mudados: set[str] = set()
    for novo in chegados:
        aid = novo["id"]
        todos[aid], mudou = juntar(todos.get(aid), novo, agora_iso)
        if mudou:
            mudados.add(aid)
    # CVE citados por outras fontes e ainda sem o registo oficial: ler na ronda seguinte
    for aid in mudados:
        a = todos[aid]
        if aid.startswith("CVE-") and "CVE List" not in a.get("fontes", {}) and aid not in pend:
            pend.append(aid)

    enriquecer(store, settings, todos, mudados, http)
    novos_afetados = cruzar(store, settings, todos, mudados)
    alertas = alertar(store, settings, todos, novos_afetados)
    limite = (agora - timedelta(days=settings.radar_dias)).isoformat()
    todos = {
        k: v
        for k, v in todos.items()
        if max(v.get("publicado") or "", v.get("mudou_em") or "", v.get("visto_em") or "") >= limite
    }

    store.set_state("radar.avisos", todos)
    store.set_state("radar.cursores", cur)
    store.set_state("radar.pendentes", pend[:5000])
    store.set_state("radar.fontes", est)
    resumo = {
        "em": agora_iso,
        "duracao": round(time.monotonic() - t0, 1),
        "chegados": len(chegados),
        "mudados": len(mudados),
        "afetam": len([a for a in todos.values() if a.get("afeta")]),
        "alertas": alertas,
        "pendentes": len(pend),
        "erros": [n for n, e in est.items() if e.get("erro")],
    }
    store.set_state("radar.ronda", resumo)
    return resumo


def enriquecer(
    store: JsonStore, settings: Settings, todos: dict[str, dict[str, Any]], ids: set[str], http: requests.Session
) -> None:
    """EPSS, exploits públicos e KEV dos feeds da página Prioridades (os mesmos números nos dois sítios)."""
    cache = FeedCache(settings, store, http)
    cves = [i for i in ids if i.startswith("CVE-")]
    if not cves:
        return
    intel = cache.lookup(cves)
    for cid, it in intel.items():
        a = todos.get(cid)
        if a is None:
            continue
        a["epss"], a["epss_percentil"] = it.epss, it.epss_percentile
        a["exploits"] = sorted(it.exploits)
        if it.kev:
            a["kev"] = True
            a["explorada"] = True
            if "KEV (CISA)" not in a.get("explorada_fontes", []):
                a.setdefault("explorada_fontes", []).append("KEV (CISA)")
            a["kev_prazo"] = a.get("kev_prazo") or (it.kev_due.isoformat() if it.kev_due else "")
            a["ransomware"] = a.get("ransomware") or it.ransomware


def cruzar(
    store: JsonStore, settings: Settings, todos: dict[str, dict[str, Any]], ids: set[str]
) -> list[tuple[str, dict[str, Any]]]:
    """Recalcula os ativos afetados dos avisos mudados (todos, se o inventário mudou desde a última vez)."""
    inv = inventario.resultado(store)
    gerado = inv.get("gerado_em", "")
    marca = store.get_state("radar.inventario_em", "")
    alvo = set(todos) if gerado != marca else ids
    vigiar = [v.strip() for v in (settings.radar_vigiar or "").split(",") if v.strip()]
    idx = corr.Indice(inv.get("ativos") or [], vigiar)
    from vulnflux import perimetro as _per

    expostos = risco.exposicao_do_perimetro((_per.load(store).get("exposicao") or {}).get("itens") or [])
    sla = settings.sla_days()
    agora = _agora().isoformat()
    ids_inventario = {x.get("id") for x in inv.get("ativos") or []}
    resolvidos: list[dict[str, Any]] = []
    novos: list[tuple[str, dict[str, Any]]] = []
    for aid in alvo:
        a = todos[aid]
        if a.get("rejeitado"):
            a["afeta"] = []
            continue
        antes = {m["ativo"]: m for m in a.get("afeta") or []}
        todos_pares = corr.avaliar(a, idx)
        for m in todos_pares:
            velho = antes.get(m["ativo"]) or {}
            m.update(risco.avaliar(a, m, expostos, sla, velho.get("descoberto") or agora))
        # o corte fica com os de maior risco (antes ficava com os primeiros por certeza e nome) e diz-se
        todos_pares.sort(key=lambda m: (-m["risco"], corr._ORDEM[m["certeza"]], m["nome"] or ""))
        a["afeta"] = todos_pares[:MAX_AFETA]
        a["afeta_total"] = len(todos_pares)
        a["risco"] = max((m["risco"] for m in a["afeta"]), default=0)
        a["prioridade"] = min((m["prioridade"] for m in a["afeta"]), default="")
        a["vigiados"] = corr.vigiados_no_texto(a, idx)
        novos += [(aid, m) for m in a["afeta"] if m["ativo"] not in antes]
        # o que deixou de estar afetado com o ativo ainda no inventário foi corrigido (atualizado, removido):
        # conta para o tempo de correção. Um ativo que saiu do inventário não é uma correção.
        agora_ids = {m["ativo"] for m in todos_pares}
        for ativo, m in antes.items():
            if ativo not in agora_ids and ativo in ids_inventario and m.get("certeza") != "a_rever":
                resolvidos.append(
                    {
                        "aviso": aid,
                        "ativo": ativo,
                        "nome": m.get("nome"),
                        "prioridade": m.get("prioridade") or "",
                        "descoberto": m.get("descoberto") or "",
                        "resolvido": agora,
                        "prazo": m.get("prazo") or "",
                    }
                )
    store.set_state("radar.inventario_em", gerado)
    if resolvidos:
        hist = (store.get_state("radar.resolvidos", []) or []) + resolvidos
        store.set_state("radar.resolvidos", hist[-MAX_RESOLVIDOS:])
    return novos


def metricas(store: JsonStore, dias: int = 90) -> dict[str, Any]:
    """Métricas do programa: tempo de correção e cumprimento do prazo por prioridade, e cobertura do inventário.

    Tempo de correção = do dia em que o radar viu o par aviso × ativo até ao dia em que deixou de o ver com o
    ativo ainda no inventário. "No prazo" = corrigido até à data limite (SLA da prioridade ou prazo da CISA)."""
    from statistics import median

    corte = (_agora() - timedelta(days=max(1, dias))).isoformat()
    por: dict[str, list[dict[str, Any]]] = {p: [] for p in ("P1", "P2", "P3", "P4")}
    for r in store.get_state("radar.resolvidos", []) or []:
        if r.get("resolvido", "") >= corte and r.get("prioridade") in por and r.get("descoberto"):
            por[r["prioridade"]].append(r)
    linhas = []
    for p, rs in por.items():
        dias_ = [
            max(0, (datetime.fromisoformat(r["resolvido"]) - datetime.fromisoformat(r["descoberto"])).days) for r in rs
        ]
        no_prazo = [r for r in rs if r.get("prazo") and r["resolvido"][:10] <= r["prazo"]]
        linhas.append(
            {
                "prioridade": p,
                "corrigidos": len(rs),
                "mediana_dias": round(median(dias_), 1) if dias_ else None,
                "no_prazo_pct": round(100 * len(no_prazo) / len(rs)) if rs else None,
            }
        )
    ativos = [
        x
        for x in (inventario.resultado(store).get("ativos") or [])
        if x.get("tipo") not in ("certificado", "aplicacao", "dominio") and x.get("estado") in ("ativo", "", None)
    ]
    com_software = [x for x in ativos if x.get("software") or x.get("cves")]
    return {
        "dias": dias,
        "por_prioridade": linhas,
        "abertos": _kpis_risco(avisos(store).values()),
        "cobertura": {
            "ativos": len(ativos),
            "com_software": len(com_software),
            "pct": round(100 * len(com_software) / len(ativos)) if ativos else None,
        },
    }


def alertar(
    store: JsonStore, settings: Settings, todos: dict[str, dict[str, Any]], novos: list[tuple[str, dict[str, Any]]]
) -> int:
    n = 0
    for aid, m in novos:
        a = todos[aid]
        # alerta por prioridade (P1/P2 com o contexto do ativo), não só por haver exploit: um CVE crítico sem
        # exploit num ativo crítico na Internet também chega ao SIEM; "a rever" nunca alerta sozinho
        urgente = m.get("prioridade") in ("P1", "P2")
        explorada = bool(a.get("explorada") or a.get("exploits"))
        if m["certeza"] == "a_rever" or not (urgente or explorada):
            continue
        sev = (
            "critical"
            if m.get("prioridade") == "P1" or (a.get("explorada") and m["certeza"] == "confirmado")
            else "high"
        )
        ev = events._event(
            "radar",
            sev,
            f"{aid} {'explorado' if a.get('explorada') else 'com exploit público'} afeta {m['nome']} "
            f"({corr.CERTEZA[m['certeza']]})",
            host=m["nome"] or "",
            data={
                "vulnerability": {
                    "id": aid,
                    "score": {"base": a.get("cvss")},
                    "description": (a.get("titulo") or "")[:300],
                },
                "radar": {
                    "certeza": m["certeza"],
                    "motivo": m["motivo"],
                    "fontes": list(a.get("fontes", {})),
                    "risco": m.get("risco"),
                    "prioridade": m.get("prioridade"),
                    "prazo": m.get("prazo"),
                    "porque": m.get("porque"),
                },
            },
            settings=settings,
        )
        if events.emit(store, settings, f"radar:{aid}:{m['ativo']}", ev):
            n += 1
    return n


def _kpis_risco(avisos_: Any) -> dict[str, int]:
    """Pares aviso × ativo por prioridade, fora de prazo, sem contexto e cortados (para a página e as métricas)."""
    hoje = _agora().date().isoformat()
    k = {"p1": 0, "p2": 0, "fora_prazo": 0, "sem_contexto": 0, "cortados": 0}
    for a in avisos_:
        if a.get("rejeitado"):
            continue
        k["cortados"] += max(0, (a.get("afeta_total") or 0) - len(a.get("afeta") or []))
        for m in a.get("afeta") or []:
            if m.get("certeza") == "a_rever":
                continue
            k["p1"] += m.get("prioridade") == "P1"
            k["p2"] += m.get("prioridade") == "P2"
            k["fora_prazo"] += bool(m.get("prazo")) and m["prazo"] < hoje and m.get("prioridade") in ("P1", "P2")
            k["sem_contexto"] += bool(m.get("sem_contexto"))
    return k


# ---------------------------------------------------------------------------- consulta (página)
FILTROS = {
    "afetam": "Afetam-nos",
    "exploradas": "Exploradas",
    "criticas": "Críticas",
    "vigiados": "Produtos vigiados",
    "todas": "Todas",
}


def consultar(
    store: JsonStore, filtro: str = "afetam", dias: int = 1, texto: str = "", limite: int = 300
) -> dict[str, Any]:
    todos = avisos(store)
    corte = (_agora() - timedelta(days=max(1, dias))).isoformat()
    t = (texto or "").strip().lower()
    itens = []
    for a in todos.values():
        quando = max(a.get("mudou_em") or "", a.get("publicado") or "")
        if quando < corte:
            continue
        if filtro == "afetam" and not a.get("afeta"):
            continue
        if filtro == "exploradas" and not a.get("explorada"):
            continue
        if filtro == "criticas" and a.get("severidade") != "critica" and not a.get("explorada"):
            continue
        if filtro == "vigiados" and not (a.get("afeta") or a.get("vigiados")):
            continue
        produtos = " ".join(x.get("nome", "") for x in a.get("afetados") or [])
        if t and t not in f"{a['id']} {a.get('titulo', '')} {produtos}".lower():
            continue
        itens.append(a)

    def peso(a: dict[str, Any]) -> tuple:
        confirmados = sum(1 for m in a.get("afeta") or [] if m["certeza"] == "confirmado")
        return (
            -bool(a.get("afeta")),
            -(a.get("risco") or 0),  # o risco do pior ativo afetado (criticidade × exposição × ameaça)
            -bool(a.get("explorada")),
            -confirmados,
            -(a.get("cvss") or 0),
            -(a.get("epss_percentil") or 0),
            a.get("id"),
        )

    itens.sort(key=peso)
    hoje = (_agora() - timedelta(days=1)).isoformat()
    recentes = [a for a in todos.values() if max(a.get("mudou_em") or "", a.get("publicado") or "") >= hoje]
    return {
        "itens": itens[:limite],
        "total": len(itens),
        "kpis": {
            "hoje": len(recentes),
            "afetam_hoje": len([a for a in recentes if a.get("afeta")]),
            "explorados_afetam": len([a for a in todos.values() if a.get("afeta") and a.get("explorada")]),
            "confirmados": len(
                [a for a in todos.values() if any(m["certeza"] == "confirmado" for m in a.get("afeta") or [])]
            ),
            "janela": len(todos),
            **_kpis_risco(todos.values()),
        },
    }


def ativos_afetados(store: JsonStore, ativo_id: str) -> list[dict[str, Any]]:
    """Avisos do radar que tocam num ativo (página do ativo no inventário)."""
    out = []
    for a in avisos(store).values():
        for m in a.get("afeta") or []:
            if m["ativo"] == ativo_id:
                out.append(
                    {
                        **{
                            k: a.get(k)
                            for k in (
                                "id",
                                "titulo",
                                "cvss",
                                "severidade",
                                "explorada",
                                "epss_percentil",
                                "exploits",
                                "publicado",
                            )
                        },
                        "certeza": m["certeza"],
                        "motivo": m["motivo"],
                        "produto": m.get("produto") or "",
                        "versao": m.get("versao") or "",
                        "prioridade": m.get("prioridade") or "",
                        "prazo": m.get("prazo") or "",
                        "risco": m.get("risco") or 0,
                    }
                )
    out.sort(key=lambda x: (not x["explorada"], -(x["cvss"] or 0)))
    return out
