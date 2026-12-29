"""Inventário → Servidores: cada servidor com o SO e os componentes, e as mesmas peças vistas ao contrário.

    por servidor     servidor → SO (com o fim de suporte) → em execução / instalado relevante (com as
                     vulnerabilidades já conhecidas de cada componente)
    por SO           SO e versão → servidores
    por componente   componente → versões → servidores

Os dados: o inventário reconciliado (o software que a CMDB trouxe), Radar → Já conhecidas (vulnerabilidades e
fim de suporte) e os hosts (etiquetas, exposição, criticidade). Nada é pedido às fontes aqui.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from vulnflux.conhecidas.produtos import relevante
from vulnflux.inventario import servico as inventario
from vulnflux.store import JsonStore

VISTAS = {"servidor": "Por servidor", "so": "Por SO", "componente": "Por componente"}
FILTROS = {
    "": "Todos",
    "p1p2": "Com P1 / P2",
    "kev": "Com KEV",
    "eol": "Sem suporte",
    "sem_software": "Sem software conhecido",
}
_ORDEM_EOL = {"sem_suporte": 0, "termina": 1, "desconhecido": 2, "suportado": 3, "": 4}


def _k(nome: str) -> str:
    return (nome or "").strip().lower()


def agrupar(servidores: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """As mesmas peças ao contrário: por SO e por componente (cada um com os servidores onde está)."""
    sos: dict[tuple[str, str], dict[str, Any]] = {}
    comps: dict[str, dict[str, Any]] = {}
    for s in servidores:
        k = (s["so"] or "SO não conhecido", s["so_versao"])
        g = sos.setdefault(k, {"so": k[0], "versao": k[1], "eol": s["so_eol"], "servidores": []})
        g["servidores"].append(s)
        for c in s["execucao"] + s["relevantes"] + s["encontrados"]:
            g2 = comps.setdefault(
                _k(c["nome"]), {"nome": c["nome"], "tipo": c["tipo"], "versoes": {}, "servidores": 0, "vulns": 0}
            )
            if c["tipo"] == "execucao":
                g2["tipo"] = "execucao"
            v = g2["versoes"].setdefault(c["versao"], {"versao": c["versao"], "servidores": [], "vulns": 0, "eol": ""})
            v["servidores"].append(s)
            v["vulns"] = max(v["vulns"], c["vulns"])
            v["eol"] = v["eol"] or c["eol"]
    for g2 in comps.values():
        g2["servidores"] = len({s["id"] for v in g2["versoes"].values() for s in v["servidores"]})
        g2["vulns"] = sum(v["vulns"] for v in g2["versoes"].values())
        g2["versoes"] = sorted(g2["versoes"].values(), key=lambda v: v["versao"])
    por_so = sorted(
        sos.values(), key=lambda g: (_ORDEM_EOL.get(g["eol"].get("estado", ""), 4), -len(g["servidores"]), g["so"])
    )
    por_componente = sorted(
        comps.values(), key=lambda g: (g["tipo"] != "execucao", -g["vulns"], -g["servidores"], _k(g["nome"]))
    )
    return por_so, por_componente


def montar(
    store: JsonStore, q: str = "", ambiente: str = "", filtro: str = "", so_hosts: bool = False
) -> dict[str, Any]:
    res = inventario.resultado(store)
    todos = res.get("ativos") or []
    so_hosts = so_hosts or bool(res.get("so_hosts"))
    ativos = (
        [a for a in todos if a.get("host_id")]
        if so_hosts
        else [a for a in todos if a["tipo"] in ("servidor", "rede") or a.get("host_id")]
    )
    hosts = {h.id: h for h in store.list_hosts()}
    cmdb = store.get_state("inventario.ucmdb_detalhe", {}) or {}

    # vulnerabilidades já conhecidas, por ativo e por componente
    por_comp: dict[tuple[str, str], dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "p1p2": 0, "kev": False, "ids": []}
    )
    por_ativo: dict[str, dict[str, int]] = defaultdict(lambda: {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "kev": 0})
    for ach in (store.get_state("conhecidas.achados", {}) or {}).values():
        for m in ach.get("afeta") or []:
            if m.get("certeza") == "a_rever":
                continue
            pa = por_ativo[m["ativo"]]
            pa[m.get("prioridade") or "P4"] = pa.get(m.get("prioridade") or "P4", 0) + 1
            pa["kev"] += bool(ach.get("kev"))
            for prod in (m.get("produto") or "").split(", "):
                c = por_comp[(m["ativo"], _k(prod))]
                c["total"] += 1
                c["p1p2"] += m.get("prioridade") in ("P1", "P2")
                c["kev"] = c["kev"] or bool(ach.get("kev"))
                if len(c["ids"]) < 5:
                    c["ids"].append(ach["id"])
    eol: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in store.get_state("conhecidas.eol", []) or []:
        eol[e["ativo"]].append(e)

    t = _k(q)
    servidores = []
    for a in ativos:
        h = hosts.get(a.get("host_id") or "")
        so_eol = next((e for e in eol[a["id"]] if e["fonte_produto"] in ("windows-server", "rhel")), None)
        eol_comp = {_k(e["produto"]): e for e in eol[a["id"]] if e is not so_eol}

        def comp(s: dict[str, Any], aid: str = a["id"], eol_comp: dict[str, Any] = eol_comp) -> dict[str, Any]:
            v = por_comp.get((aid, _k(s.get("nome") or s["produto"])))
            return {
                "nome": s.get("nome") or s["produto"],
                "versao": s.get("versao") or "",
                "tipo": s.get("tipo") or "",
                "fabricante": s.get("fabricante") or "",
                "vulns": v["total"] if v else 0,
                "p1p2": v["p1p2"] if v else 0,
                "kev": bool(v and v["kev"]),
                "ids": v["ids"] if v else [],
                "eol": (eol_comp.get(_k(s.get("nome") or s["produto"])) or {}).get("estado", ""),
            }

        sw = a.get("software") or []
        execucao = [comp(s) for s in sw if s.get("tipo") == "execucao"]
        instalados = [s for s in sw if s.get("tipo") != "execucao"]
        relevantes = [comp(s) for s in instalados if relevante(s.get("nome") or s["produto"])]
        com_vulns = {(c["nome"], c["versao"]) for c in relevantes}
        relevantes += [
            comp(s)
            for s in instalados
            if (s.get("nome") or s["produto"], s.get("versao") or "") not in com_vulns
            and por_comp.get((a["id"], _k(s.get("nome") or s["produto"])))
        ]
        encontrados = []
        if t:  # a pesquisa também vê os pacotes que não se mostram
            vistos = {(c["nome"], c["versao"]) for c in execucao + relevantes}
            encontrados = [
                comp(s)
                for s in instalados
                if t in _k(f"{s.get('nome') or s['produto']} {s.get('versao')}")
                and (s.get("nome") or s["produto"], s.get("versao") or "") not in vistos
            ][:50]
        relevantes.sort(key=lambda c: (-c["p1p2"], -c["vulns"], _k(c["nome"])))
        execucao.sort(key=lambda c: (-c["p1p2"], -c["vulns"], _k(c["nome"])))
        pv = por_ativo.get(a["id"]) or {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "kev": 0}
        so_v = {"total": 0, "p1p2": 0, "kev": False}
        for (aid2, prod), v in por_comp.items():
            if aid2 == a["id"] and prod.endswith("(so)"):
                so_v = {
                    "total": so_v["total"] + v["total"],
                    "p1p2": so_v["p1p2"] + v["p1p2"],
                    "kev": so_v["kev"] or v["kev"],
                }
        srv = {
            "id": a["id"],
            "nome": a.get("nome") or a.get("fqdn") or (a.get("ips") or [""])[0],
            "fqdn": a.get("fqdn") or "",
            "ips": a.get("ips") or [],
            "host": h,
            "cmdb": cmdb.get(a.get("host_id") or "") or {},
            "na_cmdb": any(f.startswith("ucmdb") for f in a.get("fontes") or {}),
            "ambiente": a.get("ambiente") or (h.environment if h else ""),
            "exposicao": a.get("exposicao") or (h.exposure if h else ""),
            "criticidade": a.get("criticidade") or (h.criticality if h else ""),
            "etiquetas": list(h.tags) if h else [],
            "so": a.get("so") or "",
            "so_versao": a.get("so_versao") or "",
            "so_eol": so_eol or {},
            "so_vulns": so_v,
            "execucao": execucao,
            "relevantes": relevantes,
            "encontrados": encontrados,
            "outros": max(0, len(instalados) - len(relevantes)),
            "total": len(sw),
            "vulns": pv,
        }
        alvo = " ".join(
            [srv["nome"], srv["fqdn"], *srv["ips"], srv["so"], srv["so_versao"], srv["ambiente"], *srv["etiquetas"]]
            + [f"{c['nome']} {c['versao']}" for c in execucao + relevantes]
        ).lower()
        if t and t not in alvo and not encontrados:
            continue
        if ambiente and srv["ambiente"] != ambiente:
            continue
        if filtro == "p1p2" and not (pv["P1"] or pv["P2"]):
            continue
        if filtro == "kev" and not pv["kev"]:
            continue
        if (
            filtro == "eol"
            and (srv["so_eol"].get("estado") != "sem_suporte")
            and not any(c["eol"] == "sem_suporte" for c in execucao + relevantes)
        ):
            continue
        if filtro == "sem_software" and srv["total"]:
            continue
        servidores.append(srv)
    servidores.sort(
        key=lambda s: (
            -(s["vulns"]["P1"] * 1000 + s["vulns"]["P2"] * 100 + s["vulns"]["kev"]),
            _ORDEM_EOL.get(s["so_eol"].get("estado", ""), 4),
            s["exposicao"] != "internet",
            _k(s["nome"]),
        )
    )

    por_so, por_componente = agrupar(servidores)
    return {
        "servidores": servidores,
        "por_so": por_so,
        "por_componente": por_componente,
        "ambientes": sorted({a.get("ambiente") or "" for a in ativos} - {""}),
        "total": len(ativos),
        "so_hosts": so_hosts,
        "kpis": {
            "servidores": len(ativos),
            "com_software": sum(1 for a in ativos if a.get("software")),
            "na_cmdb": sum(1 for a in ativos if any(f.startswith("ucmdb") for f in a.get("fontes") or {})),
            "p1p2": sum(
                1
                for a in ativos
                if (por_ativo.get(a["id"]) or {}).get("P1") or (por_ativo.get(a["id"]) or {}).get("P2")
            ),
            "sem_suporte": len(
                {
                    e["ativo"]
                    for es in eol.values()
                    for e in es
                    if e["estado"] == "sem_suporte" and e["ativo"] in {a["id"] for a in ativos}
                }
            ),
        },
    }


_PRIO = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "": 4}


def vulnerabilidades_do_ativo(store: JsonStore, ativo_id: str) -> list[dict[str, Any]]:
    """As vulnerabilidades de um servidor agrupadas por componente: o SO primeiro, depois cada software (nome e
    versão), cada uma com a origem (já conhecida: KEV, NVD, Red Hat; ou novidade do radar)."""
    from vulnflux.conhecidas import servico as conhecidas
    from vulnflux.radar import servico as radar

    grupos: dict[tuple[bool, str, str], dict[str, Any]] = {}

    def juntar(item: dict[str, Any], origem: str) -> None:
        so = bool(item.get("so")) or (item.get("produto") or "").endswith("(SO)")
        k = (so, item.get("produto") or "(componente não identificado)", item.get("versao") or "")
        g = grupos.setdefault(k, {"so": so, "componente": k[1], "versao": k[2], "itens": {}, "por_prio": {}, "kev": 0})
        atual = g["itens"].get(item["id"])
        if atual:  # o mesmo CVE pelas duas vias: fica um, com as duas origens
            if origem not in atual["origens"]:
                atual["origens"].append(origem)
            return
        g["itens"][item["id"]] = {**item, "origens": [origem]}

    for x in conhecidas.do_ativo(store, ativo_id):
        juntar(x, x.get("fonte") or "já conhecida")
    for x in radar.ativos_afetados(store, ativo_id):
        juntar({**x, "kev": x.get("explorada")}, "radar (novidade)")
    out = []
    for g in grupos.values():
        itens = sorted(
            g["itens"].values(),
            key=lambda i: (_PRIO.get(i.get("prioridade") or "", 4), not i.get("kev"), -(i.get("cvss") or 0)),
        )
        for i in itens:
            p = i.get("prioridade") or ""
            g["por_prio"][p] = g["por_prio"].get(p, 0) + 1
            g["kev"] += bool(i.get("kev"))
        g["itens"] = itens
        g["pior"] = min((_PRIO.get(i.get("prioridade") or "", 4) for i in itens), default=4)
        out.append(g)
    out.sort(key=lambda g: (not g["so"], g["pior"], -g["kev"], -len(g["itens"]), g["componente"].lower()))
    return out
