"""Inventário num só sítio: cada servidor registado com o que a CMDB e o Defender dizem dele, lado a lado.

Nenhuma fonte escreve por cima da outra: a CMDB vem do inventário (vista.montar, com as pesquisas do Vigia)
e o Defender do seu estado próprio (defender.maquinas). Aqui só se juntam para mostrar, pesquisar e comparar.
"""

from __future__ import annotations

import re
from typing import Any

from vulnflux.defender import servico as dfs
from vulnflux.inventario import servico as inventario
from vulnflux.inventario import vista
from vulnflux.store import JsonStore

FILTROS = {
    "": "Todos",
    "p1p2": "Com P1 / P2 (Vigia)",
    "criticas": "Com críticas / altas (Defender)",
    "kev": "Com KEV",
    "eol": "SO ou componente sem suporte",
    "sem_defender": "Sem Defender (sem EDR)",
    "fora_cmdb": "Fora da CMDB",
    "discordam": "CMDB e Defender discordam no SO",
    "sem_software": "Sem software na CMDB",
}
VISTAS = vista.VISTAS

# build do Windows → versão (quando a CMDB só dá 10.0.17763)
_BUILDS = {"26100": "2025", "20348": "2022", "17763": "2019", "14393": "2016", "9600": "2012 r2", "9200": "2012"}
_RUIDO = {"microsoft", "apache", "oracle", "the", "inc", "corporation", "x64", "x86", "64", "32", "bit", "edition"}


def so_chave(nome: str, versao: str = "") -> str:
    """'Windows Server 2019 Standard' / '10.0.17763' → 'windows 2019'; 'Red Hat(Linux)' / '8.10' → 'rhel 8'."""
    t = f"{nome} {versao}".lower()
    if not t.strip():
        return ""
    if "windows" in t:
        m = re.search(r"20\d\d( r2)?", t)
        if m:
            return f"windows {m.group(0)}"
        b = re.search(r"\b10\.0\.(\d{4,5})|\b6\.3\.(9600)|\b6\.2\.(9200)", t)
        build = next((g for g in (b.groups() if b else ()) if g), "")
        return f"windows {_BUILDS[build]}" if build in _BUILDS else "windows"
    if any(x in t for x in ("red hat", "redhat", "rhel")):
        m = re.search(r"\b(\d+)(?:\.\d+)?\b", versao or t)
        return f"rhel {m.group(1)}" if m else "rhel"
    for fam in ("ubuntu", "debian", "suse", "centos", "oracle", "rocky", "alma"):
        if fam in t:
            m = re.search(r"\b(\d+)", versao or t)
            return f"{fam} {m.group(1)}" if m else fam
    return t.split()[0]


def _norm(nome: str) -> set[str]:
    return {p for p in re.sub(r"[^a-z0-9]+", " ", (nome or "").lower().replace("_", " ")).split() if p not in _RUIDO}


def _mesmo_software(a: str, b: str) -> bool:
    """Correspondência aproximada pelo nome: as palavras de um estão todas no outro (sem o fabricante)."""
    x, y = _norm(a), _norm(b)
    return bool(x and y) and (x <= y or y <= x)


def _defender_de(d: dict[str, Any]) -> dict[str, Any]:
    mq = d.get("maquina") or {}
    return {
        "estado": d.get("estado") or "por_ler",
        "maquina": mq,
        "build": d.get("build_completa") or (str(mq.get("build")) if mq.get("build") else ""),
        "n": dfs.contagens(d),
        "avisos": d.get("avisos") or [],
        "detalhe_em": d.get("detalhe_em") or "",
        "como": d.get("como") or "",
        "erro": d.get("erro") or "",
    }


def _encontros(t: str, srv: dict[str, Any], d: dict[str, Any]) -> list[str]:
    """Onde a pesquisa encontrou este servidor (para a lista dizer porquê ele aparece)."""
    hits: list[str] = []
    mq = d.get("maquina") or {}
    tk = t[2:] if t.startswith("kb") and t[2:].isdigit() else t

    def ver(texto: str, rotulo: str) -> None:
        if texto and t in texto.lower() and rotulo not in hits:
            hits.append(rotulo)

    ver(" ".join([srv["nome"], srv["fqdn"], *srv["ips"]]), "nome ou IP (CMDB)")
    ver(" ".join([str(mq.get("fqdn") or ""), str(mq.get("ip") or "")]), "nome ou IP (Defender)")
    ver(f"{srv['so']} {srv['so_versao']}", f"SO (CMDB): {srv['so']} {srv['so_versao']}".strip())
    ver(f"{mq.get('so', '')} {d.get('build_completa') or ''}", f"SO (Defender): {mq.get('so', '')}")
    for c in srv["execucao"] + srv["relevantes"] + srv["encontrados"]:
        ver(f"{c['nome']} {c['versao']}", f"componente (CMDB): {c['nome']} {c['versao']}".strip())
        for cid in c.get("ids") or []:
            ver(cid, f"{cid} (Vigia, em {c['nome']})")
    for x in d.get("software") or []:
        ver(f"{x['fabricante']} {x['nome']}", f"software (Defender): {x['nome']}")
    for v in d.get("vulnerabilidades") or []:
        ver(f"{v['produto']} {v['versao']}", f"componente vulnerável (Defender): {v['produto']} {v['versao']}".strip())
        ver(v["cve"], f"{v['cve']} (Defender, em {v['produto'] or 'software não indicado'})")
        if v.get("kb") and tk == v["kb"].lower():
            ver(v["kb"], f"corrigido pela KB{v['kb']} (Defender)")
    for k in d.get("kbs_em_falta") or []:
        if tk and (tk in str(k.get("id") or "").lower() or tk in str(k.get("nome") or "").lower()):
            rot = f"KB{k['id']} em falta (Defender)"
            if rot not in hits:
                hits.append(rot)
    return hits[:8]


def _srv_minimo(h: Any) -> dict[str, Any]:
    """Um servidor registado que o inventário ainda não reconciliou (nunca lido na CMDB, ou acabado de registar)."""
    return {
        "id": f"host:{h.id}",
        "nome": h.name,
        "fqdn": "",
        "ips": [],
        "host": h,
        "cmdb": {},
        "na_cmdb": False,
        "ambiente": h.environment,
        "exposicao": h.exposure,
        "criticidade": h.criticality,
        "etiquetas": list(h.tags),
        "so": "",
        "so_versao": "",
        "so_eol": {},
        "so_vulns": {"total": 0, "p1p2": 0, "kev": False},
        "execucao": [],
        "relevantes": [],
        "encontrados": [],
        "outros": 0,
        "total": 0,
        "vulns": {"P1": 0, "P2": 0, "P3": 0, "P4": 0, "kev": 0},
    }


def _base(store: JsonStore, ambiente: str, filtro: str) -> dict[str, Any]:
    """O inventário (vista.montar) com todos os hosts registados, mesmo os que ainda não foram reconciliados."""
    m = vista.montar(store, "", ambiente, filtro, so_hosts=True)
    reconciliados = {a.get("host_id") for a in inventario.resultado(store).get("ativos") or [] if a.get("host_id")}
    for h in store.list_hosts():
        if not h.enabled or h.id in reconciliados:
            continue
        m["total"] += 1
        m["kpis"]["servidores"] += 1
        if (ambiente and h.environment != ambiente) or filtro:  # os filtros do Vigia pedem dados que ele não tem
            continue
        m["servidores"].append(_srv_minimo(h))
    return m


def _pontos(srv: dict[str, Any]) -> int:
    v, n = srv["vulns"], srv["defender"]["n"]
    return v["P1"] * 1000 + v["P2"] * 100 + v["kev"] * 50 + n["critical"] * 20 + n["high"] * 5


def lista(store: JsonStore, q: str = "", ambiente: str = "", filtro: str = "") -> dict[str, Any]:
    """Os servidores registados, com as duas fontes; pesquisa em tudo (nome, IP, SO, componente, versão, CVE, KB)."""
    f_vigia = filtro if filtro in vista.FILTROS and filtro != "sem_software" else ""
    base = _base(store, ambiente, f_vigia)
    t = q.strip().lower()
    pela_cmdb = (
        {s["id"]: s for s in vista.montar(store, q, ambiente, f_vigia, so_hosts=True)["servidores"]} if t else {}
    )
    regs = store.get_state(dfs.MAQUINAS, {}) or {}
    servidores: list[dict[str, Any]] = []
    for srv in base["servidores"]:
        srv = pela_cmdb.get(srv["id"], srv)
        h = srv["host"]
        if h and srv["nome"] != h.name:  # o nome é o registado em Hosts; o da CMDB fica ao lado
            srv["nome_cmdb"], srv["nome"] = srv["nome"], h.name
        d = (regs.get(h.id) if h else None) or {}
        srv["defender"] = df = _defender_de(d)
        mq = df["maquina"]
        so_c, so_d = so_chave(srv["so"], srv["so_versao"]), so_chave(mq.get("so", ""), mq.get("versao", ""))
        srv["so_discorda"] = bool(
            so_c and so_d and so_c != so_d and not so_d.startswith(so_c) and not so_c.startswith(so_d)
        )
        if t:
            srv["encontros"] = _encontros(t, srv, d)
            if not srv["encontros"] and srv["id"] not in pela_cmdb:
                continue
        if filtro == "criticas" and not (df["n"]["critical"] or df["n"]["high"]):
            continue
        if filtro == "sem_defender" and df["estado"] != "nao_encontrado":
            continue
        if filtro == "fora_cmdb" and srv["na_cmdb"]:
            continue
        if filtro == "discordam" and not srv["so_discorda"]:
            continue
        if filtro == "sem_software" and srv["total"]:
            continue
        servidores.append(srv)
    servidores.sort(key=lambda s: -_pontos(s))  # estável: dentro do mesmo peso, a ordem do inventário
    # por SO: o da CMDB; sem ele, o do Defender (assinalado)
    para_agrupar = [
        s
        if s["so"] or not s["defender"]["maquina"].get("so")
        else {**s, "so": f"{s['defender']['maquina']['so']} (Defender)", "so_versao": s["defender"]["build"]}
        for s in servidores
    ]
    por_so, por_componente = vista.agrupar(para_agrupar)
    todos = base["servidores"]
    for s in todos:  # os KPIs são sobre todos (sem pesquisa nem filtro)
        if "defender" not in s:
            h = s["host"]
            s["defender"] = _defender_de((regs.get(h.id) if h else None) or {})
    est_def = store.get_state(dfs.EXECUCAO, {}) or {}
    con = inventario.conectores_estado(store).get("ucmdb") or {}
    return {
        "servidores": servidores,
        "por_so": por_so,
        "por_componente": por_componente,
        "ambientes": base["ambientes"],
        "total": base["total"],
        "kpis": {
            "servidores": base["kpis"]["servidores"],
            "na_cmdb": base["kpis"]["na_cmdb"],
            "com_software": base["kpis"]["com_software"],
            "no_defender": sum(1 for s in todos if s["defender"]["estado"] in ("encontrado", "ambiguo")),
            "sem_defender": sum(1 for s in todos if s["defender"]["estado"] == "nao_encontrado"),
            "p1p2": base["kpis"]["p1p2"],
            "criticas": sum(1 for s in todos if s["defender"]["n"]["critical"] or s["defender"]["n"]["high"]),
            "sem_suporte": base["kpis"]["sem_suporte"],
        },
        "fontes": {
            "cmdb": {
                "lido_em": con.get("ok_em") or "",
                "erro": con.get("erro") or "",
                "encontrados": base["kpis"]["na_cmdb"],
                "com_software": base["kpis"]["com_software"],
            },
            "defender": {
                "lido_em": est_def.get("em") or "",
                "ok": est_def.get("ok", True),
                "erro": est_def.get("erro") or "",
                "encontrados": sum(1 for s in todos if s["defender"]["estado"] in ("encontrado", "ambiguo")),
                "vulnerabilidades": est_def.get("vulnerabilidades") or 0,
            },
        },
    }


def _estado(a: str, b: str, iguais: bool) -> str:
    if a and b:
        return "igual" if iguais else "diferente"
    if a:
        return "so_cmdb"
    if b:
        return "so_defender"
    return ""


def servidor(store: JsonStore, host_id: str) -> dict[str, Any] | None:
    """Tudo sobre um servidor registado: identidade comparada, vulnerabilidades das duas origens, componentes, KB."""
    h = store.get_host(host_id)
    if h is None:
        return None
    srv = next(
        (s for s in vista.montar(store, so_hosts=True)["servidores"] if s["host"] and s["host"].id == h.id), None
    ) or _srv_minimo(h)
    d = (store.get_state(dfs.MAQUINAS, {}) or {}).get(h.id) or {}
    df = _defender_de(d)
    mq = df["maquina"]
    ativo = next(
        (a for a in inventario.resultado(store).get("ativos") or [] if a.get("host_id") == h.id),
        None,
    )
    so_cmdb = f"{srv['so']} {srv['so_versao']}".strip() if srv else ""
    so_def = f"{mq.get('so', '')} {mq.get('versao', '')}".strip()
    ips = srv["ips"] if srv else []
    identidade = [
        {
            "campo": "Nome",
            "cmdb": ", ".join(
                (srv["cmdb"].get("nomes_cmdb") if srv else None) or ([srv["fqdn"]] if srv and srv["fqdn"] else [])
            ),
            "defender": mq.get("fqdn", ""),
        },
        {"campo": "IP", "cmdb": ", ".join(ips[:4]), "defender": mq.get("ip", "")},
        {"campo": "Sistema operativo", "cmdb": so_cmdb, "defender": so_def},
        {"campo": "Build", "cmdb": srv["so_versao"] if srv else "", "defender": df["build"]},
    ]
    for r in identidade:
        if r["campo"] == "IP":
            iguais = bool(r["defender"]) and r["defender"] in ips
        elif r["campo"] == "Sistema operativo":
            iguais = so_chave(so_cmdb) == so_chave(so_def) or so_chave(so_def).startswith(so_chave(so_cmdb) or "-")
        elif r["campo"] == "Build":
            iguais = bool(r["cmdb"]) and (r["defender"].startswith(r["cmdb"]) or r["cmdb"].startswith(r["defender"]))
        else:
            a = r["cmdb"].lower().split(".")[0]
            iguais = bool(a) and r["defender"].lower().split(".")[0] in {
                x.strip().split(".")[0] for x in r["cmdb"].lower().split(",")
            }
        r["estado"] = _estado(r["cmdb"], r["defender"], iguais)

    # vulnerabilidades: as do Vigia (a partir da CMDB) e as do Defender, cada uma com a outra origem assinalada
    grupos_vigia = vista.vulnerabilidades_do_ativo(store, ativo["id"]) if ativo else []
    cves_vigia: set[str] = set()
    for g in grupos_vigia:
        for i in g["itens"]:
            cves_vigia.add(str(i["id"]).upper())
            cves_vigia.update(str(c).upper() for c in i.get("cves") or [])
    grupos_def = dfs.por_componente(d)
    cves_def = {str(v["cve"]).upper() for v in d.get("vulnerabilidades") or []}
    for g in grupos_vigia:
        for i in g["itens"]:
            ids = {str(i["id"]).upper(), *(str(c).upper() for c in i.get("cves") or [])}
            i["tambem_defender"] = bool(ids & cves_def)
    for g in grupos_def:
        for v in g["cves"]:
            v["tambem_vigia"] = v["cve"].upper() in cves_vigia
    origem = {
        "ambos": len(cves_vigia & cves_def),
        "so_vigia": len(cves_vigia - cves_def),
        "so_defender": len(cves_def - cves_vigia),
    }

    # componentes: os da CMDB (em execução e relevantes) e o software do Defender, emparelhados pelo nome
    comps: list[dict[str, Any]] = []
    sw_def = list(d.get("software") or [])
    versoes_def: dict[str, set[str]] = {}
    for v in d.get("vulnerabilidades") or []:
        if v.get("produto") and v.get("versao"):
            versoes_def.setdefault(v["produto"], set()).add(v["versao"])
    usados: set[int] = set()
    for c in (srv["execucao"] + srv["relevantes"]) if srv else []:
        par = next((i for i, x in enumerate(sw_def) if i not in usados and _mesmo_software(c["nome"], x["nome"])), None)
        x = sw_def[par] if par is not None else None
        if par is not None:
            usados.add(par)
        vdef = sorted(versoes_def.get(x["nome"], set())) if x else []
        diferente = bool(
            c["versao"] and vdef and not any(v.startswith(c["versao"]) or c["versao"].startswith(v) for v in vdef)
        )
        comps.append(
            {
                "nome": c["nome"],
                "tipo": c["tipo"],
                "cmdb_versao": c["versao"],
                "defender_nome": x["nome"] if x else "",
                "defender_versao": ", ".join(vdef),
                "fraquezas": x["fraquezas"] if x else 0,
                "vulns_vigia": c["vulns"],
                "p1p2": c["p1p2"],
                "kev": c["kev"],
                "eol": c["eol"],
                "estado": ("diferente" if diferente else "igual") if x else "so_cmdb",
            }
        )
    for i, x in enumerate(sw_def):
        if i in usados:
            continue
        comps.append(
            {
                "nome": x["nome"],
                "tipo": "",
                "cmdb_versao": "",
                "defender_nome": x["nome"],
                "defender_versao": ", ".join(sorted(versoes_def.get(x["nome"], set()))),
                "fraquezas": x["fraquezas"],
                "vulns_vigia": 0,
                "p1p2": 0,
                "kev": False,
                "eol": "",
                "estado": "so_defender",
            }
        )
    ordem = {"diferente": 0, "igual": 1, "so_cmdb": 2, "so_defender": 3}
    comps.sort(
        key=lambda c: (ordem[c["estado"]], -(c["p1p2"] * 100 + c["vulns_vigia"] + c["fraquezas"]), c["nome"].lower())
    )
    contagem_comp = {k: sum(1 for c in comps if c["estado"] == k) for k in ordem}
    return {
        "host": h,
        "nome": h.name,
        "srv": srv,
        "ativo": ativo,
        "defender": df,
        "registo_defender": d,
        "identidade": identidade,
        "grupos_vigia": grupos_vigia,
        "grupos_defender": grupos_def,
        "origem": origem,
        "componentes": comps,
        "contagem_comp": contagem_comp,
        "kbs": d.get("kbs_em_falta") or [],
        "fontes_cmdb": (ativo or {}).get("fontes") or {},
        "dd": (store.get_state("triagem.dd", {}) or {}).get(h.id) or {},
        "scans": scans(store, h),
        "ambiguo_cmdb": (store.get_state("inventario.ucmdb_ambiguos", {}) or {}).get(h.name.lower().split(".")[0])
        or [],
    }


def scans(store: JsonStore, h: Any) -> list[dict[str, Any]]:
    """Os scans que se podem correr neste servidor (Greenbone para o servidor, WPScan para o site WordPress), com
    o último de cada e, quando não se pode, porquê."""
    from vulnflux.models import Source

    out = []
    for src, para in ((Source.GREENBONE, "o servidor (portas e serviços)"), (Source.WPSCAN, "o site WordPress")):
        motivo = ""
        if h.passivo:
            motivo = "só registo: o Vigia não contacta este servidor (desligue «Só registo» no host para permitir)"
        elif src is Source.GREENBONE and not h.greenbone_enabled:
            motivo = "Greenbone desligado neste host"
        elif src is Source.WPSCAN and not h.url:
            motivo = "não tem um site WordPress registado (URL no host)"
        elif src is Source.WPSCAN and not h.wpscan_enabled:
            motivo = "WPScan desligado neste host"
        elif not h.enabled:
            motivo = "host desativado"
        alvo = h.greenbone_target if src is Source.GREENBONE else (h.url or "")
        out.append(
            {
                "fonte": src.value,
                "nome": src.label,
                "para": para,
                "alvo": alvo,
                "motivo": motivo,
                "ultimo": store.last_run(h.id, src),
            }
        )
    return out
