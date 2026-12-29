"""Identidade de cada componente: que produto é, no dicionário CPE do NVD (fabricante:produto).

Pelo nome só se chega a um palpite, e um palpite errado é o que enche a lista de falsos positivos (CVE de outro
produto) ou a esvazia (o produto certo nunca é pesquisado). Por isso a identidade decide-se uma vez por nome, por
quem conhece o ambiente, e fica guardada:

  tabela do Vigia   o MAPA (produtos.py): os que o Vigia já conhece, com as exceções (drivers, ferramentas…)
  confirmada        o analista escolheu o CPE (de uma sugestão do Defender, do dicionário do NVD, ou à mão)
  ignorar           não é para pesquisar (biblioteca, ferramenta, nome que não identifica um produto)

As sugestões não entram sozinhas: o Defender dá o par fabricante/produto do software que vê (os ids dele seguem
a nomenclatura CPE), e o dicionário do NVD dá os candidatos que existem; o analista confirma.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

import requests

from vulnflux.conhecidas import produtos as pr
from vulnflux.models import utcnow
from vulnflux.store import JsonStore

ESTADO = "correlacao.identidades"  # {chave do nome: {cpe, estado, por, em, origem}}
CPE_RE = re.compile(r"^[a-z0-9][a-z0-9._\-~%+!]*:[a-z0-9][a-z0-9._\-~%+!]*$")


def chave(nome: str) -> str:
    return re.sub(r"\s+", " ", (nome or "").strip().lower())


def carregar(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state(ESTADO, {}) or {}


def definir(store: JsonStore, nome: str, cpe: str, por: str, origem: str = "analista") -> dict[str, Any]:
    cpe = cpe.strip().lower().removeprefix("cpe:2.3:a:").removeprefix("cpe:2.3:o:")
    cpe = ":".join(cpe.split(":")[:2])
    if not CPE_RE.match(cpe):
        raise ValueError("CPE inválido: escreve fabricante:produto (ex.: apache:tomcat)")
    ids = carregar(store)
    ids[chave(nome)] = {
        "nome": nome.strip(),
        "cpe": cpe,
        "estado": "confirmado",
        "por": por,
        "em": utcnow().isoformat(),
        "origem": origem,
    }
    store.set_state(ESTADO, ids)
    return ids[chave(nome)]


def ignorar(store: JsonStore, nome: str, por: str) -> None:
    ids = carregar(store)
    ids[chave(nome)] = {
        "nome": nome.strip(),
        "cpe": "",
        "estado": "ignorar",
        "por": por,
        "em": utcnow().isoformat(),
        "origem": "analista",
    }
    store.set_state(ESTADO, ids)


def remover(store: JsonStore, nome: str) -> bool:
    ids = carregar(store)
    if ids.pop(chave(nome), None) is None:
        return False
    store.set_state(ESTADO, ids)
    return True


def resolver(nome: str, ids: dict[str, dict[str, Any]]) -> tuple[str, Any]:
    """('confirmado', Produto) · ('ignorar', None) · ('tabela', Produto) · ('', None) sem identidade."""
    i = ids.get(chave(nome))
    if i and i.get("estado") == "ignorar":
        return "ignorar", None
    if i and i.get("cpe"):
        base = next((p for p in pr.MAPA if p.cpe == i["cpe"]), None)
        return "confirmado", pr.Produto(
            id=f"cpe:{i['cpe']}",
            nome=base.nome if base else (i.get("nome") or nome),
            padrao="",
            cpe=i["cpe"],
            eol=base.eol if base else "",
            rpm=base.rpm if base else (),
        )
    p = pr.mapear(nome)
    return ("tabela", p) if p else ("", None)


# ---------------------------------------------------------------------------- sugestões
def sugestoes_defender(store: JsonStore) -> dict[str, Counter[str]]:
    """Nome na CMDB → CPE sugerido pelo software do Defender emparelhado no mesmo servidor (contagem)."""
    from vulnflux.defender import servico as dfs
    from vulnflux.inventario import servico as inventario
    from vulnflux.inventario import unificado as uni

    regs = store.get_state(dfs.MAQUINAS, {}) or {}
    out: dict[str, Counter[str]] = {}
    for a in inventario.resultado(store).get("ativos") or []:
        d = regs.get(a.get("host_id") or "") or {}
        sw = d.get("software") or []
        if not sw:
            continue
        for s in a.get("software") or []:
            nome = s.get("nome") or s.get("produto") or ""
            for x in sw:
                if "-_-" in (x.get("id") or "") and uni._mesmo_software(nome, x.get("nome") or ""):
                    fab, prod = x["id"].split("-_-", 1)
                    out.setdefault(chave(nome), Counter())[f"{fab}:{prod}"] += 1
                    break
    return out


def procurar_nvd(http: Any, base: str, termo: str, chave_api: str = "") -> list[dict[str, str]]:
    """Os candidatos no dicionário CPE do NVD para um nome (fabricante:produto, com um título de exemplo)."""
    palavras = " ".join(w for w in re.sub(r"[^a-z0-9 ]+", " ", termo.lower()).split() if not w.isdigit())[:80]
    if not palavras:
        return []
    r = http.get(
        f"{base.rstrip('/')}/cpes/2.0",
        params={"keywordSearch": palavras, "resultsPerPage": 50},
        headers={"apiKey": chave_api} if chave_api else {},
        timeout=(10, 60),
    )
    if r.status_code != 200:
        raise requests.HTTPError(f"NVD: HTTP {r.status_code}")
    vistos: dict[str, dict[str, Any]] = {}
    for item in (r.json() or {}).get("products") or []:
        cpe = item.get("cpe") or {}
        partes = str(cpe.get("cpeName") or "").split(":")
        if len(partes) < 5 or cpe.get("deprecated"):
            continue
        vp = f"{partes[3]}:{partes[4]}"
        titulo = next((t.get("title") for t in cpe.get("titles") or [] if t.get("lang") == "en"), "")
        v = vistos.setdefault(vp, {"cpe": vp, "parte": partes[2], "titulo": titulo, "n": 0})
        v["n"] += 1
    return sorted(vistos.values(), key=lambda v: -v["n"])[:10]


def lista(store: JsonStore, q: str = "", filtro: str = "") -> dict[str, Any]:
    """Os componentes dos servidores do inventário, um por nome, com a identidade que têm (ou não)."""
    from vulnflux.inventario import servico as inventario

    ids = carregar(store)
    sug = sugestoes_defender(store)
    comps: dict[str, dict[str, Any]] = {}
    for a in inventario.resultado(store).get("ativos") or []:
        if not a.get("host_id"):
            continue
        for s in a.get("software") or []:
            nome = (s.get("nome") or s.get("produto") or "").strip()
            if not nome:
                continue
            c = comps.setdefault(
                chave(nome), {"nome": nome, "servidores": set(), "versoes": set(), "tipo": s.get("tipo") or ""}
            )
            c["servidores"].add(a.get("nome") or a["id"])
            if s.get("versao"):
                c["versoes"].add(s["versao"])
            if s.get("tipo") == "execucao":
                c["tipo"] = "execucao"
    linhas = []
    for k, c in comps.items():
        estado, prod = resolver(c["nome"], ids)
        rpm = bool(re.search(r"\.el\d", " ".join(c["versoes"])))
        relevante = estado in ("tabela", "confirmado") or c["tipo"] == "execucao" or pr.relevante(c["nome"])
        linha = {
            "nome": c["nome"],
            "servidores": sorted(c["servidores"]),
            "versoes": sorted(c["versoes"])[:6],
            "tipo": c["tipo"],
            "estado": estado,
            "cpe": prod.cpe if prod else "",
            "id": ids.get(k) or {},
            "sugestoes": [{"cpe": cpe, "n": n} for cpe, n in (sug.get(k) or Counter()).most_common(3)],
            "rpm": rpm,  # pacote da distribuição: a Red Hat (OSV) já o cobre, sem CPE
            "relevante": relevante,
        }
        linhas.append(linha)
    total = len(linhas)
    kpis = {
        "componentes": total,
        "tabela": sum(1 for x in linhas if x["estado"] == "tabela"),
        "confirmado": sum(1 for x in linhas if x["estado"] == "confirmado"),
        "ignorar": sum(1 for x in linhas if x["estado"] == "ignorar"),
        "sem": sum(1 for x in linhas if not x["estado"] and x["relevante"] and not x["rpm"]),
        "com_sugestao": sum(1 for x in linhas if not x["estado"] and x["sugestoes"]),
    }
    t = q.strip().lower()
    if t:
        linhas = [x for x in linhas if t in x["nome"].lower() or t in x["cpe"]]
    if filtro == "sem":
        linhas = [x for x in linhas if not x["estado"] and x["relevante"] and not x["rpm"]]
    elif filtro == "sugestao":
        linhas = [x for x in linhas if not x["estado"] and x["sugestoes"]]
    elif filtro in ("tabela", "confirmado", "ignorar"):
        linhas = [x for x in linhas if x["estado"] == filtro]
    elif filtro != "todos":
        linhas = [x for x in linhas if x["relevante"] and not (x["rpm"] and not x["estado"])]
    ordem = {"": 0, "tabela": 2, "confirmado": 1, "ignorar": 3}
    linhas.sort(key=lambda x: (ordem[x["estado"]], not x["sugestoes"], -len(x["servidores"]), x["nome"].lower()))
    return {"linhas": linhas[:500], "kpis": kpis, "total": len(linhas)}
