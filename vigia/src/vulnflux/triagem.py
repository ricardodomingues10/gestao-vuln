"""Triagem: cada vulnerabilidade de cada servidor, das duas origens, com a decisão do analista.

Uma linha por servidor × vulnerabilidade (o CVE, ou o aviso da Red Hat que junta vários CVE):

  Vigia     o que as pesquisas do Vigia encontraram a partir da CMDB (KEV, NVD, Red Hat), com o motivo e a certeza
  Defender  o que o Defender encontrou no próprio servidor (software, versão e KB)

Quando as duas origens a veem, fica sugerida como «duas fontes»; quando só uma a vê, a sugestão diz qual e
quão certa é. A decisão é sempre do analista:

  verdadeiro      é real: segue para o DefectDojo
  falso_positivo  não é: com a justificação (o vocabulário do VEX) e o âmbito (este servidor, ou todos os
                  servidores com este componente e versão, como regra de exclusão)
  aceite          é real mas o risco fica aceite (com a razão e, se houver, a data até quando)

Tudo fica com quem decidiu, quando e o histórico. Nada se apaga: «reabrir» volta a pôr por triar.
"""

from __future__ import annotations

import re
from typing import Any

from vulnflux.config import Settings
from vulnflux.models import utcnow
from vulnflux.store import JsonStore

DECISOES = "triagem.decisoes"  # {chave: decisão}
REGRAS = "triagem.regras"  # [regra de exclusão]

ESTADOS = {
    "por_triar": "Por triar",
    "verdadeiro": "Verdadeiro positivo",
    "falso_positivo": "Falso positivo",
    "aceite": "Risco aceite",
}
# as justificações de «não afetado» do VEX (CISA), mais duas que aparecem sempre na prática
JUSTIFICACOES = {
    "componente_ausente": "O componente não está instalado (component_not_present)",
    "codigo_corrigido": "A versão instalada já tem a correção, ex.: backport (vulnerable_code_not_present)",
    "fora_do_caminho": "O código vulnerável não é usado (vulnerable_code_not_in_execute_path)",
    "nao_controlavel": "Não é explorável aqui (vulnerable_code_cannot_be_controlled_by_adversary)",
    "mitigado": "Há uma mitigação no sítio (inline_mitigations_already_exist)",
    "outro_produto": "O CVE é de outro produto ou edição (correspondência errada)",
    "outro": "Outro motivo (escrito na nota)",
}
SUGESTOES = {
    "duas_fontes": "o Vigia e o Defender veem-na",
    "vigia_confirmado": "o Vigia: versão no intervalo afetado",
    "so_defender": "só o Defender",
    "vigia_provavel": "o Vigia, provável: precisa de confirmação",
}
_PRIO = {"P1": 0, "P2": 1, "P3": 2, "P4": 3, "": 4}
_GRAV = {"critical": "critica", "high": "alta", "medium": "media", "low": "baixa"}


def chave(host_id: str, vid: str) -> str:
    return f"{host_id}|{vid.strip().upper()}"


def _norm(nome: str) -> str:
    return re.sub(r"\s+", " ", (nome or "").strip().lower())


def _regra_aplica(r: dict[str, Any], it: dict[str, Any]) -> bool:
    if not (set(r.get("cves") or []) & {it["vid"], *it["cves"]}):
        return False
    if r.get("componente") and r["componente"] != _norm(it["componente"]):
        return False
    return not r.get("versao") or r["versao"] == it["versao"]


def itens(store: JsonStore, settings: Settings, host_id: str | None = None) -> list[dict[str, Any]]:
    """Todas as vulnerabilidades dos servidores registados (ou de um), com a decisão e a sugestão."""
    from vulnflux.defender import servico as dfs
    from vulnflux.radar import risco
    from vulnflux.risk.feeds import FeedCache

    hosts = {h.id: h for h in store.list_hosts() if h.enabled}
    por: dict[str, dict[str, Any]] = {}
    por_cve: dict[tuple[str, str], str] = {}  # (host, CVE) → chave da linha (um RHSA tem vários CVE)

    for vid, a in (store.get_state("conhecidas.achados", {}) or {}).items():
        afeta = a.get("afeta") or []
        for m in afeta.values() if isinstance(afeta, dict) else afeta:
            hid = m.get("host_id") or ""
            if hid not in hosts or (host_id and hid != host_id) or m.get("certeza") == "a_rever":
                continue
            k = chave(hid, vid)
            cves = sorted({str(c).upper() for c in a.get("cves") or [vid]})
            por[k] = {
                "chave": k,
                "host_id": hid,
                "servidor": hosts[hid].name,
                "vid": vid.upper(),
                "cves": cves,
                "titulo": a.get("titulo") or "",
                "componente": m.get("produto") or "",
                "versao": m.get("versao") or "",
                "corrigido": m.get("corrigido") or "",
                "kb": "",
                "vigia": True,
                "defender": False,
                "fontes": list(a.get("fontes") or []),
                "certeza": m.get("certeza") or "",
                "motivo": m.get("motivo") or "",
                "gravidade": a.get("severidade") or "",
                "cvss": a.get("cvss"),
                "epss": a.get("epss"),
                "exploit": "KEV" if a.get("kev") else (", ".join(a.get("exploits") or [])[:40]),
                "kev": bool(a.get("kev")),
                "prioridade": m.get("prioridade") or "",
                "prazo": m.get("prazo") or "",
                "risco": m.get("risco") or 0,
                "porque": m.get("porque") or [],
                "exposicao": hosts[hid].exposure,
                "criticidade": hosts[hid].criticality,
            }
            for c in cves:
                por_cve.setdefault((hid, c), k)

    regs = store.get_state(dfs.MAQUINAS, {}) or {}
    so_defender: list[dict[str, Any]] = []
    for hid, r in regs.items():
        if hid not in hosts or (host_id and hid != host_id):
            continue
        for v in r.get("vulnerabilidades") or []:
            cve = str(v.get("cve") or "").upper()
            if not cve:
                continue
            k = por_cve.get((hid, cve))
            if k:
                it = por[k]
                it["defender"] = True
                it["kb"] = it["kb"] or v.get("kb") or ""
                it["epss"] = it["epss"] if it["epss"] is not None else v.get("epss")
                if not it["componente"]:
                    it["componente"], it["versao"] = v.get("produto") or "", v.get("versao") or ""
                continue
            k = chave(hid, cve)
            if k in por:  # o mesmo CVE noutro software do mesmo servidor: uma linha basta
                continue
            por[k] = {
                "chave": k,
                "host_id": hid,
                "servidor": hosts[hid].name,
                "vid": cve,
                "cves": [cve],
                "titulo": "",
                "componente": v.get("produto") or "",
                "versao": v.get("versao") or "",
                "corrigido": "",
                "kb": v.get("kb") or "",
                "vigia": False,
                "defender": True,
                "fontes": ["Defender"],
                "certeza": "",
                "motivo": "o Defender encontrou-a no servidor",
                "gravidade": _GRAV.get(str(v.get("gravidade") or "").lower(), ""),
                "cvss": v.get("cvss"),
                "epss": v.get("epss"),
                "exploit": v.get("exploit") or "",
                "kev": False,
                "prioridade": "",
                "prazo": "",
                "risco": 0,
                "porque": [],
                "exposicao": hosts[hid].exposure,
                "criticidade": hosts[hid].criticality,
            }
            so_defender.append(por[k])

    # prioridade das que só o Defender vê: o mesmo modelo de risco (KEV e exploits dos feeds em cache)
    if so_defender:
        intel = FeedCache(settings, store).lookup({it["vid"] for it in so_defender})
        sla = settings.sla_days()
        agora = utcnow().isoformat()
        for it in so_defender:
            i = intel.get(it["vid"])
            aviso = {
                "id": it["vid"],
                "cvss": it["cvss"],
                "severidade": it["gravidade"],
                "epss": it["epss"] if it["epss"] is not None else (i.epss if i else None),
                "epss_percentil": i.epss_percentile if i else None,
                "kev": bool(i and i.kev),
                "kev_prazo": i.kev_due.isoformat() if i and i.kev_due else "",
                "exploits": sorted(i.exploits) if i else [],
            }
            it["kev"] = aviso["kev"]
            if it["kev"]:
                it["exploit"] = "KEV"
            m = {
                "exposicao": it["exposicao"],
                "criticidade": it["criticidade"],
                "certeza": "confirmado",
                "nome": it["servidor"],
            }
            it.update(
                {
                    k: v
                    for k, v in risco.avaliar(aviso, m, {}, sla, agora).items()
                    if k in ("risco", "prioridade", "prazo", "porque")
                }
            )

    decisoes = store.get_state(DECISOES, {}) or {}
    regras = store.get_state(REGRAS, []) or []
    out = []
    for it in por.values():
        if it["vigia"] and it["defender"]:
            it["sugestao"] = "duas_fontes"
        elif it["vigia"]:
            it["sugestao"] = "vigia_confirmado" if it["certeza"] == "confirmado" else "vigia_provavel"
        else:
            it["sugestao"] = "so_defender"
        d = decisoes.get(it["chave"])
        if d and d.get("estado") != "por_triar":
            it["decisao"] = d
        else:
            r = next((r for r in regras if _regra_aplica(r, it)), None)
            it["decisao"] = (
                {
                    "estado": "falso_positivo",
                    "justificacao": r["justificacao"],
                    "nota": r.get("nota") or "",
                    "por": r.get("por"),
                    "em": r.get("em"),
                    "regra": True,
                }
                if r
                else {"estado": "por_triar"}
            )
        it["historico"] = (d or {}).get("historico") or []
        out.append(it)
    out.sort(key=lambda x: (_PRIO.get(x["prioridade"], 4), -(x["risco"] or 0), x["servidor"].lower(), x["vid"]))
    return out


def contar(lista: list[dict[str, Any]]) -> dict[str, int]:
    c = {e: 0 for e in ESTADOS}
    for it in lista:
        c[it["decisao"]["estado"]] = c.get(it["decisao"]["estado"], 0) + 1
    return c


class Recusada(ValueError):
    pass


def decidir(
    store: JsonStore,
    settings: Settings,
    host_id: str,
    vid: str,
    estado: str,
    por: str,
    justificacao: str = "",
    nota: str = "",
    ambito: str = "servidor",
    ate: str = "",
) -> dict[str, Any]:
    """Regista a decisão (com o histórico). `ambito="todos"` num falso positivo cria uma regra de exclusão para
    todos os servidores com o mesmo componente e versão."""
    if estado not in ESTADOS:
        raise Recusada("decisão desconhecida")
    nota = (nota or "").strip()[:1000]
    if estado == "falso_positivo" and justificacao not in JUSTIFICACOES:
        raise Recusada("um falso positivo precisa de uma justificação")
    if estado == "falso_positivo" and justificacao == "outro" and not nota:
        raise Recusada("«outro motivo»: escreve-o na nota")
    if estado == "aceite" and not nota:
        raise Recusada("um risco aceite precisa da razão na nota")
    it = next((x for x in itens(store, settings, host_id) if x["vid"] == vid.upper()), None)
    if it is None:
        raise Recusada("esta vulnerabilidade já não aparece neste servidor")
    k = it["chave"]
    agora = utcnow().isoformat()
    todas = store.get_state(DECISOES, {}) or {}
    ant = todas.get(k) or {}
    historico = list(ant.get("historico") or [])
    if ant.get("estado"):
        historico.append({k2: ant.get(k2) for k2 in ("estado", "justificacao", "nota", "por", "em")})
    d = {
        "estado": estado,
        "justificacao": justificacao if estado == "falso_positivo" else "",
        "nota": nota,
        "ate": ate if estado == "aceite" else "",
        "ambito": ambito if estado == "falso_positivo" else "servidor",
        "por": por,
        "em": agora,
        "host_id": host_id,
        "vid": it["vid"],
        "cves": it["cves"],
        "componente": it["componente"],
        "versao": it["versao"],
        "historico": historico[-20:],
    }
    todas[k] = d
    store.set_state(DECISOES, todas)
    if estado == "falso_positivo" and ambito == "todos":
        regras = [
            r
            for r in store.get_state(REGRAS, []) or []
            if not (
                r.get("cves") == sorted({it["vid"], *it["cves"]}) and r.get("componente") == _norm(it["componente"])
            )
        ]
        regras.append(
            {
                "cves": sorted({it["vid"], *it["cves"]}),
                "componente": _norm(it["componente"]),
                "versao": it["versao"],
                "justificacao": justificacao,
                "nota": nota,
                "por": por,
                "em": agora,
                "origem": it["servidor"],
            }
        )
        store.set_state(REGRAS, regras)
    return d


def remover_regra(store: JsonStore, indice: int) -> bool:
    regras = store.get_state(REGRAS, []) or []
    if not 0 <= indice < len(regras):
        return False
    regras.pop(indice)
    store.set_state(REGRAS, regras)
    return True
