"""Corre os passos (KEV + fim de suporte, NVD por CPE, Red Hat no OSV) e guarda só o que nos toca.

Estado (store, pasta state/):
    conhecidas.achados     id (CVE ou RHSA) → aviso reduzido + ativos afetados (com risco e prazo)
    conhecidas.eol         ativo × produto → ciclo, fim de suporte, estado
    conhecidas.estado      a última execução: por passo, pedidos feitos, da cache, erros, duração
    conhecidas.pesquisas   uma linha por pesquisa (produto, versões, ativos, pedido, resultado): a página
                           "Como se pesquisa cada produto"
    conhecidas.cache.*     respostas reduzidas por produto/pacote, reutilizadas até VF_CONHECIDAS_CACHE_DIAS
    conhecidas.resolvidos  pares que deixaram de aparecer com o ativo ainda no inventário (tempo de correção)
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.conhecidas import fontes as fx
from vulnflux.conhecidas import produtos as pr
from vulnflux.inventario import servico as inventario
from vulnflux.radar import correspondencia as corr
from vulnflux.radar import fontes as rfx
from vulnflux.radar import risco, versoes
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)
_LOCK = threading.Lock()
A_CORRER = {"desde": "", "passo": ""}
MAX_RESOLVIDOS = 5000
LOTE_OSV = 1000
_ORDEM = {"confirmado": 0, "provavel": 1, "a_rever": 2}

PASSOS = {
    "kev": "KEV (CISA) contra todo o inventário",
    "eol": "Fim de suporte (endoflife.date)",
    "nvd": "NVD por CPE (software em execução)",
    "rhel": "Red Hat no OSV (pacotes RPM)",
}


def _agora() -> datetime:
    return datetime.now(UTC)


def ecossistemas(valor: str) -> dict[str, list[str]]:
    """'8=Red Hat:enterprise_linux:8::baseos,Red Hat:…; 9=…' → {'8': [...], '9': [...]}"""
    out: dict[str, list[str]] = {}
    for parte in (valor or "").split(";"):
        major, sep, lista = parte.partition("=")
        if sep and major.strip():
            out[major.strip()] = [e.strip() for e in lista.split(",") if e.strip()]
    return out


class Execucao:
    """Uma execução: o que se encontrou e o registo do que se fez (para a página)."""

    def __init__(self, store: JsonStore, settings: Settings, http: Any, pausa: bool) -> None:
        self.store, self.s, self.http, self.pausa = store, settings, http, pausa
        self.agora = _agora()
        self.achados: dict[str, dict[str, Any]] = {}
        self.pesquisas: list[dict[str, Any]] = []
        self.passos: dict[str, dict[str, Any]] = {}
        self.eol: list[dict[str, Any]] = []
        self.ttl = timedelta(days=max(1, settings.conhecidas_cache_dias))

    # ---------------------------------------------------------------- registo
    def passo(self, pid: str) -> dict[str, Any]:
        return self.passos.setdefault(
            pid, {"nome": PASSOS[pid], "pedidos": 0, "da_cache": 0, "erros": [], "resultado": 0, "por_ler": 0}
        )

    def erro(self, pid: str, texto: str) -> None:
        e = self.passo(pid)["erros"]
        if len(e) < 20:
            e.append(texto[:300])

    def fresco(self, em: str) -> bool:
        try:
            return self.agora - datetime.fromisoformat(em) < self.ttl
        except (TypeError, ValueError):
            return False

    def juntar(self, aid: str, base: dict[str, Any], ativo: dict[str, Any], m: dict[str, Any]) -> None:
        a = self.achados.setdefault(aid, {**base, "id": aid, "fontes": [], "afeta": {}})
        for k in ("cvss", "titulo", "publicado", "severidade"):
            a[k] = a.get(k) or base.get(k)
        a["kev"] = a.get("kev") or base.get("kev", False)
        a["kev_prazo"] = a.get("kev_prazo") or base.get("kev_prazo", "")
        a["cves"] = sorted(set(a.get("cves") or []) | set(base.get("cves") or []))
        if m["fonte"] not in a["fontes"]:
            a["fontes"].append(m["fonte"])
        atual = a["afeta"].get(ativo["id"])
        if atual and _ORDEM[atual["certeza"]] <= _ORDEM[m["certeza"]]:
            if m.get("produto") and m["produto"] not in atual["produto"]:
                atual["produto"] = f"{atual['produto']}, {m['produto']}"[:200]
            return
        a["afeta"][ativo["id"]] = {
            "ativo": ativo["id"],
            "nome": ativo.get("fqdn") or ativo.get("nome"),
            "host_id": ativo.get("host_id") or "",
            "exposicao": ativo.get("exposicao") or "",
            "criticidade": ativo.get("criticidade") or "",
            "dono": ativo.get("dono") or "",
            "certeza": m["certeza"],
            "motivo": m["motivo"],
            "produto": m.get("produto") or "",
            "versao": m.get("versao") or "",
            "corrigido": m.get("corrigido") or "",
            "fonte": m["fonte"],
            "so": bool(m.get("so")),
        }


# ---------------------------------------------------------------------------- passo 1: KEV
def passo_kev(x: Execucao, plano: pr.Plano, ativos: list[dict[str, Any]]) -> None:
    st = x.passo("kev")
    st["pedidos"] += 1
    try:
        catalogo = rfx.kev(x.http, x.s.radar_kev, "")
    except rfx.ErroFonte as exc:
        x.erro("kev", str(exc))
        return
    # o software com CPE do MAPA entra também pelo nome do CPE ("MSSQL DB" → sql_server), para o KEV o achar
    enriquecidos = []
    for a in ativos:
        if a["id"] not in plano.ativos:
            continue
        sw = list(a.get("software") or [])
        for s in a.get("software") or []:
            p = pr.mapear(s.get("nome") or "")
            if p and p.cpe:
                sw.append({**s, "cpe": f"cpe:2.3:a:{p.cpe}:{s.get('versao') or '*'}"})
        enriquecidos.append({**a, "software": sw})
    idx = corr.Indice(enriquecidos)
    cache: dict[str, Any] = x.store.get_state("conhecidas.cache.cve", {}) or {}
    lidos = 0
    candidatos = 0
    for av in catalogo:
        pares = corr.avaliar(av, idx)
        if not pares:
            continue
        candidatos += 1
        # refinar com as versões afetadas do registo CVE (o KEV não as tem)
        c = _do_cache(cache, av["id"])
        if c is None and lidos < x.s.conhecidas_max_cve:
            lidos += 1
            st["pedidos"] += 1
            c = _ler_registo(x, cache, av["id"], st)
        elif c is not None:
            st["da_cache"] += 1
        else:
            st["por_ler"] += 1
        versoes_por_ativo: dict[str, dict[str, Any]] = {}
        produto_por_ativo: set[str] = set()
        if c and c["afetados"]:
            com = corr.avaliar({**av, "afetados": c["afetados"]}, idx)
            sem = corr.avaliar({**av, "afetados": [{**f, "intervalos": []} for f in c["afetados"]]}, idx)
            versoes_por_ativo = {m["ativo"]: m for m in com}
            produto_por_ativo = {m["ativo"] for m in sem}
        for m in pares:
            if m["ativo"] in versoes_por_ativo:
                m = versoes_por_ativo[m["ativo"]]
            elif m["ativo"] in produto_por_ativo:
                continue  # o registo CVE diz o produto e a versão instalada está fora dos intervalos afetados
            ativo = plano.ativos.get(m["ativo"])
            if ativo is None:
                continue
            x.juntar(
                av["id"],
                {
                    "titulo": av.get("titulo"),
                    "publicado": av.get("publicado"),
                    "cves": [av["id"]],
                    "kev": True,
                    "kev_prazo": av.get("kev_prazo") or "",
                    "ransomware": av.get("ransomware", False),
                    "severidade": av.get("severidade") or "",
                },
                ativo,
                {
                    **m,
                    "motivo": m["motivo"]
                    if m["certeza"] == "confirmado"
                    else f"{m['motivo']}: o KEV não diz versões e o registo CVE não confirmou esta",
                    "fonte": "KEV (CISA)",
                },
            )
    windows = _kev_windows(x, plano, catalogo, cache, lidos)
    x.store.set_state("conhecidas.cache.cve", dict(list(cache.items())[-5000:]))
    st["resultado"] = candidatos + windows
    x.pesquisas.append(
        {
            "passo": "kev",
            "produto": "Catálogo KEV inteiro",
            "versoes": "",
            "ativos": len(plano.ativos),
            "pedido": f"GET {x.s.radar_kev}",
            "resultado": f"{len(catalogo)} CVE explorados no catálogo; {candidatos} tocam produtos que temos",
            "cache": "",
        }
    )


def _rotulo_windows(ciclo: str) -> str:
    return "Windows Server " + ciclo.replace("-r2", " R2")


def _kev_windows(
    x: Execucao, plano: pr.Plano, catalogo: list[dict[str, Any]], cache: dict[str, Any], lidos: int
) -> int:
    """As vulnerabilidades do próprio Windows exploradas (KEV): o registo CVE da Microsoft diz que versões do
    Windows Server são afetadas e em que build foram corrigidas. A CMDB dá a versão (10.0.17763) mas não o nível
    de atualização (o .6532 do build): fica «provável», com o build que corrige, para confirmar nas atualizações."""
    import re

    st = x.passo("kev")
    servidores = [(aid, pr.windows_server(a), a) for aid, a in plano.ativos.items() if pr.windows_server(a)]
    if not servidores:
        return 0
    do_windows = [
        av
        for av in catalogo
        if any(
            f.get("fabricante") == "microsoft" and re.search(r"windows|win32k", (f.get("nome") or "").lower())
            for f in av.get("afetados") or []
        )
    ]
    pares = 0
    for av in do_windows:
        c = _do_cache(cache, av["id"])
        if c is None:
            if lidos >= x.s.conhecidas_max_cve:
                st["por_ler"] += 1
                continue
            lidos += 1
            st["pedidos"] += 1
            c = _ler_registo(x, cache, av["id"], st)
        for _aid, ciclo, ativo in servidores:
            ano, r2 = ciclo.split("-")[0], ciclo.endswith("-r2")
            rx = re.compile(rf"windows server {ano}" + (r" r2" if r2 else r"(?! r2)"), re.I)
            af = next((f for f in c["afetados"] if rx.search(f.get("nome") or "")), None)
            if af is None:
                continue  # esta versão do Windows não está entre as afetadas
            corrigido = next(
                (
                    i.get("ate") or i.get("ate_incl")
                    for i in af.get("intervalos") or []
                    if i.get("ate") or i.get("ate_incl")
                ),
                "",
            )
            ver = ativo.get("so_versao") or ""
            certeza = "provavel"
            if ver.count(".") >= 3 and corrigido:  # com o nível de atualização, compara-se
                dentro = any(versoes.no_intervalo(ver, i) for i in af.get("intervalos") or [])
                if not dentro:
                    continue
                certeza = "confirmado"
            rotulo = _rotulo_windows(ciclo)
            motivo = (
                f"o {rotulo} está entre os afetados (registo CVE da Microsoft)"
                + (f"; corrigido a partir do build {corrigido}" if corrigido else "")
                + (
                    ". A CMDB só dá a versão " + (ver or "do SO") + ", sem o nível de atualização: confirme se a"
                    " atualização está instalada"
                    if certeza == "provavel"
                    else ""
                )
            )
            x.juntar(
                av["id"],
                {
                    "titulo": av.get("titulo"),
                    "publicado": av.get("publicado"),
                    "cves": [av["id"]],
                    "kev": True,
                    "kev_prazo": av.get("kev_prazo") or "",
                    "ransomware": av.get("ransomware", False),
                    "severidade": av.get("severidade") or "",
                },
                ativo,
                {
                    "certeza": certeza,
                    "motivo": motivo,
                    "produto": f"{rotulo} (SO)",
                    "versao": ver,
                    "corrigido": corrigido,
                    "fonte": "KEV (CISA)",
                    "so": True,
                },
            )
            pares += 1
    x.pesquisas.append(
        {
            "passo": "kev",
            "produto": "Windows Server (SO): os do KEV que são do Windows",
            "versoes": ", ".join(sorted({_rotulo_windows(c) for _, c, _ in servidores})),
            "ativos": len(servidores),
            "pedido": "registo CVE de cada um (versões do Windows afetadas e build que corrige)",
            "resultado": f"{len(do_windows)} explorados do Windows no KEV; {pares} pares servidor × vulnerabilidade",
            "cache": "",
        }
    )
    return pares


# ---------------------------------------------------------------------------- passo 1: fim de suporte
def _ciclo(rel: list[dict[str, Any]], versao: str) -> dict[str, Any] | None:
    nomes = {r["ciclo"]: r for r in rel}
    for c in pr.ciclos(versao):
        if c in nomes:
            return nomes[c]
        prefixo = [r for n, r in nomes.items() if n.startswith(c + "-")]
        if prefixo:
            return prefixo[-1]
    return None


def _do_cache(cache: dict[str, Any], cid: str) -> dict[str, Any] | None:
    """O registo CVE guardado, se for de confiança. Os antigos sem `ok` e sem versões podem ser falhas de leitura
    (antes eram guardadas como «sem versões» para sempre): voltam a ser lidos."""
    c = cache.get(cid)
    if c is not None and not c.get("ok") and not c.get("afetados"):
        return None
    return c


def _ler_registo(x: Execucao, cache: dict[str, Any], cid: str, st: dict[str, Any]) -> dict[str, Any]:
    """Lê o registo CVE; só o guarda se a leitura correu bem (uma falha não fica em cache)."""
    reg = rfx.cve_registo(x.http, cid, x.s.radar_cve_api)
    c = {"em": x.agora.isoformat(), "afetados": (reg or {}).get("afetados") or [], "ok": reg is not None}
    if reg is not None:
        cache[cid] = c
    else:
        st["falhados"] = st.get("falhados", 0) + 1
    return c


def passo_eol(x: Execucao, plano: pr.Plano) -> None:
    st = x.passo("eol")
    cache: dict[str, Any] = x.store.get_state("conhecidas.cache.eol", {}) or {}
    hoje = x.agora.date().isoformat()
    breve = (x.agora + timedelta(days=180)).date().isoformat()
    for slug, itens in sorted(plano.eol.items()):
        c = cache.get(slug)
        url = f"{x.s.conhecidas_eol.rstrip('/')}/products/{slug}"
        if c and x.fresco(c.get("em", "")):
            st["da_cache"] += 1
        else:
            st["pedidos"] += 1
            try:
                c = {"em": x.agora.isoformat(), "ciclos": fx.eol_produto(x.http, x.s.conhecidas_eol, slug), "erro": ""}
            except fx.ErroFonte as exc:
                x.erro("eol", str(exc))
                # fica o que havia, com a data antiga: na próxima execução volta a tentar (uma falha não dura 7 dias)
                c = {"em": (c or {}).get("em", ""), "ciclos": (c or {}).get("ciclos") or [], "erro": str(exc)}
            cache[slug] = c
        contagem = {"sem_suporte": 0, "termina": 0, "suportado": 0, "desconhecido": 0}
        for aid, versao, oque in itens:
            r = _ciclo(c["ciclos"], versao)
            if r is None:
                estado = "desconhecido"
            elif r["sem_suporte"] or (r["fim"] and r["fim"] <= hoje):
                estado = "sem_suporte"
            elif r["fim"] and r["fim"] <= breve:
                estado = "termina"
            else:
                estado = "suportado"
            contagem[estado] += 1
            ativo = plano.ativos[aid]
            x.eol.append(
                {
                    "ativo": aid,
                    "nome": ativo.get("fqdn") or ativo.get("nome"),
                    "host_id": ativo.get("host_id"),
                    "exposicao": ativo.get("exposicao"),
                    "produto": oque,
                    "versao": versao,
                    "fonte_produto": slug,
                    "ciclo": (r or {}).get("rotulo") or "",
                    "fim": (r or {}).get("fim") or "",
                    "ultima": (r or {}).get("ultima") or "",
                    "estado": estado,
                }
            )
        x.pesquisas.append(
            {
                "passo": "eol",
                "produto": slug,
                "versoes": ", ".join(sorted({v for _, v, _ in itens}))[:200],
                "ativos": len({a for a, _, _ in itens}),
                "pedido": f"GET {url}",
                "resultado": (
                    f"erro: {c['erro']}"
                    if c.get("erro") and not c["ciclos"]
                    else f"{len(c['ciclos'])} ciclos · {contagem['sem_suporte']} sem suporte, "
                    f"{contagem['termina']} terminam em 6 meses, {contagem['desconhecido']} ciclo não encontrado"
                ),
                "cache": c["em"],
            }
        )
    st["resultado"] = sum(1 for e in x.eol if e["estado"] == "sem_suporte")
    x.store.set_state("conhecidas.cache.eol", cache)


# ---------------------------------------------------------------------------- passo 2: NVD por CPE
NVD_VERSAO = 2  # 2: com as configurações «E» (plataforma); as entradas da cache sem isto são relidas


def passo_nvd(x: Execucao, plano: pr.Plano) -> None:
    st = x.passo("nvd")
    cache: dict[str, Any] = x.store.get_state("conhecidas.cache.nvd", {}) or {}
    chave = x.s.nvd_api_key.get_secret_value()
    pausa = (0.7 if chave else 6.5) if x.pausa else 0.0
    primeiro = True
    for cpe, por_versao in sorted(plano.nvd.items()):
        prod = plano.produto(cpe)
        c = cache.get(cpe)
        url = f"{x.s.conhecidas_nvd.rstrip('/')}/cves/2.0?virtualMatchString=cpe:2.3:a:{cpe}"
        if (
            c
            and c.get("v") == NVD_VERSAO
            and x.fresco(c.get("em", ""))
            and set(por_versao) <= set(c.get("versoes") or {})
        ):
            st["da_cache"] += 1
        else:
            if not primeiro and pausa:
                time.sleep(pausa)  # o NVD aceita 5 pedidos por 30 s sem chave
            primeiro = False
            st["pedidos"] += 1
            try:
                registos = fx.nvd_produto(x.http, x.s.conhecidas_nvd, cpe, chave, pausa)
            except fx.ErroFonte as exc:
                x.erro("nvd", str(exc))
                x.pesquisas.append(_linha_nvd(cpe, prod, por_versao, url, f"erro: {exc}", ""))
                continue
            c = {
                "v": NVD_VERSAO,
                "em": x.agora.isoformat(),
                "total": len(registos),
                "versoes": {v: fx.nvd_avaliar(registos, v) for v in por_versao},
            }
            cache[cpe] = c
        afetam = 0
        outra_plataforma = 0
        for ver, quem in por_versao.items():
            for m in c["versoes"].get(ver) or []:
                afetam += 1
                for aid, nome in quem:
                    ativo = plano.ativos[aid]
                    certeza, motivo = m["certeza"], m["motivo"]
                    requer = m.get("requer") or []
                    if requer:
                        pl = fx.plataforma_so(ativo.get("so") or "")
                        plataformas = [r for r in requer if r in ("windows", "linux", "apple")]
                        if pl and plataformas and pl not in plataformas:
                            outra_plataforma += 1
                            continue  # só afeta quando corre noutra plataforma (configuração «E» do NVD)
                        if not pl or not plataformas:
                            certeza = "provavel"
                            motivo += "; só afeta quando corre em/com " + ", ".join(requer)
                        else:
                            motivo += f" (corre em {pl}, como o NVD exige)"
                    x.juntar(
                        m["id"],
                        {k: m[k] for k in ("titulo", "publicado", "cvss", "severidade", "kev", "kev_prazo")}
                        | {"cves": [m["id"]]},
                        ativo,
                        {
                            "certeza": certeza,
                            "motivo": motivo,
                            "produto": nome,
                            "versao": ver,
                            "corrigido": m.get("corrigido") or "",
                            "fonte": "NVD",
                        },
                    )
        st["resultado"] += afetam
        x.pesquisas.append(
            _linha_nvd(
                cpe,
                prod,
                por_versao,
                url,
                f"{c['total']} CVE do produto no NVD; {afetam} afetam as nossas versões"
                + (f"; {outra_plataforma} excluídos por exigirem outra plataforma" if outra_plataforma else ""),
                c["em"],
            )
        )
    x.store.set_state("conhecidas.cache.nvd", cache)


def _linha_nvd(cpe: str, prod: Any, por_versao: dict[str, Any], url: str, resultado: str, em: str) -> dict[str, Any]:
    return {
        "passo": "nvd",
        "produto": f"{prod.nome if prod else cpe} (cpe:2.3:a:{cpe})",
        "versoes": ", ".join(v or "(sem versão)" for v in sorted(por_versao))[:200],
        "ativos": len({a for q in por_versao.values() for a, _ in q}),
        "pedido": f"GET {url}",
        "resultado": resultado,
        "cache": em,
    }


# ---------------------------------------------------------------------------- passo 3: Red Hat (OSV)
def passo_rhel(x: Execucao, plano: pr.Plano) -> None:
    st = x.passo("rhel")
    ecos = ecossistemas(x.s.conhecidas_rhel)
    cq: dict[str, Any] = x.store.get_state("conhecidas.cache.osv_q", {}) or {}
    cv: dict[str, Any] = x.store.get_state("conhecidas.cache.osv", {}) or {}
    base = x.s.osv_api
    detalhes = 0
    for major, pacotes in sorted(plano.rpm.items()):
        lista_ecos = ecos.get(major) or []
        if not lista_ecos:
            x.erro("rhel", f"RHEL {major}: sem ecossistema configurado (VF_CONHECIDAS_RHEL)")
            continue
        perguntas = [(e, n, v) for (n, v) in sorted(pacotes) for e in lista_ecos if n and v]
        faltam = [q for q in perguntas if not (q_ := cq.get("|".join(q))) or not x.fresco(q_.get("em", ""))]
        st["da_cache"] += len(perguntas) - len(faltam)
        for i in range(0, len(faltam), LOTE_OSV):
            lote = faltam[i : i + LOTE_OSV]
            st["pedidos"] += 1
            try:
                res = fx.osv_lote(x.http, base, lote)
            except fx.ErroFonte as exc:
                x.erro("rhel", str(exc))
                continue
            for q, ids in zip(lote, res, strict=False):
                cq["|".join(q)] = {"em": x.agora.isoformat(), "ids": ids}
        por_eco = {e: 0 for e in lista_ecos}
        afetados_pkgs = 0
        for (nome, ver), quem in sorted(pacotes.items()):
            achou = False
            for e in lista_ecos:
                for vid, mod in (cq.get(f"{e}|{nome}|{ver}") or {}).get("ids") or []:
                    d = cv.get(vid)
                    if d is None or (mod and d.get("modified") != mod):
                        if detalhes >= x.s.conhecidas_max_detalhes:
                            st["por_ler"] += 1
                            continue
                        detalhes += 1
                        st["pedidos"] += 1
                        try:
                            d = fx.osv_aviso(x.http, base, vid)
                        except (fx.ErroFonte, ValueError) as exc:
                            x.erro("rhel", str(exc))
                            continue
                        cv[vid] = d
                    corrigida = (d.get("corrigido") or {}).get(e, {}).get(nome)
                    if not corrigida:
                        continue
                    r = fx.rpm_afetado(ver, corrigida)
                    if r is False:
                        continue
                    por_eco[e] += 1
                    achou = True
                    m = {
                        "certeza": "confirmado" if r else "provavel",
                        "motivo": (
                            f"{nome} {ver} é anterior a {fx.sem_epoca(corrigida)} ({e})"
                            if r
                            else f"{nome} {ver}: versão não comparável com {corrigida}"
                        ),
                        "produto": nome,
                        "versao": ver,
                        "corrigido": fx.sem_epoca(corrigida),
                        "fonte": "Red Hat (OSV)",
                    }
                    base_av = {k: d.get(k) for k in ("titulo", "publicado", "cvss", "severidade", "cves")}
                    for aid in quem:
                        x.juntar(vid, base_av, plano.ativos[aid], m)
            afetados_pkgs += achou
        st["resultado"] += afetados_pkgs
        x.pesquisas.append(
            {
                "passo": "rhel",
                "produto": f"RHEL {major}: {len(pacotes)} pacotes distintos",
                "versoes": " · ".join(f"{e}: {n} avisos aplicáveis" for e, n in por_eco.items()),
                "ativos": len({a for q in pacotes.values() for a in q}),
                "pedido": f"POST {base.rstrip('/')}/querybatch  (pacote + versão, por ecossistema) "
                f"e GET {base.rstrip('/')}/vulns/{{RHSA}}",
                "resultado": f"{afetados_pkgs} pacotes com correções de segurança por instalar",
                "cache": "",
            }
        )
    x.store.set_state("conhecidas.cache.osv_q", dict(list(cq.items())[-60000:]))
    x.store.set_state("conhecidas.cache.osv", dict(list(cv.items())[-20000:]))


# ---------------------------------------------------------------------------- risco, guardar
def _riscar(x: Execucao) -> list[dict[str, Any]]:
    from vulnflux.risk.feeds import FeedCache

    cves = {c for a in x.achados.values() for c in a.get("cves") or []}
    intel = FeedCache(x.s, x.store, x.http).lookup(cves) if cves else {}
    antes = x.store.get_state("conhecidas.achados", {}) or {}
    sla = x.s.sla_days()
    agora = x.agora.isoformat()
    for aid, a in x.achados.items():
        its = [intel[c] for c in a.get("cves") or [] if c in intel]
        a["epss"] = max((i.epss for i in its if i.epss is not None), default=None)
        a["epss_percentil"] = max((i.epss_percentile for i in its if i.epss_percentile is not None), default=None)
        a["exploits"] = sorted({e for i in its for e in i.exploits})
        a["kev"] = a.get("kev") or any(i.kev for i in its)
        a["ransomware"] = a.get("ransomware") or any(i.ransomware for i in its)
        if not a.get("kev_prazo"):
            a["kev_prazo"] = next((i.kev_due.isoformat() for i in its if i.kev_due), "")
        aviso = {**a, "id": (a.get("cves") or [aid])[0], "aliases": a.get("cves") or []}
        velhos = {m["ativo"]: m for m in (antes.get(aid) or {}).get("afeta") or []}
        lista = []
        for m in a["afeta"].values():
            m.update(risco.avaliar(aviso, m, {}, sla, (velhos.get(m["ativo"]) or {}).get("descoberto") or agora))
            lista.append(m)
        lista.sort(key=lambda m: (-m["risco"], _ORDEM[m["certeza"]], m["nome"] or ""))
        a["afeta"] = lista
        a["risco"] = max((m["risco"] for m in lista), default=0)
        a["prioridade"] = min((m["prioridade"] for m in lista), default="")
    # o que deixou de aparecer com o ativo ainda no inventário foi corrigido
    ids_inv = {a["id"] for a in (inventario.resultado(x.store).get("ativos") or [])}
    resolvidos = []
    for aid, a in antes.items():
        novos = {m["ativo"] for m in (x.achados.get(aid) or {}).get("afeta") or []}
        for m in a.get("afeta") or []:
            if m["ativo"] not in novos and m["ativo"] in ids_inv:
                resolvidos.append(
                    {
                        "aviso": aid,
                        "ativo": m["ativo"],
                        "nome": m.get("nome"),
                        "prioridade": m.get("prioridade"),
                        "descoberto": m.get("descoberto"),
                        "resolvido": agora,
                    }
                )
    return resolvidos


def executar(
    store: JsonStore, settings: Settings, http: Any = None, *, pausa: bool = True, guardar: bool = True
) -> dict[str, Any]:
    """Uma execução completa. `http`: requests.Session (por omissão) ou a sessão da ponte do n8n.
    `guardar=False`: só para a sonda da ponte (descobre os pedidos, não grava resultados)."""
    if not _LOCK.acquire(blocking=False):
        return {"ocupado": True}
    t0 = time.monotonic()
    A_CORRER["desde"] = _agora().isoformat()
    try:
        http = http or requests.Session()
        ativos = inventario.resultado(store).get("ativos") or []
        if settings.inventario_so_hosts:  # só os servidores registados
            ativos = [a for a in ativos if a.get("host_id")]
        from vulnflux.conhecidas import identidades as idm

        ids = idm.carregar(store)
        plano = pr.planear(ativos, lambda nome: idm.resolver(nome, ids))
        x = Execucao(store, settings, http, pausa)
        for pid, fn in (
            ("kev", lambda: passo_kev(x, plano, ativos)),
            ("eol", lambda: passo_eol(x, plano)),
            ("nvd", lambda: passo_nvd(x, plano)),
            ("rhel", lambda: passo_rhel(x, plano)),
        ):
            A_CORRER["passo"] = PASSOS[pid]
            t = time.monotonic()
            try:
                fn()
            except Exception as exc:  # um passo com um bug não para os outros
                log.exception("conhecidas: passo %s", pid)
                x.erro(pid, f"erro interno: {exc}")
            x.passo(pid)["duracao"] = round(time.monotonic() - t, 1)
        resolvidos = _riscar(x)
        estado = {
            "em": x.agora.isoformat(),
            "duracao": round(time.monotonic() - t0, 1),
            "passos": x.passos,
            "inventario_em": inventario.resultado(store).get("gerado_em", ""),
            "plano": {
                "ativos": len(plano.ativos),
                "sem_software": len(plano.sem_software),
                "rpm": {m: len(p) for m, p in plano.rpm.items()},
                "nvd": len(plano.nvd),
                "eol": len(plano.eol),
                "sem_pesquisa": sorted(plano.sem.items(), key=lambda kv: -kv[1])[:40],
                "sem_pesquisa_total": len(plano.sem),
            },
        }
        if guardar:
            store.set_state("conhecidas.achados", x.achados)
            store.set_state("conhecidas.eol", x.eol)
            store.set_state("conhecidas.pesquisas", x.pesquisas)
            store.set_state("conhecidas.estado", estado)
            if resolvidos:
                hist = (store.get_state("conhecidas.resolvidos", []) or []) + resolvidos
                store.set_state("conhecidas.resolvidos", hist[-MAX_RESOLVIDOS:])
        return estado
    finally:
        A_CORRER["desde"] = A_CORRER["passo"] = ""
        _LOCK.release()


# ---------------------------------------------------------------------------- página
FILTROS = {"todas": "Todas", "p1p2": "P1 e P2", "kev": "No KEV", "confirmadas": "Confirmadas", "novas": "Novas (24 h)"}


def consultar(
    store: JsonStore, filtro: str = "todas", texto: str = "", fonte: str = "", limite: int = 300
) -> dict[str, Any]:
    achados = store.get_state("conhecidas.achados", {}) or {}
    eol = store.get_state("conhecidas.eol", []) or []
    dia = (_agora() - timedelta(days=1)).isoformat()
    t = (texto or "").strip().lower()
    itens = []
    pares = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    kev_pares = novos = 0
    servidores: set[str] = set()
    for a in achados.values():
        for m in a["afeta"]:
            if m["certeza"] != "a_rever":
                pares[m["prioridade"]] = pares.get(m["prioridade"], 0) + 1
                kev_pares += bool(a.get("kev"))
                novos += (m.get("descoberto") or "") >= dia
                servidores.add(m["ativo"])
        if filtro == "p1p2" and a.get("prioridade") not in ("P1", "P2"):
            continue
        if filtro == "kev" and not a.get("kev"):
            continue
        if filtro == "confirmadas" and not any(m["certeza"] == "confirmado" for m in a["afeta"]):
            continue
        if filtro == "novas" and not any((m.get("descoberto") or "") >= dia for m in a["afeta"]):
            continue
        if fonte and fonte not in a.get("fontes", []):
            continue
        alvo = f"{a['id']} {' '.join(a.get('cves') or [])} {a.get('titulo', '')} " + " ".join(
            f"{m['nome']} {m['produto']}" for m in a["afeta"]
        )
        if t and t not in alvo.lower():
            continue
        itens.append(a)
    itens.sort(key=lambda a: (-(a.get("risco") or 0), not a.get("kev"), -(a.get("cvss") or 0), a["id"]))
    sem_suporte = [e for e in eol if e["estado"] == "sem_suporte"]
    return {
        "itens": itens[:limite],
        "total": len(itens),
        "eol": sorted(
            eol,
            key=lambda e: (
                {"sem_suporte": 0, "termina": 1, "desconhecido": 2}.get(e["estado"], 3),
                e["exposicao"] != "internet",
                e["nome"] or "",
            ),
        ),
        "kpis": {
            "achados": len(achados),
            "pares": pares,
            "kev": kev_pares,
            "novos": novos,
            "servidores": len(servidores),
            "sem_suporte": len({e["ativo"] for e in sem_suporte}),
            "sem_suporte_internet": len({e["ativo"] for e in sem_suporte if e.get("exposicao") == "internet"}),
        },
        "estado": store.get_state("conhecidas.estado", {}) or {},
        "pesquisas": store.get_state("conhecidas.pesquisas", []) or [],
    }


def do_ativo(store: JsonStore, ativo_id: str) -> list[dict[str, Any]]:
    """Achados de um ativo (página do ativo no inventário)."""
    out = []
    for a in (store.get_state("conhecidas.achados", {}) or {}).values():
        for m in a["afeta"]:
            if m["ativo"] == ativo_id:
                out.append({**{k: a.get(k) for k in ("id", "titulo", "cvss", "kev", "cves", "fontes")}, **m})
    out.sort(key=lambda m: -(m.get("risco") or 0))
    return out
