"""Aviso × inventário → que ativos são afetados, e com que certeza.

    confirmado   a fonte do equipamento já diz que tem este CVE (Defender, OSV nos pacotes do agente), ou o
                 produto bate e a versão instalada está dentro de um intervalo afetado
    provavel     o produto bate mas a versão não se sabe (ou o aviso não diz versões, ou não se compara)
    a_rever      só o texto do aviso fala de um produto que temos (avisos RSS sem produtos estruturados)

Uma versão conhecida fora de todos os intervalos afetados conta como "não afetado" (não aparece).
O produto bate quando o nome normalizado (sem o fabricante à frente) é igual ("FortiOS" = "fortios";
"Microsoft Exchange Server" = "exchange_server"), ou quando um começa pelo outro com pelo menos 8 letras
("windowsserver2019" ⊂ "windowsserver2019datacenter"), e os fabricantes não se contradizem.
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from vulnflux.inventario.modelo import fabricante, produto
from vulnflux.radar import versoes

CERTEZA = {"confirmado": "Confirmado", "provavel": "Provável", "a_rever": "A rever"}
_ORDEM = {"confirmado": 0, "provavel": 1, "a_rever": 2}
_SO_PRODUTO = re.compile(r"\b(20\d\d|\d+(\.\d+)*)\b.*$")


def chave_produto(prod: str, fab: str = "") -> str:
    """Produto sem o fabricante à frente: ('microsoftexchangeserver', 'microsoft') → 'exchangeserver'."""
    if fab and prod.startswith(fab) and len(prod) - len(fab) >= 3:
        return prod[len(fab) :]
    return prod


def _cpe(cpe: str) -> tuple[str, str]:
    p = cpe.split(":")
    if len(p) >= 5 and p[0] == "cpe" and p[1] == "2.3":
        return fabricante(p[3]), produto(p[4])
    return "", ""


class Indice:
    """Software de todos os ativos, por nome de produto normalizado."""

    def __init__(self, ativos: list[dict[str, Any]], vigiar: list[str] | None = None) -> None:
        self.ativos = ativos
        self.por_produto: dict[str, list[tuple[int, dict[str, Any]]]] = defaultdict(list)
        self.por_cve: dict[str, list[tuple[int, list[str]]]] = defaultdict(list)
        self.vigiados: dict[str, set[int]] = defaultdict(set)
        for i, a in enumerate(ativos):
            for s in a.get("software") or []:
                if s.get("produto"):
                    self.por_produto[chave_produto(s["produto"], s.get("fabricante") or "")].append((i, s))
                fab, prod = _cpe(s.get("cpe") or "")
                if prod and prod != s.get("produto"):
                    self.por_produto[chave_produto(prod, fab)].append(
                        (i, {**s, "fabricante": fab or s.get("fabricante"), "produto": prod})
                    )
            if a.get("so"):
                nome_so = a["so"]
                sw = {
                    "fabricante": "",
                    "produto": produto(nome_so),
                    "versao": a.get("so_versao") or "",
                    "nome": nome_so,
                    "fontes": ["so"],
                }
                k = sw["produto"]
                for fab in ("microsoft", "canonical", "redhat", "vmware", "fortinet", "oracle", "apple"):
                    k = chave_produto(k, fab)
                self.por_produto[k].append((i, sw))
            for c, fontes in (a.get("cves") or {}).items():
                self.por_cve[c].append((i, fontes))
            if a.get("tipo") == "rede" or a.get("so"):
                for s in a.get("software") or []:
                    if a.get("tipo") == "rede" and len(s.get("produto") or "") >= 5:
                        self.vigiados[s["produto"]].add(i)
                if a.get("so"):
                    base = produto(_SO_PRODUTO.sub("", a["so"]))
                    if len(base) >= 6:
                        self.vigiados[base].add(i)
        for v in vigiar or []:
            p = produto(v)
            if len(p) >= 4:
                self.vigiados.setdefault(p, set())
        self.chaves = list(self.por_produto)

    def candidatos(self, prod: str, fab: str = "") -> list[tuple[int, dict[str, Any]]]:
        prod = chave_produto(prod, fab)
        if not prod:
            return []
        out = list(self.por_produto.get(prod, []))
        for k in self.chaves:
            if k == prod:
                continue
            curto, longo = (k, prod) if len(k) < len(prod) else (prod, k)
            if len(curto) >= 8 and longo.startswith(curto):
                out += self.por_produto[k]
        return out


def _fabricantes_compativeis(a: str, b: str) -> bool:
    return not a or not b or a == b or a in b or b in a


def avaliar(aviso: dict[str, Any], idx: Indice) -> list[dict[str, Any]]:
    melhores: dict[int, dict[str, Any]] = {}

    def registar(i: int, certeza: str, motivo: str, sw: dict[str, Any] | None = None) -> None:
        atual = melhores.get(i)
        if atual and _ORDEM[atual["certeza"]] <= _ORDEM[certeza]:
            return
        a = idx.ativos[i]
        melhores[i] = {
            "ativo": a["id"],
            "nome": a.get("fqdn") or a.get("nome"),
            "tipo": a.get("tipo"),
            "certeza": certeza,
            "motivo": motivo,
            "produto": (sw or {}).get("nome") or "",
            "versao": (sw or {}).get("versao") or "",
            "host_id": a.get("host_id") or "",
            "exposicao": a.get("exposicao") or "",
            "criticidade": a.get("criticidade") or "",
            "dono": a.get("dono") or "",
        }

    ids = [aviso["id"], *aviso.get("aliases", [])]
    for cid in ids:
        for i, fontes in idx.por_cve.get(cid, []):
            registar(i, "confirmado", "confirmado por " + ", ".join(fontes))
    for af in aviso.get("afetados") or []:
        produtos = {af.get("produto") or ""}
        fab_av = af.get("fabricante") or ""
        for c in af.get("cpes") or []:
            f2, p2 = _cpe(c)
            if p2:
                produtos.add(p2)
                fab_av = fab_av or f2
        for prod in produtos:
            for i, sw in idx.candidatos(prod, fab_av):
                if not _fabricantes_compativeis(fab_av, sw.get("fabricante") or ""):
                    continue
                ver = sw.get("versao") or ""
                ivs = af.get("intervalos") or []
                if ivs and ver:
                    r = versoes.afetada(ver, ivs)
                    if r is False:
                        continue
                    if r is True:
                        registar(i, "confirmado", f"{sw.get('nome') or prod} {ver} está numa versão afetada", sw)
                        continue
                    registar(i, "provavel", f"{sw.get('nome') or prod} {ver}: versão não comparável com o aviso", sw)
                elif ivs:
                    registar(i, "provavel", f"{sw.get('nome') or prod}: versão instalada desconhecida", sw)
                else:
                    registar(i, "provavel", f"{sw.get('nome') or prod}: o aviso não indica versões", sw)
    if not aviso.get("afetados") and idx.vigiados:
        texto = produto(aviso.get("palavras") or aviso.get("titulo") or "")
        for prod, ativos in idx.vigiados.items():
            if len(prod) >= 5 and prod in texto:
                for i in ativos:
                    registar(i, "a_rever", f"o aviso fala de {prod}")
    return sorted(melhores.values(), key=lambda m: (_ORDEM[m["certeza"]], m["nome"] or ""))


def vigiados_no_texto(aviso: dict[str, Any], idx: Indice) -> list[str]:
    """Produtos vigiados mencionados no texto (para a lista "vigiados" mesmo sem ativos)."""
    texto = produto(f"{aviso.get('titulo', '')} {aviso.get('palavras', '')}")
    return sorted(p for p in idx.vigiados if len(p) >= 5 and p in texto)[:5]
