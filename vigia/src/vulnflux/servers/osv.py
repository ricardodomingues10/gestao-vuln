"""Pacotes dos servidores × OSV (osv.dev): que CVE afetam as versões instaladas.

O agente envia a lista de pacotes (nome, versão, arquitetura e, nos agentes novos, o pacote fonte). As bases
das distribuições (Debian, Ubuntu, Alpine, AlmaLinux, Rocky) publicam no OSV por pacote fonte e por
versão da distribuição, por isso a pergunta é feita assim:

    POST /v1/querybatch  {"queries": [{"package": {"name": "openssl", "ecosystem": "Debian:12"},
                                       "version": "3.0.11-1~deb12u2"}]}
    GET  /v1/vulns/{id}  detalhe (aliases CVE, gravidade, versão corrigida), guardado em cache pelo `modified`

Distribuições sem ecossistema no OSV (RHEL, SUSE…) ficam com as "atualizações de segurança pendentes" do
gestor de pacotes, que já existiam. Uma falha do OSV é um aviso na verificação, não uma falha.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.risk.cvss import base_v3
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)
LOTE = 1000
MAX_DETALHES = 600
TIMEOUT = (10, 90)


class ErroOsv(RuntimeError):
    pass


def ecossistema(os_id: str, versao: str) -> str:
    """('debian', '12') → 'Debian:12'; ('ubuntu', '22.04') → 'Ubuntu:22.04:LTS'; '' se o OSV não cobre."""
    i, v = (os_id or "").lower(), (versao or "").strip()
    if not v:
        return ""
    major = v.split(".")[0]
    if i == "debian" and major.isdigit():
        return f"Debian:{major}"
    if i == "ubuntu" and re.fullmatch(r"\d\d\.\d\d", v):
        ano, mes = v.split(".")
        lts = mes == "04" and int(ano) % 2 == 0
        return f"Ubuntu:{v}:LTS" if lts else f"Ubuntu:{v}"
    if i == "alpine":
        partes = v.split(".")
        return f"Alpine:v{partes[0]}.{partes[1]}" if len(partes) >= 2 else ""
    if i == "almalinux" and major.isdigit():
        return f"AlmaLinux:{major}"
    if i == "rocky" and major.isdigit():
        return f"Rocky Linux:{major}"
    return ""


def pacotes(sbom: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(nome a perguntar ao OSV, versão, nome binário) — o pacote fonte quando o agente o mandou."""
    out = []
    vistos = set()
    for c in sbom.get("components") or []:
        nome, ver = str(c.get("name") or ""), str(c.get("version") or "")
        fonte = ""
        for p in c.get("properties") or []:
            if p.get("name") == "adamastor:source":
                fonte = str(p.get("value") or "")
        chave = (fonte or nome, ver)
        if nome and ver and chave not in vistos:
            vistos.add(chave)
            out.append((fonte or nome, ver, nome))
    return out


def _gravidade(v: dict[str, Any]) -> tuple[float | None, str]:
    for s in v.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = base_v3(str(s.get("score") or ""))
            if score is not None:
                return score, ""
    for af in v.get("affected") or []:
        ds = af.get("ecosystem_specific") or af.get("database_specific") or {}
        txt = str(ds.get("urgency") or ds.get("severity") or "").lower()
        if txt:
            return None, txt
    ds = v.get("database_specific") or {}
    return None, str(ds.get("severity") or "").lower()


def _corrigido(v: dict[str, Any], nome: str, eco: str) -> str:
    for af in v.get("affected") or []:
        pkg = af.get("package") or {}
        if pkg.get("name") == nome and str(pkg.get("ecosystem") or "").split(":")[0] == eco.split(":")[0]:
            for r in af.get("ranges") or []:
                for ev in r.get("events") or []:
                    if ev.get("fixed"):
                        return str(ev["fixed"])
    return ""


def detalhe(http: requests.Session, base: str, vid: str, modificado: str, cache: dict[str, Any]) -> dict[str, Any]:
    c = cache.get(vid)
    if c and c.get("modified") == modificado:
        return c
    r = http.get(f"{base}/vulns/{vid}", timeout=TIMEOUT)
    if r.status_code != 200:
        raise ErroOsv(f"OSV {vid}: HTTP {r.status_code}")
    v = r.json() or {}
    cvss, texto = _gravidade(v)
    d = {
        "modified": v.get("modified") or modificado,
        "aliases": [a for a in v.get("aliases") or [] if str(a).startswith("CVE-")]
        or ([vid] if vid.startswith("CVE-") else []),
        "upstream": [a for a in v.get("upstream") or [] if str(a).startswith("CVE-")],
        "resumo": str(v.get("summary") or v.get("details") or "")[:400],
        "cvss": cvss,
        "texto": texto,
        "affected": [{"package": a.get("package"), "ranges": a.get("ranges")} for a in v.get("affected") or []][:20],
    }
    cache[vid] = d
    return d


def consultar(
    settings: Settings,
    store: JsonStore,
    host_id: str,
    report: dict[str, Any],
    sbom: dict[str, Any],
    session: requests.Session | None = None,
) -> dict[str, Any]:
    eco = ecossistema(report.get("os_id", ""), report.get("os_version", ""))
    out: dict[str, Any] = {"ecossistema": eco, "consultados": 0, "vulns": [], "erro": ""}
    if not eco:
        out["erro"] = f"o OSV não cobre {report.get('os') or report.get('os_id') or 'este sistema'}"
        return out
    lista = pacotes(sbom)
    out["consultados"] = len(lista)
    http = session or requests.Session()
    base = settings.osv_api.rstrip("/")
    achados: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
    for i in range(0, len(lista), LOTE):
        lote = lista[i : i + LOTE]
        body = {"queries": [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v, _ in lote]}
        try:
            r = http.post(
                f"{base}/querybatch",
                data=json.dumps(body),
                headers={"Content-Type": "application/json"},
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            raise ErroOsv(f"OSV inacessível: {exc.__class__.__name__}") from exc
        if r.status_code != 200:
            raise ErroOsv(f"OSV querybatch: HTTP {r.status_code}")
        for (nome, ver, binario), res in zip(lote, (r.json() or {}).get("results") or [], strict=False):
            for v in res.get("vulns") or []:
                achados.setdefault((nome, ver, binario), []).append((v["id"], v.get("modified") or ""))
    cache: dict[str, Any] = store.get_state("osv.vulns", {}) or {}
    pedidos = 0
    for (nome, ver, binario), ids in sorted(achados.items()):
        cves: list[str] = []
        piores: list[float] = []
        textos: list[str] = []
        corrigido = ""
        resumo = ""
        for vid, mod in ids:
            if pedidos >= MAX_DETALHES and vid not in cache:
                cves += [vid] if vid.startswith("CVE-") else []
                continue
            if vid not in cache or cache[vid].get("modified") != mod:
                pedidos += 1
            try:
                d = detalhe(http, base, vid, mod, cache)
            except (ErroOsv, requests.RequestException, ValueError) as exc:
                log.warning("osv: %s", exc)
                continue
            cves += [c for c in d["aliases"] + d["upstream"] if c not in cves]
            if d["cvss"] is not None:
                piores.append(d["cvss"])
            if d["texto"]:
                textos.append(d["texto"])
            corrigido = corrigido or _corrigido({"affected": d["affected"]}, nome, eco)
            resumo = resumo or d["resumo"]
        out["vulns"].append(
            {
                "pacote": binario if binario == nome else f"{binario} ({nome})",
                "fonte": nome,
                "versao": ver,
                "ids": [i for i, _ in ids][:20],
                "cves": cves[:30],
                "cvss": max(piores) if piores else None,
                "texto": textos[0] if textos else "",
                "corrigido": corrigido,
                "resumo": resumo,
            }
        )
    store.set_state("osv.vulns", dict(list(cache.items())[-20000:]))
    hosts = store.get_state("osv.hosts", {}) or {}
    hosts[host_id] = {"ecossistema": eco, "vulns": [{"pacote": v["fonte"], "cves": v["cves"]} for v in out["vulns"]]}
    store.set_state("osv.hosts", hosts)
    return out


def gravidade_dd(v: dict[str, Any]) -> str:
    cvss = v.get("cvss")
    if cvss is not None:
        return "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"
    t = (v.get("texto") or "").lower()
    if t in ("critical",):
        return "Critical"
    if t in ("high", "important"):
        return "High"
    if t in ("medium", "moderate"):
        return "Medium"
    if t in ("unimportant", "negligible", "not yet assigned", "end-of-life"):
        return "Info"
    return "Low"
