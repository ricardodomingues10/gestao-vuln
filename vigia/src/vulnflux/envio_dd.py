"""O que o analista confirmou na triagem → DefectDojo, com os campos preenchidos. Só o confirmado.

Por servidor, um relatório Generic Findings Import (JSON) com os verdadeiros positivos, por reimport-scan:

  Product        o servidor (o nome em Hosts, o mesmo dos scans)
  Engagement     «Vigia · vulnerabilidades conhecidas» (à parte dos scans)
  Test type      o campo `type` do relatório: «Vigia conhecidas» (deduplicação separada dos scans)
  unique_id      vigia:<host>:<CVE ou aviso>, estável: o mesmo achado atualiza em vez de duplicar

O relatório leva sempre todos os verdadeiros desse servidor e fecha os que deixaram de vir
(close_old_findings): uma vulnerabilidade que passou a falso positivo, ou cujo componente foi corrigido, fecha.
Um servidor que nunca teve envios e não tem verdadeiros não é enviado (não se criam Products vazios).
"""

from __future__ import annotations

import json
import logging
from datetime import date
from typing import Any

from vulnflux import triagem as tri
from vulnflux.config import Settings
from vulnflux.models import Host, utcnow
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

ESTADO = "triagem.dd"  # {host_id: {em, test_id, enviados, erro}}
ENGAGEMENT = "Vigia · vulnerabilidades conhecidas"
TIPO = "Vigia conhecidas"
SEVERIDADE = {"P1": "Critical", "P2": "High", "P3": "Medium", "P4": "Low"}
_GRAV = {"critica": "Critical", "alta": "High", "media": "Medium", "baixa": "Low"}


def unique_id(host: Host, it: dict[str, Any]) -> str:
    return f"vigia:{host.id}:{it['vid']}"


def finding(host: Host, it: dict[str, Any]) -> dict[str, Any]:
    """Um verdadeiro positivo da triagem → um finding do Generic Findings Import."""
    d = it["decisao"]
    cves = [c for c in it["cves"] if c.startswith("CVE-")]
    componente = f"{it['componente']} {it['versao']}".strip()
    quem = [x for x, ok in (("Vigia", it["vigia"]), ("Defender", it["defender"])) if ok]
    evid = [
        f"**Servidor:** {host.name} ({host.environment or 'sem ambiente'}, exposição {host.exposure}, "
        f"criticidade {host.criticality})",
        f"**Componente:** {componente or 'não indicado'}",
        f"**Encontrada por:** {' e '.join(quem)}" + (f" ({', '.join(it['fontes'])})" if it["fontes"] else ""),
    ]
    if it["vigia"] and it["motivo"]:
        evid.append(f"**Porquê (Vigia):** {it['motivo']} · certeza {it['certeza'] or '—'}")
    if it.get("porque"):
        evid.append("**Prioridade:** " + "; ".join(it["porque"][:6]))
    evid.append(
        f"**Confirmada por:** {d.get('por') or '—'} em {str(d.get('em') or '')[:16].replace('T', ' ')}"
        + (f" — {d['nota']}" if d.get("nota") else "")
    )
    if len(it["cves"]) > 1:
        evid.append("**CVE:** " + ", ".join(it["cves"]))
    correcao = []
    if it.get("corrigido"):
        correcao.append(f"Atualizar {it['componente'] or 'o componente'} para {it['corrigido']} ou posterior.")
    if it.get("kb"):
        correcao.append(f"Instalar a KB{it['kb']} (https://support.microsoft.com/help/{it['kb']}).")
    if it["vid"].startswith("RHSA-"):
        correcao.append(f"Aplicar o aviso {it['vid']} (https://access.redhat.com/errata/{it['vid']}).")
    if not correcao:
        correcao.append("Atualizar o componente para uma versão corrigida (ver as referências do CVE).")
    f: dict[str, Any] = {
        "title": f"{it['vid']} em {componente}" if componente else it["vid"],
        "severity": SEVERIDADE.get(it.get("prioridade") or "", _GRAV.get(it.get("gravidade") or "", "Medium")),
        "description": "\n\n".join(evid) + (f"\n\n{it['titulo']}" if it.get("titulo") else ""),
        "mitigation": " ".join(correcao),
        "date": date.today().isoformat(),
        "vulnerability_ids": cves or [it["vid"]],
        "unique_id_from_tool": unique_id(host, it),
        "vuln_id_from_tool": it["vid"],
        "component_name": it["componente"] or "",
        "component_version": it["versao"] or "",
        "active": True,
        "verified": True,
        "static_finding": False,
        "dynamic_finding": False,
        "tags": sorted(
            {
                "vigia",
                f"exposicao-{host.exposure}",
                f"criticidade-{host.criticality}",
                *(t.replace(" ", "-") for t in host.tags),
                *(["kev"] if it.get("kev") else []),
                *(["duas-fontes"] if it["vigia"] and it["defender"] else []),
            }
        ),
        "references": "\n".join(
            [f"https://nvd.nist.gov/vuln/detail/{c}" for c in cves[:5]]
            + ([f"https://access.redhat.com/errata/{it['vid']}"] if it["vid"].startswith("RHSA-") else [])
        ),
    }
    if it.get("cvss") is not None:
        f["cvssv3_score"] = float(it["cvss"])
    if it.get("epss") is not None:
        f["epss_score"] = float(it["epss"])
    if it.get("kev"):
        f["known_exploited"] = True
    if it.get("corrigido") or it.get("kb"):
        f["fix_available"] = True
        f["fix_version"] = it.get("corrigido") or f"KB{it['kb']}"
    if it.get("prazo"):
        f["planned_remediation_date"] = it["prazo"]
    return f


def relatorio(host: Host, itens: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(relatório, incompletos): os verdadeiros deste servidor; sem a vulnerabilidade identificada não segue."""
    findings, incompletos = [], []
    for it in itens:
        if it["decisao"]["estado"] != "verdadeiro":
            continue
        if not it.get("vid"):
            incompletos.append({**it, "falta": "a vulnerabilidade"})
            continue
        findings.append(finding(host, it))
    return {"type": TIPO, "findings": findings}, incompletos


def enviar(store: JsonStore, settings: Settings, host_ids: list[str] | None = None, dd: Any = None) -> dict[str, Any]:
    """Envia os verdadeiros positivos (todos os servidores, ou só estes). Devolve o resumo."""
    from vulnflux.defectdojo import DefectDojo
    from vulnflux.errors import VFError
    from vulnflux.pipeline import _product_type

    if not settings.dd_configured:
        return {"ok": False, "erro": "o DefectDojo não está configurado (VF_DD_URL e o token)"}
    dd = dd or DefectDojo(settings)
    todos = tri.itens(store, settings)
    estado = store.get_state(ESTADO, {}) or {}
    hosts = [h for h in store.list_hosts() if h.enabled and (host_ids is None or h.id in host_ids)]
    resumo: dict[str, Any] = {"ok": True, "servidores": 0, "findings": 0, "erros": {}, "incompletos": 0}
    decisoes = store.get_state(tri.DECISOES, {}) or {}
    agora = utcnow().isoformat()
    for h in hosts:
        rel, incompletos = relatorio(h, [it for it in todos if it["host_id"] == h.id])
        resumo["incompletos"] += len(incompletos)
        if not rel["findings"] and h.id not in estado:
            continue  # nunca enviado e nada para enviar: não criar um Product vazio
        try:
            r = dd.reimport(
                content=json.dumps(rel, ensure_ascii=False).encode(),
                filename="vigia-conhecidas.json",
                scan_type="Generic Findings Import",
                test_title=TIPO,
                product_name=h.name,
                product_type_name=_product_type(h, settings),
                close_old_findings=True,
                scan_date=date.today(),
                engagement_name=ENGAGEMENT,
                verified=True,
            )
        except VFError as exc:
            log.warning("DefectDojo: %s: %s", h.name, exc)
            resumo["erros"][h.name] = str(exc)
            estado[h.id] = {**(estado.get(h.id) or {}), "erro": str(exc), "erro_em": agora}
            continue
        resumo["servidores"] += 1
        resumo["findings"] += len(rel["findings"])
        estado[h.id] = {
            "em": agora,
            "test_id": r.test_id,
            "enviados": len(rel["findings"]),
            "erro": "",
            "delta": r.delta(),
        }
        for it in todos:
            if it["host_id"] == h.id and it["decisao"]["estado"] == "verdadeiro" and it["chave"] in decisoes:
                decisoes[it["chave"]]["dd_em"] = agora
    store.set_state(ESTADO, estado)
    store.set_state(tri.DECISOES, decisoes)
    resumo["ok"] = not resumo["erros"]
    return resumo
