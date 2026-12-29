"""Scans × inventário: os CVE que os scans encontraram (no DefectDojo) contra os do inventário (Vigia e Defender).

  nos dois        o scan e o inventário veem-no: forte indício de que é real
  só no scan      o scan vê-o mas o inventário não: falta o componente na CMDB, ou falta-lhe a identidade
  só no inventário o inventário vê-o mas o scan não: normal para o que não se vê de fora (pacotes locais,
                  bibliotecas), ou um falso positivo do inventário

Lê do DefectDojo (o Product do servidor), sem os findings que o próprio Vigia lá pôs a partir da triagem.
"""

from __future__ import annotations

import logging
from typing import Any

from vulnflux.config import Settings
from vulnflux.models import Host
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

MAX_FINDINGS = 3000


def _cves(f: dict[str, Any]) -> list[str]:
    ids = [str(v.get("vulnerability_id") or "") for v in f.get("vulnerability_ids") or [] if isinstance(v, dict)]
    ids += [str(v) for v in f.get("vulnerability_ids") or [] if isinstance(v, str)]
    if f.get("cve"):
        ids.append(str(f["cve"]))
    return sorted({i.upper() for i in ids if i.upper().startswith("CVE-")})


def dos_scans(dd: Any, host: Host) -> dict[str, Any]:
    """Os findings ativos dos scans deste servidor no DefectDojo, por CVE."""
    produtos = dd.get_json("/products/", {"name": host.name, "limit": 5}).get("results") or []
    prod = next((p for p in produtos if str(p.get("name") or "").lower() == host.name.lower()), None)
    if prod is None:
        return {"produto": None, "por_cve": {}, "sem_cve": 0, "total": 0}
    por_cve: dict[str, list[dict[str, Any]]] = {}
    sem_cve = total = 0
    for i, f in enumerate(dd.paginate("/findings/", {"product": prod["id"], "active": "true"})):
        if i >= MAX_FINDINGS:
            break
        if str(f.get("unique_id_from_tool") or "").startswith("vigia:"):
            continue  # o que o Vigia enviou da triagem não é um scan
        total += 1
        cves = _cves(f)
        if not cves:
            sem_cve += 1
        for c in cves:
            por_cve.setdefault(c, []).append(
                {
                    "id": f.get("id"),
                    "titulo": str(f.get("title") or "")[:160],
                    "gravidade": f.get("severity") or "",
                    "componente": f.get("component_name") or "",
                    "versao": f.get("component_version") or "",
                }
            )
    return {"produto": prod, "por_cve": por_cve, "sem_cve": sem_cve, "total": total}


def comparar(store: JsonStore, settings: Settings, host: Host, dd: Any = None) -> dict[str, Any]:
    """A comparação para a página do servidor (e a marca «scan» nas linhas da triagem)."""
    from vulnflux import triagem as tri
    from vulnflux.defectdojo import DefectDojo
    from vulnflux.errors import VFError

    if not settings.dd_configured:
        return {"erro": "o DefectDojo não está configurado", "ok": False}
    try:
        sc = dos_scans(dd or DefectDojo(settings), host)
    except (VFError, ValueError) as exc:
        log.info("comparação com os scans de %s: %s", host.name, exc)
        return {"erro": f"não foi possível ler o DefectDojo: {exc}", "ok": False}
    itens = tri.itens(store, settings, host.id)
    inv: dict[str, dict[str, Any]] = {}
    for it in itens:
        for c in it["cves"]:
            inv.setdefault(c, it)
    scan = set(sc["por_cve"])
    nos_dois = sorted(scan & set(inv))
    so_scan = sorted(scan - set(inv))
    so_inv = sorted(set(inv) - scan)
    dd_url = settings.dd_browser_url.rstrip("/") if getattr(settings, "dd_browser_url", "") else ""
    return {
        "ok": True,
        "produto": sc["produto"],
        "total_scan": sc["total"],
        "sem_cve": sc["sem_cve"],
        "nos_dois": [{"cve": c, "scan": sc["por_cve"][c][0], "item": inv[c]} for c in nos_dois],
        "so_scan": [{"cve": c, "scan": sc["por_cve"][c][0]} for c in so_scan],
        "so_inventario": len(so_inv),
        "cves_scan": sorted(scan),
        "dd_url": dd_url,
    }
