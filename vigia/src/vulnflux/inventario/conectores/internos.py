"""O que o próprio Vigia já sabe: os hosts registados, os pacotes enviados pelos agentes e os CVE que o OSV
encontrou nesses pacotes. Sempre ligado (não precisa de configuração)."""

from __future__ import annotations

import json
from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.inventario.conectores import Conector, ErroConector
from vulnflux.inventario.modelo import Observacao, Software, ips, nova
from vulnflux.models import Source
from vulnflux.store import JsonStore

SO_POR_ID = {
    "debian": "debian",
    "ubuntu": "canonical",
    "rhel": "redhat",
    "almalinux": "almalinux",
    "rocky": "rocky",
    "alpine": "alpine",
    "sles": "suse",
    "centos": "centos",
    "ol": "oracle",
}


def pacotes_sbom(store: JsonStore, host_id: str) -> list[Software]:
    run = store.last_run(host_id, Source.SERVER)
    path = store.artifact_path(run.id, "sbom.cdx.json") if run else None
    if path is None:
        return []
    try:
        sbom = json.loads(path.read_text("utf-8"))
    except (OSError, ValueError):
        return []
    out = []
    for c in sbom.get("components") or []:
        purl = str(c.get("purl") or "")
        distro = purl.split("/")[1] if purl.count("/") >= 2 else ""
        out.append(
            Software(
                SO_POR_ID.get(distro, distro),
                str(c.get("name") or "").lower(),
                str(c.get("version") or ""),
                purl=purl,
                nome=str(c.get("name") or ""),
            )
        )
    return out


class Internos(Conector):
    id = "vigia"
    nome = "Vigia (hosts e agentes)"
    para = "Hosts registados no Vigia, pacotes enviados pelos agentes e CVE encontrados pelo OSV nesses pacotes"
    chamadas = (("—", "dados locais do Vigia", "hosts, relatórios dos agentes, resultados do OSV"),)

    def __init__(
        self, settings: Settings, session: requests.Session | None = None, store: JsonStore | None = None
    ) -> None:
        super().__init__(settings, session)
        self.store = store

    def configurado(self) -> tuple[bool, str]:
        return (self.store is not None), "sempre ligado"

    def recolher(self) -> dict[str, list[Observacao]]:
        if self.store is None:
            raise ErroConector("o conector interno precisa do store")
        osv: dict[str, Any] = self.store.get_state("osv.hosts", {}) or {}
        out: list[Observacao] = []
        for h in self.store.list_hosts():
            servidor = h.server_enabled or h.greenbone_enabled or h.passivo or h.cmdb_software
            srv = self.store.get_server(h.id).get("report") or {} if h.server_enabled else {}
            software = pacotes_sbom(self.store, h.id) if h.server_enabled else []
            alvo = h.scan_target or ""
            por_ip = ips(h.name) == [h.name]  # registado pelo IP: junta-se pelo IP a quem tem nome (a CMDB)
            out.append(
                nova(
                    "vigia",
                    h.id,
                    "servidor" if servidor else "aplicacao",
                    nome="" if por_ip else h.name,
                    fqdn=h.name if "." in h.name and not por_ip else "",
                    ips=[h.name] + [a for a in ips(alvo) if a != h.name] if por_ip else ips(alvo),
                    so=str(srv.get("os") or ""),
                    so_versao=str(srv.get("os_version") or ""),
                    software=software,
                    cves=sorted({c for p in (osv.get(h.id) or {}).get("vulns", []) for c in p.get("cves", [])}),
                    nomes=[n for n in [h.name, (h.url or "").split("://")[-1].split("/")[0]] if n],
                    ambiente=h.environment,
                    criticidade=h.criticality,
                    estado="ativo" if h.enabled else "inativo",
                    extra={
                        "host_id": h.id,
                        "exposicao": h.exposure,
                        "dados": h.data_class,
                        "wpscan": h.source_enabled(Source.WPSCAN),
                        "greenbone": h.greenbone_enabled,
                        "agente": h.server_enabled,
                        "passivo": h.passivo,
                    },
                )
            )
        return {"vigia": out}
