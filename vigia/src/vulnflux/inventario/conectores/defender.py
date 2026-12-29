"""Microsoft Defender for Endpoint / Defender Vulnerability Management.

Três leituras, todas pela API de exportação (uma aplicação no Entra ID com permissões de aplicação
Machine.Read.All, Software.Read.All e Vulnerability.Read.All; o segredo fica no cofre):

    GET /api/machines                                     equipamentos com o agente (nome, IPs, SO, último contacto)
    GET /api/machines/SoftwareInventoryByMachine          software instalado por equipamento (com CPE)
    GET /api/machines/SoftwareVulnerabilitiesByMachine    CVE por equipamento, já confirmados pelo Defender

O Defender já faz a correspondência software ↔ CVE nos equipamentos que vê; o Vigia usa-a tal e qual
("confirmado pelo Defender") e só faz a sua nos equipamentos que o Defender não vê.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import requests

from vulnflux.inventario.conectores import TIMEOUT, Conector, ErroConector, erro_http
from vulnflux.inventario.modelo import Observacao, Software, fabricante, ips, nova, produto

ESCOPO = "https://api.securitycenter.microsoft.com/.default"
MAX_PAGINAS = 2000


def plataforma(valor: str) -> str:
    """'WindowsServer2019' → 'Windows Server 2019'; 'RedHatEnterpriseLinux' → 'Red Hat Enterprise Linux'."""
    v = re.sub(r"(?<=[a-z])(?=[A-Z0-9])|(?<=[0-9])(?=[A-Z])", " ", valor or "")
    return v.replace("Mac Os", "macOS").strip()


def _tipo(m: dict[str, Any]) -> str:
    plat = str(m.get("osPlatform") or "").lower()
    if "server" in plat or plat in (
        "linux",
        "ubuntu",
        "redhatenterpriselinux",
        "centos",
        "debian",
        "suse",
        "oraclelinux",
    ):
        return "servidor"
    if plat.startswith(("windows1", "windows7", "windows8", "macos", "ios", "android")):
        return "posto"
    return "servidor" if "server" in str(m.get("osVersion") or "").lower() else "posto"


class Defender(Conector):
    id = "defender"
    nome = "Microsoft Defender"
    para = "Equipamentos com EDR, software instalado e CVE já confirmados por equipamento"
    chamadas = (
        ("POST", "login.microsoftonline.com/{tenant}/oauth2/v2.0/token", "token da aplicação (client credentials)"),
        ("GET", "/api/machines", "equipamentos: nome, IPs, sistema operativo, último contacto"),
        ("GET", "/api/machines/SoftwareInventoryByMachine", "software instalado por equipamento"),
        ("GET", "/api/machines/SoftwareVulnerabilitiesByMachine", "CVE confirmados por equipamento"),
    )

    def configurado(self) -> tuple[bool, str]:
        s = self.settings
        if s.inventario_so_hosts:
            # só os servidores registados: lidos um a um, à parte da CMDB (Inventário › Defender)
            return False, "Lido à parte, só para os servidores registados: Inventário › Defender."
        if not s.defender_tenant_id or not s.defender_client_id:
            return False, "Defina VF_DEFENDER_TENANT_ID e VF_DEFENDER_CLIENT_ID."
        if not self.credenciais_no_n8n and not s.defender_client_secret.get_secret_value():
            return False, "Falta o segredo da aplicação no cofre (vigia/defender_client_secret)."
        return True, "equipamentos, software" + (" e vulnerabilidades" if s.defender_vulnerabilidades else "")

    def token(self) -> str:
        if self.via_n8n:
            return ""  # o n8n pede o token ao Entra ID e acrescenta-o
        s = self.settings
        try:
            r = self.http.post(
                f"{s.defender_login.rstrip('/')}/{s.defender_tenant_id}/oauth2/v2.0/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": s.defender_client_id,
                    "client_secret": s.defender_client_secret.get_secret_value(),
                    "scope": ESCOPO,
                },
                timeout=TIMEOUT,
            )
        except requests.RequestException as exc:
            raise ErroConector(f"Entra ID inacessível: {exc}") from exc
        if r.status_code != 200:
            raise erro_http(r, "Token do Entra ID para o Defender")
        tok = (r.json() or {}).get("access_token")
        if not tok:
            raise ErroConector("O Entra ID não devolveu access_token")
        return tok

    def _paginas(
        self, path: str, headers: dict[str, str], params: dict[str, Any] | None = None
    ) -> Iterator[dict[str, Any]]:
        url: str | None = f"{self.settings.defender_api.rstrip('/')}{path}"
        n = 0
        while url and n < MAX_PAGINAS:
            try:
                r = self.http.get(url, headers=headers, params=params if n == 0 else None, timeout=TIMEOUT)
            except requests.RequestException as exc:
                raise ErroConector(f"Defender inacessível: {exc}") from exc
            if r.status_code != 200:
                raise erro_http(r, f"Defender {path}")
            data = r.json() or {}
            yield from data.get("value") or []
            url = data.get("@odata.nextLink")
            n += 1

    def recolher(self) -> dict[str, list[Observacao]]:
        headers = {"Authorization": f"Bearer {self.token()}"}
        maquinas: dict[str, Observacao] = {}
        for m in self._paginas("/api/machines", headers):
            mid = str(m.get("id") or "")
            if not mid:
                continue
            lista = ips(m.get("lastIpAddress"))
            for a in m.get("ipAddresses") or []:
                lista += [i for i in ips(a.get("ipAddress") if isinstance(a, dict) else a) if i not in lista]
            maquinas[mid] = nova(
                "defender",
                mid,
                _tipo(m),
                nome=m.get("computerDnsName") or "",
                fqdn=m.get("computerDnsName") or "",
                ips=lista,
                so=plataforma(str(m.get("osPlatform") or "")),
                so_versao=str(m.get("osVersion") or m.get("version") or m.get("osBuild") or ""),
                estado="ativo"
                if str(m.get("healthStatus") or "").lower() == "active"
                else str(m.get("healthStatus") or "").lower(),
                visto_em=str(m.get("lastSeen") or ""),
                extra={
                    "exposicao": m.get("exposureLevel") or "",
                    "risco": m.get("riskScore") or "",
                    "onboarding": m.get("onboardingStatus") or "",
                    "grupo": m.get("rbacGroupName") or "",
                    "etiquetas": m.get("machineTags") or [],
                },
            )
        for row in self._paginas("/api/machines/SoftwareInventoryByMachine", headers, {"pageSize": 50000}):
            o = maquinas.get(str(row.get("deviceId") or ""))
            if o is None:
                continue
            nome_sw = str(row.get("softwareName") or "")
            if nome_sw:
                o.software.append(
                    Software(
                        fabricante(row.get("softwareVendor")),
                        produto(nome_sw),
                        str(row.get("softwareVersion") or ""),
                        nome=nome_sw.replace("_", " "),
                    )
                )
        if self.settings.defender_vulnerabilidades:
            for row in self._paginas("/api/machines/SoftwareVulnerabilitiesByMachine", headers, {"pageSize": 50000}):
                o = maquinas.get(str(row.get("deviceId") or ""))
                cve = str(row.get("cveId") or "").upper()
                if o is not None and cve.startswith("CVE-") and cve not in o.cves:
                    o.cves.append(cve)
        return {"defender": list(maquinas.values())}
