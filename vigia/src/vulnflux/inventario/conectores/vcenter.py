"""VMware vCenter (REST /api, vSphere 7+): as máquinas virtuais e o que as VMware Tools dizem do convidado.

    POST /api/session                          token (conta só de leitura, no cofre)
    GET  /api/vcenter/vm                       VMs: nome, estado
    GET  /api/vcenter/vm/{vm}/guest/identity   nome DNS, IP e sistema operativo vistos pelas VMware Tools

Uma VM ligada sem VMware Tools devolve 503 na identidade: fica com o nome da VM e sem IP.
O próprio vCenter (versão) entra como equipamento, para os avisos do vCenter lhe chegarem.
"""

from __future__ import annotations

import contextlib
import re
from typing import Any

import requests

from vulnflux.inventario.conectores import TIMEOUT, Conector, ErroConector, erro_http, verify
from vulnflux.inventario.modelo import Observacao, Software, ips, nova


def _urls(valor: str) -> list[str]:
    return [u.strip().rstrip("/") for u in re.split(r"[\s,;]+", valor or "") if u.strip().startswith("https://")]


class VCenter(Conector):
    id = "vcenter"
    nome = "VMware vCenter"
    para = "Máquinas virtuais, com o nome, IP e sistema operativo vistos pelas VMware Tools"
    chamadas = (
        ("POST", "/api/session", "token (conta só de leitura, no cofre)"),
        ("GET", "/api/vcenter/vm", "lista de VMs e estado"),
        ("GET", "/api/vcenter/vm/{vm}/guest/identity", "nome DNS, IP e sistema operativo do convidado"),
        ("GET", "/api/appliance/system/version", "versão do próprio vCenter"),
    )

    def configurado(self) -> tuple[bool, str]:
        s = self.settings
        if not _urls(s.vcenter_urls):
            return False, "Defina VF_VCENTER_URLS (https://vcenter…, separados por vírgulas)."
        if not self.credenciais_no_n8n and not (
            s.vcenter_user.get_secret_value() and s.vcenter_password.get_secret_value()
        ):
            return False, "Faltam as credenciais no cofre (vigia/vcenter_user e vigia/vcenter_password)."
        return True, f"{len(_urls(s.vcenter_urls))} vCenter"

    def _get(self, url: str, headers: dict[str, str]) -> requests.Response:
        try:
            return self.http.get(
                url,
                headers=headers,
                timeout=TIMEOUT,
                verify=verify(self.settings.vcenter_verify_tls, self.settings.vcenter_ca_bundle),
            )
        except requests.RequestException as exc:
            raise ErroConector(f"vCenter inacessível: {exc}") from exc

    def _sessao(self, base: str, host: str) -> dict[str, str]:
        s = self.settings
        try:
            r = self.http.post(
                f"{base}/api/session",
                auth=(s.vcenter_user.get_secret_value(), s.vcenter_password.get_secret_value()),
                timeout=TIMEOUT,
                verify=verify(s.vcenter_verify_tls, s.vcenter_ca_bundle),
            )
        except requests.RequestException as exc:
            raise ErroConector(f"vCenter {host} inacessível: {exc}") from exc
        if r.status_code not in (200, 201):
            raise erro_http(r, f"Sessão no vCenter {host}")
        token = r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
        return {"vmware-api-session-id": str(token).strip('"')}

    def recolher(self) -> dict[str, list[Observacao]]:
        s = self.settings
        out: list[Observacao] = []
        for base in _urls(s.vcenter_urls):
            host = re.sub(r"^https://", "", base).split("/")[0]
            headers = {} if self.via_n8n else self._sessao(base, host)  # com o n8n, é ele quem abre a sessão
            try:
                ver = self._get(f"{base}/api/appliance/system/version", headers)
                if ver.status_code == 200:
                    v = ver.json() or {}
                    out.append(
                        nova(
                            "vcenter",
                            f"{host}:appliance",
                            "servidor",
                            nome=host,
                            fqdn=host,
                            so="VMware vCenter Server",
                            so_versao=str(v.get("version") or ""),
                            software=[
                                Software(
                                    "vmware", "vcenterserver", str(v.get("version") or ""), nome="VMware vCenter Server"
                                )
                            ],
                            extra={"build": v.get("build") or "", "vcenter": host},
                        )
                    )
                vms = self._get(f"{base}/api/vcenter/vm", headers)
                if vms.status_code != 200:
                    raise erro_http(vms, f"Lista de VMs do vCenter {host}")
                for vm in vms.json() or []:
                    out.append(self._vm(base, host, vm, headers))
            finally:
                with contextlib.suppress(requests.RequestException):
                    if not self.via_n8n:  # a sessão aberta pelo n8n fecha-se sozinha (expira)
                        self.http.delete(
                            f"{base}/api/session",
                            headers=headers,
                            timeout=TIMEOUT,
                            verify=verify(s.vcenter_verify_tls, s.vcenter_ca_bundle),
                        )
        return {"vcenter": out}

    def _vm(self, base: str, host: str, vm: dict[str, Any], headers: dict[str, str]) -> Observacao:
        vid = str(vm.get("vm") or "")
        estado = "ativo" if vm.get("power_state") == "POWERED_ON" else "desligado"
        ident: dict[str, Any] = {}
        if estado == "ativo" and vid:
            r = self._get(f"{base}/api/vcenter/vm/{vid}/guest/identity", headers)
            if r.status_code == 200:
                ident = r.json() or {}
        so = ""
        full = ident.get("full_name")
        if isinstance(full, dict):
            so = str(full.get("default_message") or "")
        so = so or str(ident.get("name") or "")
        return nova(
            "vcenter",
            f"{host}:{vid}",
            "servidor",
            nome=ident.get("host_name") or vm.get("name") or vid,
            fqdn=ident.get("host_name") or "",
            ips=ips(ident.get("ip_address")),
            so=so,
            estado=estado,
            extra={"vm": vm.get("name") or "", "vcenter": host, "tools": bool(ident)},
        )
