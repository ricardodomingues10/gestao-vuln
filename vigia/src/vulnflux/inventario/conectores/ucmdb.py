"""UCMDB (Micro Focus / OpenText): os "relatórios" são TQLs guardados na UCMDB, lidos pela REST API.

É a mesma UCMDB e a mesma API que o Atalaia Cert já usa. Cada relatório em VF_UCMDB_RELATORIOS
(nome=TQL) vira uma lista no inventário ("ucmdb:<nome>"); o nome diz o tipo do que vem:

    certificados=Adamastor_Certificados_Ativos   CN, SANs, validade → nomes para scans
    servidores=Adamastor_Servidores              nome, FQDN, IPs, sistema operativo, software instalado
    firewalls=Adamastor_Firewalls                fabricante, modelo, versão do sistema (FortiOS, Gaia…)

Os atributos são reconhecidos pelo nome (name, primary_dns_name, discovered_os_name…), porque cada CMDB
tem os seus; os CIs ip_address e installed_software ligados no TQL juntam-se ao equipamento. A página mostra
os atributos encontrados em cada relatório, para se acertar o TQL.
"""

from __future__ import annotations

import contextlib
import logging
import re
from typing import Any

import requests

from vulnflux.inventario.conectores import TIMEOUT, Conector, ErroConector, erro_http, verify
from vulnflux.inventario.modelo import Observacao, Software, fabricante, ips, nomes_dns, nova, produto, tipo_por_nome

log = logging.getLogger(__name__)

AUX_IP = {"ip_address", "ipaddress"}
AUX_SW = {"installed_software", "installedsoftware", "running_software", "software"}
AUX_IGNORAR = {
    "interface",
    "layer2_connection",
    "ip_subnet",
    "network",
    "physicalport",
    "cpu",
    "file_system",
    "disk_device",
}

# Tipos de CI que são equipamentos. Numa vista organizada em pastas ("Servidores por Ambiente", agrupada pelo
# rótulo de apresentação), as pastas também são CIs; um CI que não é equipamento e agrupa outros é uma pasta:
# não entra como ativo, e o caminho de pastas acima de cada servidor dá-lhe o ambiente (a pasta de topo).
EQUIPAMENTO = re.compile(
    r"^(nt|unix|node|host_node|computer|server|vmware_esx_server|hypervisor|virtual|mainframe|zos|lpar|"
    r"firewall|router|switch|net_device|load_balancer|lb|netdevice|chassis|storage|appliance)|"
    r"(server|node|host|computer|device|firewall|router|switch)$",
    re.I,
)

# Atributos candidatos, por ordem de preferência (o primeiro preenchido ganha)
A_NOME = ("name", "display_label", "host_name", "hostname", "common_name", "label")
A_FQDN = ("primary_dns_name", "host_dnsname", "dns_name", "fqdn", "host_name_fqdn")
A_IP = ("primary_ip_address", "ip_address", "host_ip", "ip_address_value", "management_ip")
A_SO = ("discovered_os_name", "os_name", "host_os", "operating_system", "os_description", "os_family")
A_SO_VER = ("discovered_os_version", "os_version", "host_osversion", "os_release", "version", "firmware_version")
A_FAB = ("discovered_vendor", "vendor", "manufacturer", "host_vendor", "hardware_vendor")
A_MODELO = ("discovered_model", "model", "host_model", "node_model")
A_DONO = ("owner", "responsavel", "responsible", "support_group", "managed_by", "business_owner", "it_owner")
A_AMB = ("environment", "ambiente", "lifecycle_status", "deployment_environment")
A_CRIT = ("business_criticality", "criticality", "criticidade", "importance")
A_ESTADO = ("state", "status", "estado", "operational_status", "ci_status")
A_CN = ("common_name", "name", "display_label", "subject")
A_SANS = re.compile(r"alt|san|dns_names|subject_alternative", re.I)
A_VALIDADE = ("valid_to", "expiration_date", "not_after", "validto", "end_date")
A_EMISSOR = ("issuer_name", "issuer", "certificate_issuer")
A_SW_NOME = ("name", "display_label", "product_name", "discovered_product_name")
A_SW_VER = ("version", "software_version", "discovered_version", "release")
A_SW_FAB = ("vendor", "discovered_vendor", "software_vendor", "publisher")


def _attr(props: dict[str, Any], nomes: tuple[str, ...]) -> str:
    lower = {k.lower(): v for k, v in props.items()}
    for n in nomes:
        v = lower.get(n)
        if v not in (None, "", [], {}):
            return str(v[0] if isinstance(v, list) and len(v) == 1 else v).strip()
    return ""


def relatorios(valor: str) -> list[tuple[str, str]]:
    """'certificados=TQL_A; servidores=TQL_B' → [('certificados', 'TQL_A'), …]"""
    out = []
    for parte in re.split(r"[;\n]+", valor or ""):
        nome, sep, tql = parte.partition("=")
        nome, tql = nome.strip(), tql.strip()
        if sep and nome and tql and re.match(r"^[A-Za-z0-9 _.-]{1,60}$", nome):
            out.append((re.sub(r"[^a-z0-9_-]", "-", nome.lower()), tql))
    return out


class Ucmdb(Conector):
    id = "ucmdb"
    nome = "UCMDB (CMDB)"
    para = "Ler os relatórios (TQL) da CMDB: certificados ativos, servidores, firewalls…"
    chamadas = (
        ("POST", "/rest-api/authenticate", "obter o token (conta só de leitura, no cofre)"),
        ("POST", "/rest-api/topology", "correr cada TQL dos relatórios"),
        ("GET", "/rest-api/topology/result/{id}/{bloco}", "ler os blocos de um resultado grande"),
        ("DELETE", "/rest-api/topology/result/{id}", "libertar o resultado no servidor"),
    )

    def configurado(self) -> tuple[bool, str]:
        s = self.settings
        if not s.ucmdb_url or not relatorios(s.ucmdb_relatorios):
            return False, "Defina VF_UCMDB_URL e VF_UCMDB_RELATORIOS (nome=TQL; …)."
        if not self.credenciais_no_n8n and not (
            s.ucmdb_user.get_secret_value() and s.ucmdb_password.get_secret_value()
        ):
            return False, "Faltam as credenciais no cofre (vigia/ucmdb_user e vigia/ucmdb_password)."
        nomes = ", ".join(n for n, _ in relatorios(s.ucmdb_relatorios))
        return True, f"relatórios: {nomes}" + (" · escrita ligada" if s.ucmdb_escrita else " · só leitura")

    # ------------------------------------------------------------------ sessão
    @property
    def base(self) -> str:
        return self.settings.ucmdb_url.rstrip("/") + "/rest-api"

    def _verify(self) -> bool | str:
        return verify(self.settings.ucmdb_verify_tls, self.settings.ucmdb_ca_bundle)

    def autenticar(self) -> dict[str, str]:
        if self.via_n8n:
            return {}  # o n8n entra na UCMDB e acrescenta o token
        s = self.settings
        try:
            r = self.http.post(
                f"{self.base}/authenticate",
                json={
                    "username": s.ucmdb_user.get_secret_value(),
                    "password": s.ucmdb_password.get_secret_value(),
                    "clientContext": s.ucmdb_client_context,
                },
                timeout=TIMEOUT,
                verify=self._verify(),
            )
        except requests.RequestException as exc:
            raise ErroConector(f"UCMDB inacessível: {exc}") from exc
        if r.status_code != 200:
            raise erro_http(r, "Autenticação na UCMDB")
        token = (r.json() or {}).get("token")
        if not token:
            raise ErroConector("A UCMDB não devolveu token")
        return {"Authorization": f"Bearer {token}"}

    def topologia(self, tql: str, headers: dict[str, str]) -> dict[str, list[dict[str, Any]]]:
        try:
            r = self.http.post(
                f"{self.base}/topology",
                data=tql.encode("utf-8"),
                headers={**headers, "Content-Type": "application/json"},
                timeout=TIMEOUT,
                verify=self._verify(),
            )
        except requests.RequestException as exc:
            raise ErroConector(f"UCMDB inacessível: {exc}") from exc
        if r.status_code != 200:
            raise erro_http(r, f"TQL {tql}")
        data = r.json() or {}
        if data.get("queryResultId"):
            qid, n = data["queryResultId"], int(data.get("numberOfChunks") or 0)
            cis: list[dict[str, Any]] = []
            rels: list[dict[str, Any]] = []
            for i in range(1, n + 1):
                p = self.http.get(
                    f"{self.base}/topology/result/{qid}/{i}", headers=headers, timeout=TIMEOUT, verify=self._verify()
                )
                if p.status_code != 200:
                    raise erro_http(p, f"TQL {tql} (bloco {i})")
                part = p.json() or {}
                cis += part.get("cis") or []
                rels += part.get("relations") or []
            with contextlib.suppress(requests.RequestException):
                self.http.delete(
                    f"{self.base}/topology/result/{qid}", headers=headers, timeout=TIMEOUT, verify=self._verify()
                )
            return {"cis": cis, "relations": rels}
        if "cis" not in data:
            raise ErroConector(f"Resposta inesperada da UCMDB no TQL {tql} (sem 'cis')")
        return {"cis": data.get("cis") or [], "relations": data.get("relations") or []}

    # ------------------------------------------------------------------ recolha
    def recolher(self) -> dict[str, list[Observacao]]:
        headers = self.autenticar()
        out: dict[str, list[Observacao]] = {}
        self.campos: dict[str, list[str]] = {}
        for nome, tql in relatorios(self.settings.ucmdb_relatorios):
            res = self.topologia(tql, headers)
            obs = converter(nome, res, self.campos)
            if len(obs) < self.settings.ucmdb_min_registos:
                raise ErroConector(
                    f"O relatório {nome} (TQL {tql}) devolveu {len(obs)} registos, abaixo do mínimo "
                    f"{self.settings.ucmdb_min_registos}: nada foi substituído."
                )
            out[f"ucmdb:{nome}"] = obs
        return out


def converter(
    nome: str, res: dict[str, list[dict[str, Any]]], campos: dict[str, list[str]] | None = None
) -> list[Observacao]:
    """Resultado de um TQL → observações. Os CIs auxiliares (IPs, software) juntam-se ao CI principal."""
    tipo = tipo_por_nome(nome, "servidor")
    fonte = f"ucmdb:{nome}"
    cis = {str(c.get("ucmdbId")): c for c in res.get("cis") or [] if c.get("ucmdbId")}
    vizinhos: dict[str, list[str]] = {}
    for rel in res.get("relations") or []:
        a, b = str(rel.get("end1Id") or ""), str(rel.get("end2Id") or "")
        if a in cis and b in cis:
            vizinhos.setdefault(a, []).append(b)
            vizinhos.setdefault(b, []).append(a)

    def t(c: dict[str, Any]) -> str:
        return str(c.get("type") or "").lower()

    principais = [c for c in cis.values() if t(c) not in AUX_IP | AUX_SW | AUX_IGNORAR]
    pastas: dict[str, str] = {}
    pais: dict[str, list[str]] = {}
    if tipo != "certificado":
        ids_principais = {str(c["ucmdbId"]) for c in principais}
        for c in principais:
            cid = str(c["ucmdbId"])
            agrupa = any(v in ids_principais for v in vizinhos.get(cid, []))
            if agrupa and not EQUIPAMENTO.search(t(c)):
                pastas[cid] = _attr(c.get("properties") or {}, ("display_label", "name", "label")) or cid
        for rel in res.get("relations") or []:
            a, b = str(rel.get("end1Id") or ""), str(rel.get("end2Id") or "")
            if a in pastas and b in ids_principais:  # end1 contém end2
                pais.setdefault(b, []).append(a)
        for cid in ids_principais - set(pastas):  # relação no sentido inverso: a pasta é o end2
            if cid not in pais:
                pais[cid] = [v for v in vizinhos.get(cid, []) if v in pastas]
        principais = [c for c in principais if str(c["ucmdbId"]) not in pastas]

    def caminho(cid: str) -> list[str]:
        """Pastas do topo até ao CI (DEV / Aplicações / …), pelo primeiro pai de cada nível."""
        out_: list[str] = []
        atual = cid
        vistos_: set[str] = {cid}
        while pais.get(atual):
            pai = next((p for p in pais[atual] if p not in vistos_), "")
            if not pai:
                break
            vistos_.add(pai)
            out_.insert(0, pastas[pai])
            atual = pai
        return out_

    vistos: set[str] = set()
    out: list[Observacao] = []
    for c in principais:
        props = c.get("properties") or {}
        for k in props:
            vistos.add(k)
        cid = str(c["ucmdbId"])
        rel = [cis[v] for v in vizinhos.get(cid, [])]
        extra = {"ucmdb_id": cid, "ucmdb_tipo": c.get("type") or "", "global_id": c.get("globalId") or ""}
        if tipo == "certificado":
            cn = _attr(props, A_CN)
            sans = []
            for k, v in props.items():
                if A_SANS.search(k):
                    sans += nomes_dns(v if not isinstance(v, list) else ",".join(map(str, v)))
            nomes = nomes_dns([cn, *sans])
            out.append(
                nova(
                    fonte,
                    cid,
                    "certificado",
                    nome=cn or (nomes[0] if nomes else cid),
                    nomes=nomes,
                    dono=_attr(props, A_DONO),
                    ambiente=_attr(props, A_AMB),
                    estado=_attr(props, A_ESTADO),
                    extra={**extra, "validade": _attr(props, A_VALIDADE), "emissor": _attr(props, A_EMISSOR)},
                )
            )
            continue
        lista_ips = ips(_attr(props, A_IP))
        software: list[Software] = []
        for v in rel:
            vp = v.get("properties") or {}
            if t(v) in AUX_IP:
                lista_ips += [
                    i for i in ips(_attr(vp, ("name", "ip_address_value", "display_label"))) if i not in lista_ips
                ]
            elif t(v) in AUX_SW:
                nome_sw = _attr(vp, A_SW_NOME)
                if nome_sw:
                    fab = _attr(vp, A_SW_FAB)
                    software.append(Software(fabricante(fab), produto(nome_sw), _attr(vp, A_SW_VER), nome=nome_sw))
        rota = caminho(cid)
        if rota:
            extra["pastas"] = " / ".join(rota)
        fab_eq, modelo = _attr(props, A_FAB), _attr(props, A_MODELO)
        so, so_ver = _attr(props, A_SO), _attr(props, A_SO_VER)
        tipo_ci = tipo
        if tipo == "servidor" and re.search(r"firewall|router|switch|net_device|load_balancer", t(c)):
            tipo_ci = "rede"
        if tipo_ci == "rede" and (so or fab_eq):
            # o sistema do equipamento é o produto a comparar com os avisos (FortiOS 7.2.5, PAN-OS 10.2…)
            software.append(Software(fabricante(fab_eq), produto(so or modelo), so_ver, nome=so or modelo))
        out.append(
            nova(
                fonte,
                cid,
                tipo_ci,
                nome=_attr(props, A_NOME),
                fqdn=_attr(props, A_FQDN),
                ips=lista_ips,
                so=so,
                so_versao=so_ver,
                fabricante=fab_eq,
                modelo=modelo,
                software=software,
                dono=_attr(props, A_DONO),
                ambiente=_attr(props, A_AMB) or (rota[0] if rota else ""),
                criticidade=_attr(props, A_CRIT),
                estado=_attr(props, A_ESTADO),
                extra=extra,
            )
        )
    if campos is not None:
        campos[fonte] = sorted(vistos)[:200]
    return out
