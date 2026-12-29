"""UCMDB (Micro Focus / OpenText): os "relatórios" são TQLs guardados na UCMDB, lidos pela REST API.

É a mesma UCMDB e a mesma API que o Atalaia Cert já usa. Cada relatório em VF_UCMDB_RELATORIOS
(nome=TQL) vira uma lista no inventário ("ucmdb:<nome>"); o nome diz o tipo do que vem:

    certificados=Adamastor_Certificados_Ativos   CN, SANs, validade → nomes para scans
    servidores=Adamastor_Servidores              nome, FQDN, IPs, sistema operativo, software instalado
    firewalls=Adamastor_Firewalls                fabricante, modelo, versão do sistema (FortiOS, Gaia…)

Os atributos são reconhecidos pelo nome (name, primary_dns_name, discovered_os_name…), porque cada CMDB
tem os seus; os CIs ip_address e installed_software ligados no TQL juntam-se ao equipamento. A página mostra
os atributos encontrados em cada relatório, para se acertar o TQL.

Detalhe dos servidores marcados (hosts do Vigia com «Ler o software na CMDB»): depois dos relatórios, uma
consulta ad hoc de leitura (POST /topologyQuery, permissão de SDK) por lote de 25 servidores, pelo ucmdbId que
o relatório deu, traz o sistema operativo e o software instalado (installed_software) e em execução
(running_software: IIS, Tomcat, SQL Server, Oracle…) ligados a cada um. Só os marcados, para não pesar à UCMDB.
"""

from __future__ import annotations

import contextlib
import logging
import re
from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.inventario.conectores import TIMEOUT, Conector, ErroConector, erro_http, verify
from vulnflux.inventario.modelo import (
    Observacao,
    Software,
    fabricante,
    ips,
    nome_host,
    nomes_dns,
    nova,
    produto,
    tipo_por_nome,
)
from vulnflux.models import utcnow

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

# Detalhe dos servidores marcados (consulta ad hoc)
DETALHE_LOTE = 25
DETALHE_MAX = 500  # servidores marcados lidos por recolha
DETALHE_ESTADO = "inventario.ucmdb_detalhe"
IPS_LOTE = 500  # servidores por consulta aos IPs ligados (node -containment-> ip_address)
NO_LAYOUT = [
    "display_label",
    "discovered_os_name",
    "discovered_os_version",
    "os_family",
    "os_description",
    "extended_os_family",
    "host_osrelease",
    "kernel_version",
]
NO_LAYOUT_MIN = ["display_label", "discovered_os_name", "discovered_os_version", "os_family"]
SW_INSTALADO = (
    "installed_software",
    ["name", "dml_product_name", "version", "raw_version", "vendor", "discovered_vendor"],
)
SW_EXECUCAO = ("running_software", ["name", "discovered_product_name", "application_version", "version", "vendor"])


def rest_api(url: str) -> str:
    """A base da API REST da UCMDB: https://<ucmdb>:8443/rest-api. Aceita o VF_UCMDB_URL com ou sem
    /ucmdb-server (o endereço da consola) e com ou sem /rest-api."""
    u = (url or "").strip().rstrip("/")
    if not u:
        return ""
    if u.endswith("/rest-api"):
        return u
    if "/ucmdb-server" in u:
        u = u.split("/ucmdb-server", 1)[0]
    return u + "/rest-api"


def origem(url: str) -> str:
    """https://host:porta de um URL (para reconhecer os pedidos que vão para a UCMDB)."""
    from urllib.parse import urlsplit

    p = urlsplit(url or "")
    return f"{p.scheme}://{p.netloc}".lower() if p.scheme and p.netloc else ""


_SUFIXO = re.compile(r"\s*\([^()]*\)\s*$")


def nome_ci(props: dict[str, Any]) -> str:
    """O nome do CI. O display_label pode trazer um sufixo entre parênteses (ex.: o ambiente, «webserver01 (PR)»):
    sai, para o nome coincidir com o do servidor noutras fontes."""
    v = _attr(props, A_NOME)
    sem = _SUFIXO.sub("", v).strip()
    return sem if sem and sem != v and nome_host(sem)[0] else v


AMBIGUOS = "inventario.ucmdb_ambiguos"


def desambiguar(por_fonte: dict[str, list[Observacao]], store: Any) -> dict[str, list[str]]:
    """Vários CI com o mesmo nome em ambientes diferentes («webserver01 (PR)» e «webserver01 (DEV)»): sem isto,
    o nome sem o sufixo juntava-os num só servidor, com o software dos dois. Fica com o nome curto só o CI do
    ambiente do host registado; os outros voltam ao rótulo completo (não se juntam). Sem ambiente no host, nenhum
    fica com o nome curto e o caso é registado para se escolher (definir o ambiente do host)."""
    ambientes = {}
    for h in store.list_hosts():
        curto = h.name.lower().split(".")[0]
        ambientes[curto] = (h.environment or "").strip().lower()
    grupos: dict[str, list[Observacao]] = {}
    for obs in por_fonte.values():
        for o in obs:
            if o.tipo == "servidor" and o.nome:
                grupos.setdefault(o.nome.lower(), []).append(o)
    ambiguos: dict[str, list[str]] = {}
    for nome, g in grupos.items():
        if len({o.id_externo for o in g}) < 2 or len({(o.ambiente or "").lower() for o in g}) < 2:
            continue  # um só CI, ou todos do mesmo ambiente (esse caso o detalhe trata como ambíguo)
        env = ambientes.get(nome.split(".")[0], "")
        escolhidos = [
            o
            for o in g
            if env and (env == (o.ambiente or "").lower() or f"({env})" in o.extra.get("rotulo", "").lower())
        ]
        for o in g:
            if o not in escolhidos[:1]:
                o.nome = o.extra.get("rotulo") or f"{o.nome} ({o.ambiente})"
        if not escolhidos:
            ambiguos[nome] = sorted({o.extra.get("rotulo") or o.nome for o in g})
    store.set_state(AMBIGUOS, ambiguos)
    return ambiguos


def _attr_prefixo(props: dict[str, Any], prefixo: str) -> str:
    """O primeiro atributo preenchido cujo nome começa por `prefixo` (atributos próprios de cada CMDB)."""
    for k in sorted(props):
        v = props[k]
        if k.lower().startswith(prefixo) and v not in (None, "", [], {}):
            return str(v).strip()
    return ""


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
        ("POST", "/rest-api/topologyQuery", "SO e software dos servidores marcados no Vigia (leitura, lotes de 25)"),
    )

    def __init__(self, settings: Settings, session: requests.Session | None = None, store: Any = None) -> None:
        super().__init__(settings, session)
        self.store = store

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
        return rest_api(self.settings.ucmdb_url)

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
        return self._resultado(r.json() or {}, headers, f"TQL {tql}")

    def _resultado(self, data: dict[str, Any], headers: dict[str, str], what: str) -> dict[str, list[dict[str, Any]]]:
        """Resultado de uma consulta; os grandes vêm em blocos (lidos e depois libertados no servidor)."""
        tql = what
        if data.get("queryResultId"):
            qid, n = data["queryResultId"], int(data.get("numberOfChunks") or 0)
            cis: list[dict[str, Any]] = []
            rels: list[dict[str, Any]] = []
            for i in range(1, n + 1):
                p = self.http.get(
                    f"{self.base}/topology/result/{qid}/{i}", headers=headers, timeout=TIMEOUT, verify=self._verify()
                )
                if p.status_code != 200:
                    raise erro_http(p, f"{tql} (bloco {i})")
                part = p.json() or {}
                cis += part.get("cis") or []
                rels += part.get("relations") or []
            with contextlib.suppress(requests.RequestException):
                self.http.delete(
                    f"{self.base}/topology/result/{qid}", headers=headers, timeout=TIMEOUT, verify=self._verify()
                )
            return {"cis": cis, "relations": rels}
        if "cis" not in data:
            raise ErroConector(f"Resposta inesperada da UCMDB em {tql} (sem 'cis')")
        return {"cis": data.get("cis") or [], "relations": data.get("relations") or []}

    def adhoc(self, definicao: dict[str, Any], headers: dict[str, str]) -> tuple[int, dict[str, list[dict[str, Any]]]]:
        """Consulta ad hoc de leitura (POST /topologyQuery). Devolve (estado HTTP, resultado)."""
        try:
            r = self.http.post(
                f"{self.base}/topologyQuery?chunkSize=5000",
                json=definicao,
                headers=headers,
                timeout=TIMEOUT,
                verify=self._verify(),
            )
        except requests.RequestException as exc:
            raise ErroConector(f"UCMDB inacessível: {exc}") from exc
        if r.status_code != 200:
            return r.status_code, {}
        return 200, self._resultado(r.json() or {}, headers, "consulta ad hoc")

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
        if self.store is not None:
            desambiguar(out, self.store)
            self.detalhar(out, headers)
        return out

    # ------------------------------------------------------------------ detalhe dos servidores marcados
    def detalhar(self, por_fonte: dict[str, list[Observacao]], headers: dict[str, str]) -> dict[str, Any]:
        """SO e software dos hosts do Vigia marcados com «Ler o software na CMDB», acrescentados às observações
        dos relatórios (a reconciliação junta-os ao ativo e o radar cruza-os com os avisos)."""
        marcados = [h for h in self.store.list_hosts() if h.cmdb_software]
        estado: dict[str, Any] = {}
        if not marcados:
            self.store.set_state(DETALHE_ESTADO, estado)
            return estado
        por_fqdn: dict[str, list[Observacao]] = {}
        por_curto: dict[str, list[Observacao]] = {}
        for lista in por_fonte.values():
            for o in lista:
                if o.tipo not in ("servidor", "rede", "posto", "outro") or not o.extra.get("ucmdb_id"):
                    continue
                if o.fqdn:
                    por_fqdn.setdefault(o.fqdn, []).append(o)
                if o.nome:
                    por_curto.setdefault(o.nome, []).append(o)
        alvos: dict[str, list[Observacao]] = {}
        agora = utcnow().isoformat()
        por_ip: dict[str, list[Observacao]] = {}
        if any(_ip_do_host(h) for h in marcados):
            por_ip = self._ips_ligados(por_fonte, headers)
        for h in marcados:
            ip = _ip_do_host(h)
            if ip:
                cand = por_ip.get(ip) or []
            else:
                curto, fqdn = nome_host(h.name)
                cand = (por_fqdn.get(fqdn) if fqdn else None) or por_curto.get(curto or h.name.lower()) or []
            ids = sorted({str(o.extra["ucmdb_id"]) for o in cand})
            nomes_cmdb = sorted({o.fqdn or o.nome for o in cand if o.fqdn or o.nome})[:5]
            if not ids:
                estado[h.id] = {"nome": h.name, "estado": "nao_encontrado", "por_ip": bool(ip), "em": agora}
            elif len(ids) > 1:
                estado[h.id] = {
                    "nome": h.name,
                    "estado": "ambiguo",
                    "por_ip": bool(ip),
                    "ucmdb_ids": ids[:10],
                    "nomes_cmdb": nomes_cmdb,
                    "em": agora,
                }
            elif len(alvos) >= DETALHE_MAX and ids[0] not in alvos:
                estado[h.id] = {"nome": h.name, "estado": "acima_do_limite", "em": agora}
            else:
                alvos.setdefault(ids[0], []).extend(o for o in cand if str(o.extra["ucmdb_id"]) == ids[0])
                estado[h.id] = {
                    "nome": h.name,
                    "estado": "a_ler",
                    "ucmdb_id": ids[0],
                    "por_ip": bool(ip),
                    "nomes_cmdb": nomes_cmdb,
                    "em": agora,
                }
        ids = list(alvos)
        lidos: dict[str, dict[str, int]] = {}
        for i in range(0, len(ids), DETALHE_LOTE):
            lote = ids[i : i + DETALHE_LOTE]
            for sw_tipo, sw_layout in (SW_INSTALADO, SW_EXECUCAO):
                res = self._consulta_lote(lote, sw_tipo, sw_layout, headers)
                _juntar(res, set(lote), sw_tipo, alvos, lidos)
        for e in estado.values():
            if e["estado"] == "a_ler":
                n = lidos.get(e["ucmdb_id"]) or {}
                e.update(
                    estado="lido" if n.get("no") else "sem_resposta",
                    instalado=n.get("installed_software", 0),
                    em_execucao=n.get("running_software", 0),
                )
        self.store.set_state(DETALHE_ESTADO, estado)
        return estado

    def _ips_ligados(
        self, por_fonte: dict[str, list[Observacao]], headers: dict[str, str]
    ) -> dict[str, list[Observacao]]:
        """IP → servidores dos relatórios: os CIs ip_address ligados a cada servidor (node -containment->
        ip_address), lidos por lotes de ids. Os IPs encontrados passam também às observações (a reconciliação
        junta pelo IP um host do Vigia registado com o IP ao servidor da CMDB)."""
        por_id: dict[str, list[Observacao]] = {}
        for lista in por_fonte.values():
            for o in lista:
                if o.tipo in ("servidor", "rede", "posto", "outro") and o.extra.get("ucmdb_id"):
                    por_id.setdefault(str(o.extra["ucmdb_id"]), []).append(o)
        ids = list(por_id)
        out: dict[str, list[Observacao]] = {}
        for o_lista in por_id.values():  # os IPs que o relatório já trazia
            for o in o_lista:
                for a in o.ips:
                    out.setdefault(a, []).append(o)
        for i in range(0, len(ids), IPS_LOTE):
            lote = ids[i : i + IPS_LOTE]
            estado, res = self.adhoc(
                _definicao(lote, "ip_address", ["name", "display_label"], ["display_label"], "containment"), headers
            )
            if estado in (401, 403):
                raise ErroConector(
                    f"consulta ad hoc recusada (HTTP {estado}): a conta da UCMDB precisa da permissão de SDK"
                )
            if estado != 200:
                raise ErroConector(f"consulta ad hoc aos IPs dos servidores: HTTP {estado}")
            cis = {str(c.get("ucmdbId")): c for c in res.get("cis") or [] if c.get("ucmdbId")}
            for rel in res.get("relations") or []:
                a, b = str(rel.get("end1Id") or ""), str(rel.get("end2Id") or "")
                if a not in por_id or b not in cis:
                    continue
                for ip in ips(_attr(cis[b].get("properties") or {}, ("name", "display_label"))):
                    for o in por_id[a]:
                        if ip not in o.ips:
                            o.ips.append(ip)
                        if o not in out.setdefault(ip, []):
                            out[ip].append(o)
        return out

    def _consulta_lote(
        self, lote: list[str], sw_tipo: str, sw_layout: list[str], headers: dict[str, str]
    ) -> dict[str, list[dict[str, Any]]]:
        for no_layout in (NO_LAYOUT, NO_LAYOUT_MIN):  # um atributo que esta UCMDB não tem dá 400: tenta o mínimo
            estado, res = self.adhoc(_definicao(lote, sw_tipo, sw_layout, no_layout), headers)
            if estado == 200:
                return res
            if estado in (401, 403):
                raise ErroConector(
                    f"consulta ad hoc recusada (HTTP {estado}): a conta da UCMDB precisa da permissão de SDK"
                )
            if estado != 400:
                raise ErroConector(f"consulta ad hoc ao software: HTTP {estado}")
        raise ErroConector("consulta ad hoc ao software: HTTP 400 (definição recusada pela UCMDB)")


def _ip_do_host(h: Any) -> str:
    """O IP pelo qual o host foi registado (nome ou alvo), ou ''."""
    for v in (h.name, h.scan_target or ""):
        got = ips(v)
        if got and got[0] == v.strip():
            return got[0]
    return ""


def _definicao(
    ids: list[str], sw_tipo: str, sw_layout: list[str], no_layout: list[str], relacao: str = "composition"
) -> dict[str, Any]:
    """Nós pelos ids (e subtipos: unix, nt…) → composition (ou outra relação) → CIs do tipo pedido."""

    def no(qid: str, tipo: str, layout: list[str], ids_: list[str]) -> dict[str, Any]:
        return {
            "queryIdentifier": qid,
            "type": tipo,
            "visible": True,
            "includeSubtypes": True,
            "layout": layout,
            "attributeConditions": [],
            "linkConditions": [],
            "ids": ids_,
        }

    return {
        "nodes": [no("no", "node", no_layout, list(ids)), no("sw", sw_tipo, sw_layout, [])],
        "relations": [
            {
                "queryIdentifier": "c",
                "type": relacao,
                "from": "no",
                "to": "sw",
                "visible": True,
                "includeSubtypes": True,
                "layout": [],
                "attributeConditions": [],
                "linkConditions": [],
                "ids": [],
            }
        ],
    }


def _juntar(
    res: dict[str, list[dict[str, Any]]],
    lote: set[str],
    sw_tipo: str,
    alvos: dict[str, list[Observacao]],
    lidos: dict[str, dict[str, int]],
) -> None:
    """Acrescenta o software (e o SO, se o relatório não o trazia) às observações de cada servidor do lote."""
    cis = {str(c.get("ucmdbId")): c for c in res.get("cis") or [] if c.get("ucmdbId")}
    for cid, c in cis.items():
        if cid not in lote:
            continue
        lidos.setdefault(cid, {})["no"] = 1
        props = c.get("properties") or {}
        so, so_ver = _attr(props, A_SO), _attr(props, ("discovered_os_version", "os_version"))
        for o in alvos.get(cid, []):
            if so and not o.so:
                o.so, o.so_versao = so, so_ver
            for k, chave in (("os_description", "so_descricao"), ("kernel_version", "kernel")):
                if props.get(k):
                    o.extra[chave] = str(props[k])[:120]
    for rel in res.get("relations") or []:
        a, b = str(rel.get("end1Id") or ""), str(rel.get("end2Id") or "")
        if a not in lote or b not in cis:
            continue
        sp = cis[b].get("properties") or {}
        if sw_tipo == "installed_software":
            nome = _attr(sp, ("dml_product_name", "name"))
            versao = _attr(sp, ("version", "raw_version"))
        else:
            nome = _attr(sp, ("discovered_product_name", "name"))
            versao = _attr(sp, ("application_version", "version"))
        if not nome or nome.lower().startswith("gpg-pubkey"):  # chaves do RPM, não software
            continue
        sw = Software(
            fabricante(_attr(sp, ("discovered_vendor", "vendor"))),
            produto(nome),
            versao,
            nome=nome,
            tipo="instalado" if sw_tipo == "installed_software" else "execucao",
        )
        lidos.setdefault(a, {})[sw_tipo] = lidos.setdefault(a, {}).get(sw_tipo, 0) + 1
        for o in alvos.get(a, []):
            if sw.chave() not in {s.chave() for s in o.software}:
                o.software.append(sw)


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
                nome=nome_ci(props),
                fqdn=_attr(props, A_FQDN),
                ips=lista_ips,
                so=so,
                so_versao=so_ver,
                fabricante=fab_eq,
                modelo=modelo,
                software=software,
                dono=_attr(props, A_DONO),
                ambiente=_attr(props, A_AMB) or _attr_prefixo(props, "ambiente") or (rota[0] if rota else ""),
                criticidade=_attr(props, A_CRIT),
                estado=_attr(props, A_ESTADO),
                extra={**extra, "rotulo": _attr(props, A_NOME)},
            )
        )
    if campos is not None:
        campos[fonte] = sorted(vistos)[:200]
    return out
