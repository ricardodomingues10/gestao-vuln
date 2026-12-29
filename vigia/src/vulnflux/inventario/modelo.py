"""Observação: o que uma fonte diz sobre um equipamento, um certificado ou uma aplicação.

As fontes falam de maneiras diferentes ("SRV-APP01", "srv-app01.dominio.pt", "Microsoft Corporation",
"Windows Server 2019 Datacenter"). Aqui ficam as regras que as tornam comparáveis: nomes em minúsculas,
FQDN separado do nome curto, IPs validados, fabricantes com o nome comum.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Any

TIPOS = {
    "servidor": "Servidor",
    "posto": "Posto de trabalho",
    "rede": "Equipamento de rede (firewall, switch, balanceador)",
    "certificado": "Certificado",
    "aplicacao": "Aplicação / serviço",
    "dominio": "Domínio",
    "outro": "Outro",
}

# Nome do relatório (ou da fonte) → tipo do que vem lá
_TIPO_POR_NOME = (
    (re.compile(r"cert", re.I), "certificado"),
    (re.compile(r"firewall|fw|rede|network|switch|router|balanc|avi|f5|appliance", re.I), "rede"),
    (re.compile(r"posto|desktop|workstation|portat|laptop|endpoint", re.I), "posto"),
    (re.compile(r"servid|server|srv|linux|windows|unix|vm|maquin", re.I), "servidor"),
    (re.compile(r"aplica|app|servi[cç]o|api|site", re.I), "aplicacao"),
    (re.compile(r"domin", re.I), "dominio"),
)

# Fabricantes: nome que aparece nas fontes → nome comum (comparação de produtos e avisos)
_FABRICANTES = {
    "microsoft corporation": "microsoft",
    "microsoft corp": "microsoft",
    "fortinet inc": "fortinet",
    "fortinet, inc.": "fortinet",
    "vmware, inc.": "vmware",
    "vmware inc": "vmware",
    "vmware by broadcom": "vmware",
    "broadcom": "vmware",
    "the apache software foundation": "apache",
    "apache software foundation": "apache",
    "oracle corporation": "oracle",
    "cisco systems": "cisco",
    "cisco systems, inc.": "cisco",
    "palo alto networks": "paloaltonetworks",
    "palo alto networks, inc.": "paloaltonetworks",
    "check point software technologies": "checkpoint",
    "check point software technologies ltd.": "checkpoint",
    "check point": "checkpoint",
    "citrix systems": "citrix",
    "citrix systems, inc.": "citrix",
    "red hat, inc.": "redhat",
    "red hat": "redhat",
    "canonical ltd.": "canonical",
    "adobe inc.": "adobe",
    "adobe systems": "adobe",
    "google llc": "google",
    "mozilla corporation": "mozilla",
    "hewlett packard enterprise": "hpe",
    "hp inc.": "hp",
    "dell inc.": "dell",
    "ivanti, inc.": "ivanti",
    "sap se": "sap",
    "the wordpress foundation": "wordpress",
}

_SUFIXOS = re.compile(r"[,.]?\s+(inc|ltd|llc|corp|corporation|co|gmbh|s\.?a|se|plc|limited)\.?$", re.I)
_NAO_ALFA = re.compile(r"[^a-z0-9]+")
_HOST_OK = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?)*$")


def tipo_por_nome(nome: str, omissao: str = "outro") -> str:
    for rx, tipo in _TIPO_POR_NOME:
        if rx.search(nome or ""):
            return tipo
    return omissao


def fabricante(valor: str | None) -> str:
    """Nome comum do fabricante: 'Microsoft Corporation' → 'microsoft'."""
    v = (valor or "").strip().lower()
    if not v:
        return ""
    if v in _FABRICANTES:
        return _FABRICANTES[v]
    v = _SUFIXOS.sub("", v).strip(" ,.")
    v = _FABRICANTES.get(v, v)
    return _NAO_ALFA.sub("", v)


def produto(valor: str | None) -> str:
    """Nome de produto comparável: 'FortiOS' → 'fortios'; 'Microsoft Exchange Server' → 'microsoftexchangeserver'."""
    return _NAO_ALFA.sub("", (valor or "").lower())


def nome_host(valor: str | None) -> tuple[str, str]:
    """'SRV-APP01.Dominio.PT.' → ('srv-app01', 'srv-app01.dominio.pt'). Um IP não é um nome."""
    v = (valor or "").strip().lower().rstrip(".")
    v = re.sub(r"^[a-z]+://", "", v).split("/")[0].split(":")[0] if "://" in v else v
    if "\\" in v:  # DOMINIO\MAQUINA
        v = v.split("\\")[-1]
    if not v or ip(v) or not _HOST_OK.match(v):
        return "", ""
    curto = v.split(".")[0]
    return curto, (v if "." in v else "")


def ip(valor: str | None) -> str:
    v = (valor or "").strip()
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        return ""


def ips(valores: Any) -> list[str]:
    if valores is None:
        return []
    if isinstance(valores, str):
        valores = re.split(r"[\s,;|]+", valores)
    out: list[str] = []
    for v in valores:
        a = ip(str(v))
        if a and a not in out and not a.startswith(("127.", "169.254.")) and a not in ("::1", "0.0.0.0"):  # noqa: S104 - filtro, não é um bind
            out.append(a)
    return out


def nomes_dns(valores: Any) -> list[str]:
    """SANs e afins: 'DNS:a.pt, DNS:*.b.pt' → ['a.pt', '*.b.pt'] (minúsculas, sem duplicados)."""
    if valores is None:
        return []
    if isinstance(valores, str):
        valores = re.split(r"[\s,;|]+", valores)
    out: list[str] = []
    for v in valores:
        s = str(v).strip().lower().rstrip(".")
        s = re.sub(r"^(dns|san|cn)[:=]", "", s)
        if not s or "@" in s:
            continue
        base = s[2:] if s.startswith("*.") else s
        if (ip(base) or _HOST_OK.match(base)) and "." in base and s not in out:
            out.append(s)
    return out


def versao_texto(valor: Any) -> str:
    return str(valor or "").strip()[:80]


@dataclass
class Software:
    fabricante: str
    produto: str
    versao: str = ""
    cpe: str = ""
    purl: str = ""
    nome: str = ""  # como a fonte o escreve (para mostrar)
    tipo: str = ""  # "execucao" (a correr: IIS, SQL Server…), "instalado" (pacote/programa) ou "" (não se sabe)

    def chave(self) -> tuple[str, str, str]:
        return (self.fabricante, self.produto, self.versao)


@dataclass
class Observacao:
    """Um registo de uma fonte. `fonte` é estável ("ucmdb:servidores", "defender", "ad"…)."""

    fonte: str
    id_externo: str
    tipo: str
    nome: str = ""  # nome curto (hostname) ou nome do certificado/aplicação
    fqdn: str = ""
    ips: list[str] = field(default_factory=list)
    so: str = ""  # sistema operativo como a fonte o escreve
    so_versao: str = ""
    fabricante: str = ""  # do equipamento (rede, hardware)
    modelo: str = ""
    software: list[Software] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)  # vulnerabilidades já confirmadas pela fonte (ex.: Defender)
    nomes: list[str] = field(default_factory=list)  # SANs, aliases, domínios
    dono: str = ""
    ambiente: str = ""
    criticidade: str = ""
    estado: str = ""  # ativo | inativo | desligado (como a fonte vê)
    visto_em: str = ""  # quando a fonte o viu pela última vez (ISO)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # compacto: [fabricante, produto, versão, cpe, purl, nome(, tipo)] (o tipo só quando se sabe)
        d["software"] = [
            [s.fabricante, s.produto, s.versao, s.cpe, s.purl, s.nome] + ([s.tipo] if s.tipo else [])
            for s in self.software
        ]
        return {k: v for k, v in d.items() if v not in ("", [], {}, None) or k in ("fonte", "id_externo", "tipo")}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Observacao:
        sw = [Software(*(list(s) + [""] * 7)[:7]) for s in d.get("software") or []]
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__ and k != "software"}
        return cls(**known, software=sw)


def nova(fonte: str, id_externo: Any, tipo: str, *, nome: Any = "", **campos: Any) -> Observacao:
    """Observação com os nomes já normalizados (nome curto + FQDN a partir de qualquer forma do nome)."""
    curto, fqdn = nome_host(str(nome or ""))
    fq = campos.pop("fqdn", "") or ""
    c2, f2 = nome_host(str(fq))
    if tipo in ("certificado", "aplicacao", "dominio"):
        nome_final = str(nome or "").strip()[:200]
    else:
        nome_final = curto or c2 or str(nome or "").strip().lower()[:120]
    return Observacao(
        fonte=fonte,
        id_externo=str(id_externo or nome_final)[:200],
        tipo=tipo,
        nome=nome_final,
        fqdn=f2 or fqdn,
        **campos,
    )
