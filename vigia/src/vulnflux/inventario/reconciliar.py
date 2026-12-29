"""Reconciliação: observações de várias fontes → ativos, lacunas e propostas de correção para a CMDB.

Junta-se o que é o mesmo equipamento:
  · pelo FQDN;
  · pelo nome curto, quando não há dois FQDN diferentes com esse nome (srv01.a.pt ≠ srv01.b.pt);
  · pelo IP, só quando uma das observações não tem nome (um IP partilhado por um balanceador ou NAT não
    junta duas máquinas com nome).
Certificados e aplicações ficam à parte (não são equipamentos).

Cada campo do ativo vem da fonte mais fiável para esse campo: o sistema operativo das fontes técnicas
(Defender, vCenter, AD, agente) antes da CMDB; o dono, o ambiente e a criticidade da CMDB antes das outras.

Lacunas (só calculadas quando a fonte de comparação tem dados, para não acusar o que não se pode ver):
  sem_edr        está na AD ou no vCenter, ativo, e o Defender não o conhece
  fora_cmdb      visto por uma fonte técnica, ativo, e não está em nenhum relatório da CMDB
  sem_sinal      está na CMDB e nenhuma fonte técnica o vê (há VF_INVENTARIO_SEM_SINAL_DIAS) → rever abate
  so_diferente   o sistema operativo na CMDB não é o que as fontes técnicas veem
  ip_diferente   nenhum dos IPs da CMDB é visto pelas fontes técnicas
  sem_dono       sem dono nem grupo de suporte na CMDB
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from vulnflux.inventario.modelo import Observacao

EQUIPAMENTOS = ("servidor", "posto", "rede", "outro")
TECNICAS = ("defender", "vcenter", "ad", "vigia")  # fontes que veem o equipamento a funcionar

LACUNAS = {
    "sem_edr": "Sem EDR: está na AD/vCenter e o Defender não o conhece",
    "fora_cmdb": "Fora da CMDB: visto a funcionar e não registado",
    "sem_sinal": "Na CMDB sem sinal técnico: rever se foi abatido",
    "so_diferente": "Sistema operativo desatualizado na CMDB",
    "ip_diferente": "IP na CMDB diferente do visto",
    "sem_dono": "Sem dono na CMDB",
}

# Precedência por campo (primeiro da lista ganha); "ucmdb" cobre todos os relatórios ucmdb:*
P_NOME = ("defender", "ad", "vcenter", "ucmdb", "vigia", "ficheiro")
P_SO = ("defender", "vcenter", "ad", "vigia", "ucmdb", "ficheiro")
P_NEGOCIO = ("ucmdb", "vigia", "ficheiro", "ad", "defender", "vcenter")

_SO_FAMILIA = re.compile(
    r"(windows|ubuntu|debian|red ?hat|rhel|centos|alma|rocky|suse|sles|oracle"
    r"|fortios|pan-os|gaia|esxi|vcenter|aix|solaris|macos)",
    re.I,
)
_SO_VERSAO = re.compile(r"\b(20\d\d|\d{1,2}(?:\.\d+)?)\b")


def familia(fonte: str) -> str:
    return fonte.split(":", 1)[0]


def _ordem(obs: list[Observacao], pref: tuple[str, ...]) -> list[Observacao]:
    def k(o: Observacao) -> int:
        f = familia(o.fonte)
        return pref.index(f) if f in pref else len(pref)

    return sorted(obs, key=k)


def _primeiro(obs: list[Observacao], pref: tuple[str, ...], campo: str) -> str:
    for o in _ordem(obs, pref):
        v = getattr(o, campo)
        if v:
            return v
    return ""


def assinatura_so(so: str, versao: str = "") -> str:
    """'Windows Server 2019 Datacenter' → 'windows-2019'; 'Ubuntu 22.04.3 LTS' → 'ubuntu-22'."""
    texto = f"{so} {versao}"
    m = _SO_FAMILIA.search(texto)
    if not m:
        return ""
    fam = m.group(1).lower().replace(" ", "")
    fam = {"redhat": "rhel", "sles": "suse"}.get(fam, fam)
    resto = texto[m.end() :] if m.end() < len(texto) else ""
    v = _SO_VERSAO.search(resto) or _SO_VERSAO.search(texto)
    ver = v.group(1).split(".")[0] if v else ""
    return f"{fam}-{ver}" if ver else fam


class _UF:
    def __init__(self, n: int) -> None:
        self.p = list(range(n))

    def find(self, a: int) -> int:
        while self.p[a] != a:
            self.p[a] = self.p[self.p[a]]
            a = self.p[a]
        return a

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[max(ra, rb)] = min(ra, rb)


def _agrupar(obs: list[Observacao]) -> list[list[Observacao]]:
    uf = _UF(len(obs))
    fqdns_por_curto: dict[str, set[str]] = defaultdict(set)
    for o in obs:
        if o.fqdn:
            fqdns_por_curto[o.nome].add(o.fqdn)
    primeiro: dict[str, int] = {}

    def ligar(chave: str, i: int) -> None:
        if chave in primeiro:
            uf.union(primeiro[chave], i)
        else:
            primeiro[chave] = i

    com_nome_por_ip: dict[str, int] = {}
    for i, o in enumerate(obs):
        if o.fqdn:
            ligar("f:" + o.fqdn, i)
        if o.nome and len(o.nome) >= 3 and o.nome not in ("localhost",) and len(fqdns_por_curto[o.nome]) <= 1:
            ligar("n:" + o.nome, i)
        if o.nome:
            for a in o.ips:
                com_nome_por_ip.setdefault(a, i)
    for i, o in enumerate(obs):
        if not o.nome and not o.fqdn:
            for a in o.ips:
                if a in com_nome_por_ip:
                    uf.union(com_nome_por_ip[a], i)
                    break
            else:
                for a in o.ips:
                    ligar("i:" + a, i)
    grupos: dict[int, list[Observacao]] = defaultdict(list)
    for i, o in enumerate(obs):
        grupos[uf.find(i)].append(o)
    return list(grupos.values())


def _id(grupo: list[Observacao]) -> str:
    chaves = sorted(
        {o.fqdn for o in grupo if o.fqdn}
        or {o.nome for o in grupo if o.nome}
        or {f"{o.fonte}:{o.id_externo}" for o in grupo}
    )
    return hashlib.sha1(chaves[0].encode(), usedforsecurity=False).hexdigest()[:16]


def _parse(ts: str) -> datetime | None:
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def construir_ativo(grupo: list[Observacao]) -> dict[str, Any]:
    tipos = {o.tipo for o in grupo}
    tipo = next((t for t in ("rede", "servidor", "posto", "aplicacao", "certificado", "outro") if t in tipos), "outro")
    software: dict[tuple[str, str, str], dict[str, Any]] = {}
    for o in grupo:
        for s in o.software:
            k = s.chave()
            e = software.setdefault(
                k,
                {
                    "fabricante": s.fabricante,
                    "produto": s.produto,
                    "versao": s.versao,
                    "nome": s.nome or s.produto,
                    "cpe": s.cpe,
                    "purl": s.purl,
                    "tipo": s.tipo,
                    "fontes": [],
                },
            )
            if s.tipo == "execucao":  # se alguma fonte o vê a correr, está a correr
                e["tipo"] = "execucao"
            elif not e.get("tipo"):
                e["tipo"] = s.tipo
            if familia(o.fonte) not in e["fontes"]:
                e["fontes"].append(familia(o.fonte))
            e["cpe"] = e["cpe"] or s.cpe
            e["purl"] = e["purl"] or s.purl
    cves: dict[str, list[str]] = {}
    for o in grupo:
        for c in o.cves:
            fontes = cves.setdefault(c, [])
            if familia(o.fonte) not in fontes:
                fontes.append(familia(o.fonte))
    ips: list[str] = []
    for o in _ordem(grupo, P_SO):
        ips += [a for a in o.ips if a not in ips]
    nomes: list[str] = []
    for o in grupo:
        nomes += [n for n in o.nomes if n not in nomes]
    so_obs = next((o for o in _ordem(grupo, P_SO) if o.so), None)
    host_id = next((o.extra.get("host_id") for o in grupo if o.extra.get("host_id")), "")
    vigia = next((o for o in grupo if o.fonte == "vigia"), None)
    tecnicas_ativas = [o for o in grupo if familia(o.fonte) in TECNICAS and o.estado in ("ativo", "")]
    vistos = [d for d in (_parse(o.visto_em) for o in grupo) if d]
    return {
        "id": _id(grupo),
        "tipo": tipo,
        "nome": _primeiro(grupo, P_NOME, "nome") or (ips[0] if ips else ""),  # só com IP: o IP
        "fqdn": _primeiro(grupo, P_NOME, "fqdn"),
        "ips": ips[:20],
        "so": so_obs.so if so_obs else "",
        "so_versao": so_obs.so_versao if so_obs else "",
        "fabricante": _primeiro(grupo, P_NEGOCIO, "fabricante"),
        "modelo": _primeiro(grupo, P_NEGOCIO, "modelo"),
        "dono": _primeiro(grupo, P_NEGOCIO, "dono"),
        "ambiente": _primeiro(grupo, P_NEGOCIO, "ambiente"),
        "criticidade": _primeiro(grupo, P_NEGOCIO, "criticidade"),
        "exposicao": (vigia.extra.get("exposicao") if vigia else "") or "",
        "estado": "ativo" if tecnicas_ativas else ("inativo" if any(o.estado for o in grupo) else ""),
        "visto_em": max(vistos).isoformat() if vistos else "",
        "nomes": nomes[:100],
        "software": sorted(software.values(), key=lambda s: (s["fabricante"], s["produto"]))[:3000],
        "cves": cves,
        "host_id": host_id,
        "fontes": {
            o.fonte: {
                "id": o.id_externo,
                "estado": o.estado,
                "visto_em": o.visto_em,
                "so": o.so,
                "so_versao": o.so_versao,
                "ips": o.ips[:10],
                "dono": o.dono,
                **(
                    {"ucmdb_id": o.extra["ucmdb_id"], "ucmdb_tipo": o.extra.get("ucmdb_tipo", "")}
                    if o.extra.get("ucmdb_id")
                    else {}
                ),
            }
            for o in grupo
        },
        "lacunas": [],
    }


def lacunas(
    ativo: dict[str, Any], grupo: list[Observacao], presentes: set[str], sem_sinal_dias: int, agora: datetime
) -> list[str]:
    if ativo["tipo"] not in EQUIPAMENTOS:
        return []
    fams = {familia(o.fonte) for o in grupo}
    tecn = [o for o in grupo if familia(o.fonte) in TECNICAS]
    tecn_ativas = [o for o in tecn if o.estado in ("ativo", "")]
    cmdb = [o for o in grupo if familia(o.fonte) == "ucmdb"]
    out: list[str] = []
    ve_ativo = any(o.estado == "ativo" for o in grupo if familia(o.fonte) in ("ad", "vcenter"))
    if "defender" in presentes and "defender" not in fams and ativo["tipo"] in ("servidor", "posto") and ve_ativo:
        out.append("sem_edr")
    if "ucmdb" in presentes and not cmdb and tecn_ativas and ativo["tipo"] in ("servidor", "rede"):
        out.append("fora_cmdb")
    # equipamentos de rede não aparecem no Defender, no vCenter nem na AD: a falta de sinal não diz nada
    if cmdb and presentes & {"defender", "vcenter", "ad"} and ativo["tipo"] in ("servidor", "posto"):
        limite = agora - timedelta(days=sem_sinal_dias)
        recentes = [o for o in tecn_ativas if not o.visto_em or (_parse(o.visto_em) or agora) >= limite]
        if not recentes:
            out.append("sem_sinal")
    if cmdb and tecn:
        so_cmdb = next((assinatura_so(o.so, o.so_versao) for o in cmdb if o.so), "")
        so_tec = next((assinatura_so(o.so, o.so_versao) for o in _ordem(tecn, P_SO) if o.so), "")
        if so_cmdb and so_tec:
            fc, _, vc = so_cmdb.partition("-")
            ft, _, vt = so_tec.partition("-")
            if fc != ft or (vc and vt and vc != vt):
                out.append("so_diferente")
        ips_cmdb = {a for o in cmdb for a in o.ips}
        ips_tec = {a for o in tecn for a in o.ips}
        if ips_cmdb and ips_tec and not ips_cmdb & ips_tec:
            out.append("ip_diferente")
    if cmdb and not any(o.dono for o in cmdb):
        out.append("sem_dono")
    return out


def propostas(ativo: dict[str, Any], grupo: list[Observacao]) -> list[dict[str, Any]]:
    """Correções para a CMDB que decorrem das lacunas (aprovadas e aplicadas na página Inventário)."""
    out = []
    cmdb = next((o for o in grupo if familia(o.fonte) == "ucmdb" and o.extra.get("ucmdb_id")), None)

    def pid(acao: str) -> str:
        return hashlib.sha1(f"{ativo['id']}:{acao}".encode(), usedforsecurity=False).hexdigest()[:12]

    if "fora_cmdb" in ativo["lacunas"]:
        out.append(
            {
                "id": pid("criar"),
                "acao": "criar",
                "ativo": ativo["id"],
                "nome": ativo["fqdn"] or ativo["nome"],
                "campos": {
                    "name": ativo["nome"],
                    "primary_dns_name": ativo["fqdn"],
                    "discovered_os_name": ativo["so"],
                    "discovered_os_version": ativo["so_versao"],
                    "ip": ", ".join(ativo["ips"][:3]),
                },
                "motivo": "Visto por "
                + ", ".join(sorted({familia(o.fonte) for o in grupo}))
                + " e não registado na CMDB",
            }
        )
    if cmdb and "so_diferente" in ativo["lacunas"]:
        out.append(
            {
                "id": pid("so"),
                "acao": "atualizar",
                "ativo": ativo["id"],
                "nome": ativo["fqdn"] or ativo["nome"],
                "ucmdb_id": cmdb.extra["ucmdb_id"],
                "ucmdb_tipo": cmdb.extra.get("ucmdb_tipo", ""),
                "campos": {
                    "discovered_os_name": [cmdb.so, ativo["so"]],
                    "discovered_os_version": [cmdb.so_versao, ativo["so_versao"]],
                },
                "motivo": f"A CMDB diz {cmdb.so or '—'} {cmdb.so_versao}; "
                f"as fontes técnicas veem {ativo['so']} {ativo['so_versao']}",
            }
        )
    if cmdb and "ip_diferente" in ativo["lacunas"]:
        out.append(
            {
                "id": pid("ip"),
                "acao": "manual",
                "ativo": ativo["id"],
                "nome": ativo["fqdn"] or ativo["nome"],
                "ucmdb_id": cmdb.extra["ucmdb_id"],
                "campos": {"ip": [", ".join(cmdb.ips), ", ".join(ativo["ips"][:3])]},
                "motivo": "Os IPs na CMDB são CIs ligados ao equipamento: corrigir na CMDB ou na descoberta",
            }
        )
    if cmdb and "sem_sinal" in ativo["lacunas"]:
        out.append(
            {
                "id": pid("abate"),
                "acao": "rever",
                "ativo": ativo["id"],
                "nome": ativo["fqdn"] or ativo["nome"],
                "ucmdb_id": cmdb.extra["ucmdb_id"],
                "campos": {},
                "motivo": "Nenhuma fonte técnica (Defender, vCenter, AD) o vê: confirmar se foi abatido",
            }
        )
    return out


def reconciliar(
    por_fonte: dict[str, list[Observacao]], sem_sinal_dias: int = 30, agora: datetime | None = None
) -> dict[str, Any]:
    agora = agora or datetime.now(UTC)
    presentes = {familia(f) for f, obs in por_fonte.items() if obs and any(o.tipo in EQUIPAMENTOS for o in obs)}
    todas = [o for obs in por_fonte.values() for o in obs]
    equip = [o for o in todas if o.tipo in EQUIPAMENTOS]
    outros = [o for o in todas if o.tipo not in EQUIPAMENTOS]
    ativos: list[dict[str, Any]] = []
    props: list[dict[str, Any]] = []
    for grupo in _agrupar(equip):
        a = construir_ativo(grupo)
        a["lacunas"] = lacunas(a, grupo, presentes, sem_sinal_dias, agora)
        ativos.append(a)
        props += propostas(a, grupo)
    # aplicações (hosts do Vigia que não são servidores) juntam-se pelo nome; certificados ficam um a um
    for grupo in _agrupar([o for o in outros if o.tipo != "certificado"]):
        ativos.append(construir_ativo(grupo))
    certificados = [o.to_dict() for o in outros if o.tipo == "certificado"]
    contagem: dict[str, int] = defaultdict(int)
    for a in ativos:
        for lac in a["lacunas"]:
            contagem[lac] += 1
    por_tipo: dict[str, int] = defaultdict(int)
    for a in ativos:
        por_tipo[a["tipo"]] += 1
    ativos.sort(key=lambda a: (-len(a["lacunas"]), a["tipo"], a["nome"]))
    return {
        "gerado_em": agora.isoformat(),
        "ativos": ativos,
        "certificados": certificados,
        "propostas": props,
        "resumo": {
            "ativos": len(ativos),
            "por_tipo": dict(por_tipo),
            "lacunas": dict(contagem),
            "fontes": {f: len(obs) for f, obs in por_fonte.items()},
            "software": sum(len(a["software"]) for a in ativos),
        },
    }
