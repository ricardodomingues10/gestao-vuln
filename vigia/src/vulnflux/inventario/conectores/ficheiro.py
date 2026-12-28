"""Ficheiros: qualquer lista exportada (CSV ou JSON) entra no inventário, enquanto não há conector.

As colunas são reconhecidas pelo nome, em português e inglês, e pelas do RVTools (separador vInfo):
    nome / hostname / VM / Name           fqdn / DNS Name / dNSHostName
    ip / Primary IP Address / IPv4        so / OS / "OS according to the VMware Tools" / operatingSystem
    versão / OS Version                   fabricante / vendor     produto / software / product
    dono / owner                          ambiente / environment  tipo / type     estado / Powerstate

Uma linha com produto e versão é software do equipamento da mesma linha (várias linhas por equipamento
juntam-se). A fonte fica "ficheiro:<nome dado>" e substitui a importação anterior com o mesmo nome.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from vulnflux.inventario.modelo import Observacao, Software, fabricante, ips, nomes_dns, nova, produto, tipo_por_nome

MAX_BYTES = 30_000_000

COLUNAS: dict[str, tuple[str, ...]] = {
    "nome": ("nome", "hostname", "host", "name", "vm", "computername", "device name", "devicename", "ci name"),
    "fqdn": ("fqdn", "dns name", "dnsname", "dnshostname", "primary_dns_name", "computerdnsname"),
    "ip": ("ip", "ips", "primary ip address", "ip address", "ipaddress", "ipv4", "endereco ip", "endereço ip"),
    "so": (
        "so",
        "os",
        "os according to the vmware tools",
        "os according to the configuration file",
        "operatingsystem",
        "sistema operativo",
        "operating system",
        "osplatform",
    ),
    "so_versao": ("versao so", "versão so", "os version", "osversion", "operatingsystemversion"),
    "fabricante": ("fabricante", "vendor", "manufacturer", "softwarevendor", "publisher"),
    "modelo": ("modelo", "model"),
    "produto": ("produto", "software", "product", "softwarename", "aplicacao", "aplicação"),
    "versao": ("versao", "versão", "version", "softwareversion"),
    "dono": ("dono", "owner", "responsavel", "responsável", "managedby"),
    "ambiente": ("ambiente", "environment"),
    "criticidade": ("criticidade", "criticality", "business criticality"),
    "tipo": ("tipo", "type", "class", "classe"),
    "estado": ("estado", "status", "powerstate", "state"),
    "nomes": ("sans", "san", "nomes", "subject alternative names", "dns names", "aliases"),
    "id": ("id", "ucmdbid", "uuid", "vm uuid", "deviceid", "serial"),
}


def _chave(c: str) -> str:
    return re.sub(r"\s+", " ", c.strip().lower().replace("_", " "))


def mapear(cabecalho: list[str]) -> dict[str, str]:
    """coluna do ficheiro → campo do inventário."""
    out: dict[str, str] = {}
    norm = {_chave(c): c for c in cabecalho}
    for campo, nomes in COLUNAS.items():
        for n in nomes:
            if _chave(n) in norm and norm[_chave(n)] not in out:
                out[norm[_chave(n)]] = campo
                break
    return out


def linhas(conteudo: bytes, nome_ficheiro: str) -> list[dict[str, Any]]:
    if len(conteudo) > MAX_BYTES:
        raise ValueError(f"ficheiro demasiado grande (máximo {MAX_BYTES // 1_000_000} MB)")
    texto = conteudo.decode("utf-8-sig", errors="replace")
    if nome_ficheiro.lower().endswith(".json") or texto.lstrip().startswith(("[", "{")):
        data = json.loads(texto)
        if isinstance(data, dict):
            data = data.get("value") or data.get("items") or data.get("data") or [data]
        return [d for d in data if isinstance(d, dict)]
    amostra = texto[:4096]
    try:
        dialeto = csv.Sniffer().sniff(amostra, delimiters=",;\t|")
    except csv.Error:
        dialeto = csv.excel
    return list(csv.DictReader(io.StringIO(texto), dialect=dialeto))


def converter(
    nome_fonte: str, rows: list[dict[str, Any]], tipo_omissao: str = ""
) -> tuple[list[Observacao], dict[str, str]]:
    if not rows:
        return [], {}
    mapa = mapear(list(rows[0].keys()))
    if not ({"nome", "fqdn", "ip", "nomes"} & set(mapa.values())):
        raise ValueError("não encontrei uma coluna de nome, FQDN, IP ou SANs (ex.: nome, hostname, VM, DNS Name, ip).")
    fonte = f"ficheiro:{nome_fonte}"
    tipo_base = tipo_omissao or tipo_por_nome(nome_fonte, "servidor")
    juntos: dict[str, Observacao] = {}
    for i, row in enumerate(rows):
        v = {campo: str(row.get(col) or "").strip() for col, campo in mapa.items()}
        tipo = tipo_por_nome(v.get("tipo", ""), tipo_base) if v.get("tipo") else tipo_base
        chave = (v.get("id") or v.get("fqdn") or v.get("nome") or v.get("ip") or f"linha-{i + 1}").lower()
        o = juntos.get(chave)
        if o is None:
            estado = v.get("estado", "").lower()
            o = nova(
                fonte,
                chave,
                tipo,
                nome=v.get("nome") or v.get("fqdn") or "",
                fqdn=v.get("fqdn", ""),
                ips=ips(v.get("ip")),
                so=v.get("so", ""),
                so_versao=v.get("so_versao", ""),
                fabricante=v.get("fabricante", "") if not v.get("produto") else "",
                modelo=v.get("modelo", ""),
                nomes=nomes_dns(v.get("nomes", "")) + (nomes_dns(v.get("nome", "")) if tipo == "certificado" else []),
                dono=v.get("dono", ""),
                ambiente=v.get("ambiente", ""),
                criticidade=v.get("criticidade", ""),
                estado={"poweredon": "ativo", "poweredoff": "desligado"}.get(estado.replace(" ", ""), estado),
            )
            juntos[chave] = o
        if v.get("produto"):
            o.software.append(
                Software(fabricante(v.get("fabricante")), produto(v["produto"]), v.get("versao", ""), nome=v["produto"])
            )
        elif tipo == "rede" and (v.get("so") or v.get("modelo")):
            nome_sw = v.get("so") or v.get("modelo") or ""
            if not o.software:
                o.software.append(
                    Software(
                        fabricante(v.get("fabricante")),
                        produto(nome_sw),
                        v.get("so_versao") or v.get("versao", ""),
                        nome=nome_sw,
                    )
                )
    return list(juntos.values()), mapa
