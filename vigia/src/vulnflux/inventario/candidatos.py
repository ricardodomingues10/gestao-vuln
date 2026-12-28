"""Nomes dos certificados ativos → alvos para o WPScan e o Greenbone.

Um certificado ativo diz que há um serviço HTTPS com aquele nome. Para cada nome (CN e SANs):
  já no Vigia      já há um host com esse nome ou com esse endereço
  fora do perímetro  o domínio não está registado no Perímetro: aceitar o domínio primeiro
  curinga          *.dominio.pt não se analisa: só os nomes concretos
  candidato        pode ser acrescentado aos hosts; a deteção WordPress decide se o WPScan corre

Nada é acrescentado sozinho: a página mostra os candidatos e alguém escolhe.
"""

from __future__ import annotations

from typing import Any

from vulnflux import perimetro
from vulnflux.hosts import normalize_name
from vulnflux.store import JsonStore


def calcular(store: JsonStore, certificados: list[dict[str, Any]]) -> list[dict[str, Any]]:
    per = perimetro.load(store)
    conhecidos: set[str] = set()
    for h in store.list_hosts():
        conhecidos.add(h.name.lower())
        if h.url:
            conhecidos.add(h.url.split("://")[-1].split("/")[0].split(":")[0].lower())
        if h.scan_target:
            conhecidos.add(h.scan_target.lower())
    por_nome: dict[str, dict[str, Any]] = {}
    for c in certificados:
        for n in c.get("nomes") or []:
            e = por_nome.setdefault(n, {"nome": n, "certificados": [], "fontes": set(), "validade": ""})
            e["certificados"].append(c.get("nome") or c.get("id_externo"))
            e["fontes"].add(c.get("fonte", ""))
            e["validade"] = max(e["validade"], str((c.get("extra") or {}).get("validade") or ""))
    out = []
    for n, e in sorted(por_nome.items()):
        if n.startswith("*."):
            estado = "curinga"
        elif n in conhecidos:
            estado = "no_vigia"
        elif not perimetro.domain_of(per, n) and not perimetro.is_internal(n.split(":")[0]) and "." in n:
            estado = "fora_perimetro"
        else:
            try:
                normalize_name(n)
                estado = "candidato"
            except ValueError:
                estado = "invalido"
        out.append({**e, "fontes": sorted(e["fontes"]), "certificados": e["certificados"][:5], "estado": estado})
    return out


def servidores(store: JsonStore, ativos: list[dict[str, Any]], dominio: str = "") -> list[dict[str, Any]]:
    """Servidores da CMDB → alvos do Greenbone (e do WPScan, se a deteção disser WordPress).

    Entra cada ativo do tipo servidor visto num relatório da UCMDB. O nome do host é o FQDN (ou o nome) e o alvo
    do Greenbone o primeiro IP, quando há. Um nome curto (sem domínio) leva o `dominio` (VF_INVENTARIO_DOMINIO)
    ou, sem ele, fica o IP como nome. Um servidor já no Vigia (pelo nome, pelo FQDN ou por um dos IPs) fica
    marcado. Não passa pelo perímetro: a CMDB é a fonte dos servidores da casa, internos incluídos."""
    conhecidos: set[str] = set()
    for h in store.list_hosts():
        conhecidos.add(h.name.lower())
        if h.scan_target:
            conhecidos.add(h.scan_target.lower())
    out = []
    for a in ativos or []:
        if a.get("tipo") != "servidor" or not any(f.startswith("ucmdb") for f in a.get("fontes") or {}):
            continue
        nome = (a.get("fqdn") or a.get("nome") or "").strip().lower()
        ip = next((i for i in a.get("ips") or [] if i), "")
        if nome and "." not in nome:
            nome = f"{nome}.{dominio.strip('.').lower()}" if dominio.strip(".") else (ip or nome)
        if not nome and ip:
            nome = ip
        chaves = {nome, (a.get("nome") or "").lower(), *[i.lower() for i in a.get("ips") or []]} - {""}
        if a.get("host_id") or chaves & conhecidos:
            estado = "no_vigia"
        else:
            try:
                normalize_name(nome)
                estado = "candidato"
            except ValueError:
                estado = "invalido"
        out.append(
            {
                "nome": nome,
                "ativo": a.get("id"),
                "ip": ip,
                "so": " ".join(x for x in (a.get("so"), a.get("so_versao")) if x),
                "ambiente": a.get("ambiente") or "",
                "criticidade": a.get("criticidade") or "",
                "dono": a.get("dono") or "",
                "estado": estado,
            }
        )
    return sorted(out, key=lambda c: (c["estado"] != "candidato", c["nome"]))


ESTADOS = {
    "candidato": "Pode entrar nos scans",
    "no_vigia": "Já no Vigia",
    "fora_perimetro": "Fora do perímetro",
    "curinga": "Curinga (*.)",
    "invalido": "Nome inválido",
}
