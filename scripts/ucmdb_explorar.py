#!/usr/bin/env python3
"""Explora a UCMDB pela REST API e mostra o que lá existe para o Vigia: tipos de CI, atributos preenchidos,
relações, sistemas operativos e software. Só lê; não mostra nomes de servidores nem IPs.

    python3 scripts/ucmdb_explorar.py                         # os relatórios do VF_UCMDB_RELATORIOS (.env)
    python3 scripts/ucmdb_explorar.py "Servidores Linux Ativos" WindowsServers
    python3 scripts/ucmdb_explorar.py --sonda                  # + consultas ad hoc: servidores e software ligado

Lê do .env: VF_UCMDB_URL, UCMDB_USER, UCMDB_PASSWORD (pede-a se estiver vazia), VF_UCMDB_VERIFY_TLS,
VF_UCMDB_CLIENT_CONTEXT. Só usa a biblioteca padrão do Python 3.
"""

from __future__ import annotations

import argparse
import collections
import getpass
import json
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

SO = ("discovered_os_name", "os_family", "discovered_os_version", "os_description", "discovered_os_vendor")
SW_NOME = ("dml_product_name", "discovered_product_name", "name", "display_label")
SW_VER = ("version", "application_version", "raw_version", "release")


def env(caminho: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if caminho.exists():
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if linha and not linha.startswith("#") and "=" in linha:
                k, v = linha.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


class Ucmdb:
    def __init__(self, url: str, verificar: bool) -> None:
        url = url.rstrip("/")
        self.base = url if url.endswith("/rest-api") else (url.rsplit("/ucmdb-server", 1)[0] + "/rest-api")
        self.ctx = ssl.create_default_context()
        if not verificar:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.token = ""

    def pedido(self, metodo: str, caminho: str, corpo: object = None, texto: bool = False) -> object:
        dados = None
        cab = {"Accept": "application/json"}
        if corpo is not None:
            if texto:
                dados, cab["Content-Type"] = str(corpo).encode(), "text/plain"
            else:
                dados, cab["Content-Type"] = json.dumps(corpo).encode(), "application/json"
        if self.token:
            cab["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + caminho, data=dados, headers=cab, method=metodo)
        with urllib.request.urlopen(req, context=self.ctx, timeout=300) as r:
            bruto = r.read()
        return json.loads(bruto) if bruto.strip() else {}

    def entrar(self, user: str, password: str, contexto: int) -> None:
        r = self.pedido("POST", "/authenticate", {"username": user, "password": password, "clientContext": contexto})
        self.token = r["token"]  # type: ignore[index]

    def resultado(self, r: dict) -> dict:
        """Resultados grandes vêm em blocos: junta-os."""
        rid = r.get("queryResultId") or r.get("resultId")
        if not rid:
            return r
        cis, rels = [], []
        for n in range(1, int(r.get("numberOfChunks") or 1) + 1):
            b = self.pedido("GET", f"/topology/result/{rid}/{n}")
            cis += b.get("cis") or []  # type: ignore[union-attr]
            rels += b.get("relations") or []  # type: ignore[union-attr]
        try:
            self.pedido("DELETE", f"/topology/result/{rid}")
        except urllib.error.HTTPError:
            pass
        return {"cis": cis, "relations": rels}

    def tql(self, nome: str) -> dict:
        try:
            return self.resultado(self.pedido("POST", "/topology?chunkSize=5000", nome, texto=True))  # type: ignore[arg-type]
        except urllib.error.HTTPError as e:
            if e.code != 400:
                raise
            # algumas versões querem o nome entre aspas (JSON)
            return self.resultado(self.pedido("POST", "/topology?chunkSize=5000", nome))  # type: ignore[arg-type]

    def adhoc(self, definicao: dict) -> dict:
        return self.resultado(self.pedido("POST", "/topologyQuery?chunkSize=5000", definicao))  # type: ignore[arg-type]


def primeiro(props: dict, chaves: tuple[str, ...]) -> str:
    for k in chaves:
        v = props.get(k)
        if v not in (None, "", []):
            return str(v)
    return ""


def resumo(titulo: str, res: dict) -> None:
    cis = res.get("cis") or []
    rels = res.get("relations") or []
    print(f"\n=== {titulo}: {len(cis)} CIs, {len(rels)} relações")
    por_tipo: dict[str, list[dict]] = collections.defaultdict(list)
    for c in cis:
        por_tipo[c.get("type", "?")].append(c)
    tipo_de = {str(c.get("ucmdbId")): c.get("type", "?") for c in cis}
    for t, lst in sorted(por_tipo.items(), key=lambda x: -len(x[1])):
        cheios = collections.Counter(
            k for c in lst for k, v in (c.get("properties") or {}).items() if v not in (None, "", [])
        )
        attrs = ", ".join(f"{k} {100 * n // len(lst)}%" for k, n in cheios.most_common())
        print(f"\n  [{t}] {len(lst)} CIs")
        print(f"    atributos preenchidos: {attrs or '(nenhum: o layout do TQL não tem atributos)'}")
    if rels:
        pares = collections.Counter(
            f"{tipo_de.get(str(r.get('end1Id')), '?')} -{r.get('type')}-> {tipo_de.get(str(r.get('end2Id')), '?')}"
            for r in rels
        )
        print("\n  relações:")
        for p, n in pares.most_common(25):
            print(f"    {n:6}  {p}")
    nos = [c for c in cis if any(k in (c.get("properties") or {}) for k in SO)]
    if nos:
        so = collections.Counter(
            " ".join(
                x
                for x in (
                    primeiro(c["properties"], ("discovered_os_name", "os_family", "os_description")),
                    primeiro(c["properties"], ("discovered_os_version",)),
                )
                if x
            )
            or "(vazio)"
            for c in nos
        )
        print("\n  sistemas operativos (top 25):")
        for s, n in so.most_common(25):
            print(f"    {n:6}  {s}")
    sw = [
        c
        for c in cis
        if c.get("type") != "ip_address"
        and not any(k in (c.get("properties") or {}) for k in SO)
        and any(k in (c.get("properties") or {}) for k in ("version", "application_version", "dml_product_name"))
    ]
    if sw:
        nomes = collections.Counter(
            f"{c.get('type')}: {primeiro(c['properties'], SW_NOME) or '(sem nome)'}"
            f" {primeiro(c['properties'], SW_VER) or '(sem versão)'}"
            for c in sw
        )
        print(f"\n  software ({len(sw)} CIs, top 40 nome + versão):")
        for s, n in nomes.most_common(40):
            print(f"    {n:6}  {s}")


def sondas() -> dict[str, dict]:
    """Consultas ad hoc (/topologyQuery): não dependem de um TQL guardado, mas pedem a permissão de SDK."""
    no = {
        "queryIdentifier": "no",
        "type": "node",
        "visible": True,
        "includeSubtypes": True,
        "layout": ["name", "primary_dns_name", "discovered_os_name", "discovered_os_version", "os_family"],
        "attributeConditions": [],
        "linkConditions": [],
        "ids": [],
    }

    def com(sw_tipo: str, layout: list[str]) -> dict:
        return {
            "nodes": [
                no,
                {
                    "queryIdentifier": "sw",
                    "type": sw_tipo,
                    "visible": True,
                    "includeSubtypes": True,
                    "layout": layout,
                    "attributeConditions": [],
                    "linkConditions": [],
                    "ids": [],
                },
            ],
            "relations": [
                {
                    "queryIdentifier": "c",
                    "type": "composition",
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

    return {
        "servidores (node e subtipos)": {"nodes": [no], "relations": []},
        "servidores + installed_software": com(
            "installed_software",
            [
                "name",
                "dml_product_name",
                "version",
                "raw_version",
                "vendor",
                "discovered_vendor",
                "installation_package_type",
                "recognition_level",
            ],
        ),
        "servidores + running_software (apache, iis, tomcat, bases de dados…)": com(
            "running_software", ["name", "discovered_product_name", "application_version", "version", "vendor"]
        ),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("tql", nargs="*", help="nomes de TQL ou vistas (por omissão: os de VF_UCMDB_RELATORIOS)")
    ap.add_argument("--sonda", action="store_true", help="também consultas ad hoc (pedem permissão de SDK)")
    ap.add_argument("--env", default=str(Path(__file__).resolve().parent.parent / ".env"))
    a = ap.parse_args()
    e = env(Path(a.env))
    url = e.get("VF_UCMDB_URL", "")
    if not url:
        print("falta VF_UCMDB_URL no .env", file=sys.stderr)
        return 2
    user = e.get("UCMDB_USER") or input("Utilizador UCMDB: ")
    password = e.get("UCMDB_PASSWORD") or getpass.getpass("Password UCMDB: ")
    nomes = a.tql or [p.split("=", 1)[1].strip() for p in e.get("VF_UCMDB_RELATORIOS", "").split(",") if "=" in p]
    u = Ucmdb(url, e.get("VF_UCMDB_VERIFY_TLS", "true").lower() not in ("false", "0", "no"))
    try:
        u.entrar(user, password, int(e.get("VF_UCMDB_CLIENT_CONTEXT", "1") or 1))
    except urllib.error.HTTPError as err:
        print(f"autenticação recusada: HTTP {err.code} em {u.base}/authenticate", file=sys.stderr)
        return 1
    except urllib.error.URLError as err:
        print(f"sem ligação a {u.base}: {err.reason}", file=sys.stderr)
        return 1
    print(f"ligado a {u.base}")
    for n in nomes:
        try:
            resumo(f"TQL/vista «{n}»", u.tql(n))
        except urllib.error.HTTPError as err:
            corpo = err.read().decode("utf-8", "replace")[:300]
            print(f"\n=== «{n}»: HTTP {err.code} {corpo}")
    if a.sonda:
        for titulo, d in sondas().items():
            try:
                resumo(f"ad hoc: {titulo}", u.adhoc(d))
            except urllib.error.HTTPError as err:
                corpo = err.read().decode("utf-8", "replace")[:300]
                dica = " (a conta não tem permissão de SDK para consultas ad hoc)" if err.code in (401, 403) else ""
                print(f"\n=== ad hoc «{titulo}»: HTTP {err.code}{dica} {corpo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
