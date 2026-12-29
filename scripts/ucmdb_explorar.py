#!/usr/bin/env python3
"""Explora a UCMDB pela REST API e mostra o que lá existe para o Vigia: tipos de CI, atributos preenchidos,
relações, sistemas operativos e software. Só lê; não mostra nomes de servidores nem IPs.

Pedidos que faz, todos de leitura: POST /authenticate, POST /topology (executar um TQL guardado), POST
/topologyQuery (executar uma consulta definida aqui), GET /dataModel/ci/{id}; e DELETE /topology/result/{id}, que
apaga só o resultado temporário da própria consulta em blocos. Nunca PUT, POST /dataModel nem DELETE de CIs.

    python3 scripts/ucmdb_explorar.py                         # os relatórios do VF_UCMDB_RELATORIOS (.env)
    python3 scripts/ucmdb_explorar.py "Servidores Linux Ativos" WindowsServers
    python3 scripts/ucmdb_explorar.py --sonda 10               # + software de 10 servidores unix e 10 nt (amostra)
    python3 scripts/ucmdb_explorar.py "Servidores Linux Ativos" --ci 5   # + todos os atributos de 5 CIs

Lê do .env: VF_UCMDB_URL, UCMDB_USER, UCMDB_PASSWORD (pede-a se estiver vazia), VF_UCMDB_VERIFY_TLS,
VF_UCMDB_CLIENT_CONTEXT. Só usa a biblioteca padrão; corre a partir do Python 3.6.
"""

import argparse
import collections
import getpass
import json
import random
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

SO = ("discovered_os_name", "os_family", "discovered_os_version", "os_description", "discovered_os_vendor")
SW_NOME = ("dml_product_name", "discovered_product_name", "name", "display_label")
SW_VER = ("version", "application_version", "raw_version", "release")


def env(caminho):
    out = {}
    if caminho.exists():
        for linha in caminho.read_text(encoding="utf-8").splitlines():
            linha = linha.strip()
            if linha and not linha.startswith("#") and "=" in linha:
                k, v = linha.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    return out


# Trava: só estes pedidos saem (leitura). Qualquer outro é recusado aqui, antes de chegar à UCMDB.
SO_LEITURA = (
    ("POST", "/authenticate"),
    ("POST", "/topology?"),
    ("POST", "/topologyQuery?"),
    ("GET", "/dataModel/ci/"),
    ("GET", "/topology/result/"),
    ("DELETE", "/topology/result/"),  # o resultado temporário da própria consulta, não dados
)


class Ucmdb:
    def __init__(self, url, verificar):
        url = url.rstrip("/")
        self.base = url if url.endswith("/rest-api") else (url.rsplit("/ucmdb-server", 1)[0] + "/rest-api")
        self.ctx = ssl.create_default_context()
        if not verificar:
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        self.token = ""

    def pedido(self, metodo, caminho, corpo=None, texto=False):
        if not any(metodo == m and (caminho == c or caminho.startswith(c)) for m, c in SO_LEITURA):
            raise SystemExit("pedido recusado (não é de leitura): %s %s" % (metodo, caminho))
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
        with urllib.request.urlopen(req, context=self.ctx, timeout=180) as r:
            bruto = r.read()
        return json.loads(bruto) if bruto.strip() else {}

    def entrar(self, user, password, contexto):
        r = self.pedido("POST", "/authenticate", {"username": user, "password": password, "clientContext": contexto})
        self.token = r["token"]

    def resultado(self, r):
        """Resultados grandes vêm em blocos: junta-os."""
        rid = r.get("queryResultId") or r.get("resultId")
        if not rid:
            return r
        cis, rels = [], []
        for n in range(1, int(r.get("numberOfChunks") or 1) + 1):
            b = self.pedido("GET", f"/topology/result/{rid}/{n}")
            cis += b.get("cis") or []
            rels += b.get("relations") or []
        try:
            self.pedido("DELETE", f"/topology/result/{rid}")
        except urllib.error.HTTPError:
            pass
        return {"cis": cis, "relations": rels}

    def tql(self, nome):
        try:
            return self.resultado(self.pedido("POST", "/topology?chunkSize=5000", nome, texto=True))
        except urllib.error.HTTPError as e:
            if e.code != 400:
                raise
            # algumas versões querem o nome entre aspas (JSON)
            return self.resultado(self.pedido("POST", "/topology?chunkSize=5000", nome))

    def ci(self, ucmdb_id):
        r = self.pedido("GET", "/dataModel/ci/" + str(ucmdb_id))
        if isinstance(r, dict) and "cis" in r and r["cis"]:
            return r["cis"][0]
        return r

    def adhoc(self, definicao):
        return self.resultado(self.pedido("POST", "/topologyQuery?chunkSize=5000", definicao))


def primeiro(props, chaves):
    for k in chaves:
        v = props.get(k)
        if v not in (None, "", []):
            return str(v)
    return ""


def resumo(titulo, res):
    cis = res.get("cis") or []
    rels = res.get("relations") or []
    print(f"\n=== {titulo}: {len(cis)} CIs, {len(rels)} relações")
    por_tipo = collections.defaultdict(list)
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


# Atributos cujo valor se mostra (o resto só se diz se está preenchido): nada de nomes, IPs ou contas.
VALOR_VISIVEL = re.compile(
    r"os|vendor|version|release|build|family|ambiente|environment|criticidade|criticality|lifecycle|state|"
    r"status|class|tipo|type|virtual|model|cpu|memory|discovered_by|data_source|last_discovered|origem",
    re.I,
)
VALOR_ESCONDIDO = re.compile(r"name|label|ip|mac|dns|host|domain|serial|uuid|key|owner|contact|mail|user|id$", re.I)


def detalhe_ci(u, ids, total):
    """Todos os atributos de alguns CIs (GET /dataModel/ci/{id}), para saber o que existe fora do layout do TQL."""
    contagem = collections.Counter()
    exemplos = collections.defaultdict(collections.Counter)
    lidos = 0
    for cid in ids:
        try:
            c = u.ci(cid)
        except urllib.error.HTTPError as err:
            print("  CI %s: HTTP %s" % (cid, err.code))
            continue
        lidos += 1
        for k, v in (c.get("properties") or {}).items():
            if v in (None, "", []):
                continue
            contagem[k] += 1
            sistema = re.match(r"(discovered_)?os_|extended_os|host_os|host_isvirtual|.*_version$", k)
            if VALOR_VISIVEL.search(k) and (sistema or not VALOR_ESCONDIDO.search(k)):
                exemplos[k][str(v)[:80]] += 1
    print("\n  --- todos os atributos de %d de %d CIs (GET /dataModel/ci/{id}) ---" % (lidos, total))
    for k, n in sorted(contagem.items()):
        vals = exemplos.get(k)
        mostra = "  ".join("%s (%d)" % (v, m) for v, m in vals.most_common(4)) if vals else "(valor não mostrado)"
        print("    %-40s %d/%d  %s" % (k, n, lidos, mostra))


def sondas(ids):
    """Consultas ad hoc (/topologyQuery, leitura) só sobre os servidores da amostra (`ids`): o software ligado a
    uma dúzia de servidores, não a todos os 19 mil nós da UCMDB, para não pesar ao servidor."""

    def no():
        return {
            "queryIdentifier": "no",
            "type": "node",
            "visible": True,
            "includeSubtypes": True,
            "layout": ["discovered_os_name", "discovered_os_version", "os_family"],
            "attributeConditions": [],
            "linkConditions": [],
            "ids": list(ids),
        }

    def com(sw_tipo, layout):
        return {
            "nodes": [
                no(),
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
        "%d servidores + installed_software" % len(ids): com(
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
        "%d servidores + running_software (apache, iis, tomcat, bases de dados…)" % len(ids): com(
            "running_software", ["name", "discovered_product_name", "application_version", "version", "vendor"]
        ),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("tql", nargs="*", help="nomes de TQL ou vistas (por omissão: os de VF_UCMDB_RELATORIOS)")
    ap.add_argument(
        "--sonda",
        type=int,
        nargs="?",
        const=10,
        default=0,
        metavar="N",
        help="software ligado a N servidores unix e N nt dos relatórios (por omissão 10; leitura, permissão de SDK)",
    )
    ap.add_argument("--ci", type=int, default=0, metavar="N", help="ler todos os atributos de N CIs de cada TQL")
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
    amostra_ids = []
    for n in nomes:
        try:
            print(f"\n… a ler «{n}»", flush=True)
            res = u.tql(n)
            if a.sonda:
                for tipo in ("unix", "nt"):
                    ids_t = [c.get("ucmdbId") for c in res.get("cis") or [] if c.get("type") == tipo]
                    amostra_ids += random.sample(ids_t, min(a.sonda, len(ids_t)))
            resumo(f"TQL/vista «{n}»", res)
            if a.ci:
                cis = res.get("cis") or []
                amostra = random.sample(cis, min(a.ci, len(cis)))
                detalhe_ci(u, [c.get("ucmdbId") for c in amostra], len(cis))
        except urllib.error.HTTPError as err:
            corpo = err.read().decode("utf-8", "replace")[:300]
            print(f"\n=== «{n}»: HTTP {err.code} {corpo}")
    if a.sonda and not amostra_ids:
        print("\n--sonda: os relatórios não trouxeram servidores unix nem nt para a amostra")
    if a.sonda and amostra_ids:
        for titulo, d in sondas(amostra_ids).items():
            try:
                print(f"\n… ad hoc: {titulo}", flush=True)
                resumo(f"ad hoc: {titulo}", u.adhoc(d))
            except urllib.error.HTTPError as err:
                corpo = err.read().decode("utf-8", "replace")[:300]
                dica = " (a conta não tem permissão de SDK para consultas ad hoc)" if err.code in (401, 403) else ""
                print(f"\n=== ad hoc «{titulo}»: HTTP {err.code}{dica} {corpo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
