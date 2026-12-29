"""Recolha, reconciliação e correções do inventário (o que a página Inventário e o agendamento chamam).

Estado guardado (store, pasta state/):
    inventario.obs.<fonte>    observações da última recolha boa dessa fonte (uma recolha falhada não apaga)
    inventario.fontes         por fonte: quantos registos, quando, erro, atributos encontrados
    inventario.resultado      ativos reconciliados, certificados, propostas e resumo
    inventario.decisoes       propostas aplicadas ou rejeitadas (quem, quando, resposta da CMDB)
"""

from __future__ import annotations

import io
import logging
import re
import threading
import time
from typing import Any

import requests

from vulnflux import csv_seguro
from vulnflux.config import Settings
from vulnflux.inventario import candidatos as cand
from vulnflux.inventario import reconciliar as rec
from vulnflux.inventario.conectores import ErroConector, todos
from vulnflux.inventario.conectores import ficheiro as fich
from vulnflux.inventario.conectores.defender import ESCOPO as ESCOPO_DEFENDER
from vulnflux.inventario.conectores.ucmdb import Ucmdb
from vulnflux.inventario.modelo import Observacao
from vulnflux.models import utcnow
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)
_LOCK = threading.Lock()
EM_CURSO: dict[str, str] = {}


def _chave(fonte: str) -> str:
    slug = re.sub(r"[^a-z0-9_.-]+", "-", fonte.lower().replace(":", "."))[:60].strip("-.")
    return f"inventario.obs.{slug}"


def fontes(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state("inventario.fontes", {}) or {}


def observacoes(store: JsonStore) -> dict[str, list[Observacao]]:
    out = {}
    for fonte in fontes(store):
        dados = store.get_state(_chave(fonte), []) or []
        out[fonte] = [Observacao.from_dict(d) for d in dados]
    return out


def guardar_fonte(store: JsonStore, fonte: str, obs: list[Observacao], conector: str, **meta: Any) -> None:
    store.set_state(_chave(fonte), [o.to_dict() for o in obs])
    f = fontes(store)
    f[fonte] = {
        **(f.get(fonte) or {}),
        "conector": conector,
        "registos": len(obs),
        "recolhido_em": utcnow().isoformat(),
        "erro": "",
        **meta,
    }
    store.set_state("inventario.fontes", f)


def conectores_estado(store: JsonStore) -> dict[str, dict[str, Any]]:
    return store.get_state("inventario.conectores", {}) or {}


def _estado_conector(store: JsonStore, cid: str, erro: str = "", duracao: float | None = None) -> None:
    c = conectores_estado(store)
    e = dict(c.get(cid) or {})
    agora = utcnow().isoformat()
    if erro:
        e.update(erro=erro[:500], erro_em=agora)
    else:
        e.update(erro="", ok_em=agora, duracao=duracao)
    c[cid] = e
    store.set_state("inventario.conectores", c)


def remover_fonte(store: JsonStore, fonte: str) -> bool:
    f = fontes(store)
    if fonte not in f:
        return False
    del f[fonte]
    store.set_state("inventario.fontes", f)
    store.set_state(_chave(fonte), [])
    return True


VIA_N8N = ("ucmdb", "defender", "vcenter")  # pedidos HTTP: o n8n vai buscar (com as credenciais dele)


def sondar(store: JsonStore, settings: Settings, sess: Any, so: str | None = None) -> None:
    """Com o n8n: os pedidos que os conectores fariam (o que ainda não chegou fica na lista da sessão)."""
    from vulnflux.ponte import PorObter

    for c in todos(settings, store=store, session=sess):
        if c.id not in VIA_N8N or not c.configurado()[0] or (so and c.id != so):
            continue
        c.via_n8n = True
        try:
            c.recolher()
        except (PorObter, ErroConector):
            continue
        except Exception:  # um conector com um bug não para os outros
            log.exception("inventário: sonda de %s", c.id)


def config_n8n(settings: Settings, store: JsonStore) -> dict[str, Any]:
    """O que o workflow do inventário tem de ler (sem segredos: as credenciais estão no n8n)."""
    from vulnflux.inventario.conectores.ucmdb import rest_api
    from vulnflux.inventario.conectores.vcenter import _urls

    cs = {c.id: c for c in todos(settings, store=store)}
    return {
        "ucmdb": bool(cs["ucmdb"].configurado()[0]),
        "ucmdb_url": settings.ucmdb_url.rstrip("/"),
        "ucmdb_rest": rest_api(settings.ucmdb_url),  # https://<ucmdb>:8443/rest-api
        "ucmdb_contexto": settings.ucmdb_client_context,
        # certificado interno: o n8n também não o valida quando o Vigia não o valida
        "ucmdb_inseguro": not settings.ucmdb_verify_tls,
        "vcenter_inseguro": not settings.vcenter_verify_tls,
        "defender": bool(cs["defender"].configurado()[0]),
        "defender_token_url": f"{settings.defender_login.rstrip('/')}/{settings.defender_tenant_id}/oauth2/v2.0/token",
        "defender_client_id": settings.defender_client_id,
        "defender_escopo": ESCOPO_DEFENDER,
        "vcenter": [u for u in _urls(settings.vcenter_urls)] if cs["vcenter"].configurado()[0] else [],
        "ad": bool(cs["ad"].configurado()[0]),
        "ad_base_dn": settings.ad_base_dn,
    }


def receber_ad(store: JsonStore, settings: Settings, entradas: list[dict[str, Any]]) -> int:
    """As entradas da AD que o n8n leu (nó LDAP): convertidas e guardadas como a fonte "ad"."""
    from vulnflux.inventario.conectores import ad

    obs = ad.converter(entradas, settings.ad_inativo_dias)
    guardar_fonte(store, "ad", obs, "ad")
    _estado_conector(store, "ad", duracao=0)
    return len(obs)


def recolher(
    store: JsonStore,
    settings: Settings,
    so: str | None = None,
    session: Any = None,
    *,
    via_n8n: bool = False,
) -> dict[str, Any]:
    """Corre os conectores configurados (ou só `so`) e reconcilia. Uma fonte que falha mantém a anterior."""
    if not _LOCK.acquire(blocking=False):
        return {"ocupado": True}
    resumo: dict[str, Any] = {"ok": [], "erros": {}, "ignorados": []}
    try:
        for c in todos(settings, store=store, session=session):
            if so and c.id != so:
                continue
            ok, _ = c.configurado()
            if via_n8n and c.id == "ad":
                continue  # a AD chega pelo n8n (nó LDAP) em /api/n8n/inventario/ad
            if via_n8n and c.id in VIA_N8N:
                c.via_n8n = True
            if not ok:
                resumo["ignorados"].append(c.id)
                continue
            EM_CURSO[c.id] = utcnow().isoformat()
            t0 = time.monotonic()
            try:
                por_fonte = c.recolher()
                campos = getattr(c, "campos", {}) or {}
                for fonte, obs in por_fonte.items():
                    guardar_fonte(
                        store, fonte, obs, c.id, duracao=round(time.monotonic() - t0, 1), campos=campos.get(fonte, [])
                    )
                resumo["ok"].append(c.id)
                _estado_conector(store, c.id, duracao=round(time.monotonic() - t0, 1))
            except ErroConector as exc:
                log.warning("inventário: %s falhou: %s", c.id, exc)
                resumo["erros"][c.id] = str(exc)
                _estado_conector(store, c.id, erro=str(exc))
            except Exception as exc:  # um conector com um bug não para os outros
                log.exception("inventário: %s falhou", c.id)
                resumo["erros"][c.id] = f"erro interno: {exc}"
                _estado_conector(store, c.id, erro=f"erro interno: {exc}")
            finally:
                EM_CURSO.pop(c.id, None)
        reconciliar(store, settings)
    finally:
        _LOCK.release()
    return resumo


def reconciliar(store: JsonStore, settings: Settings) -> dict[str, Any]:
    obs = observacoes(store)
    res = rec.reconciliar(obs, settings.inventario_sem_sinal_dias)
    decisoes = store.get_state("inventario.decisoes", {}) or {}
    for p in res["propostas"]:
        if p["id"] in decisoes:
            p["decisao"] = decisoes[p["id"]]
    if settings.inventario_so_hosts:
        so_registados(res)
    res["candidatos"] = cand.calcular(store, res["certificados"])
    res["servidores"] = cand.servidores(store, res.get("ativos") or [], settings.inventario_dominio)
    store.set_state("inventario.resultado", res)
    if settings.inventario_servidores_auto and not settings.inventario_so_hosts:
        novos = [c["nome"] for c in res["servidores"] if c["estado"] == "candidato"]
        if novos and acrescentar_servidores(store, novos, "", False, "inventário (automático)"):
            res["servidores"] = cand.servidores(store, res.get("ativos") or [], settings.inventario_dominio)
            store.set_state("inventario.resultado", res)
    return res


def so_registados(res: dict[str, Any]) -> None:
    """Só os ativos que são hosts do Vigia (VF_INVENTARIO_SO_HOSTS): a CMDB e as outras fontes já os
    identificaram e disseram o que têm; os outros servidores das fontes não entram no inventário."""
    from collections import Counter

    ativos = [a for a in res.get("ativos") or [] if a.get("host_id")]
    ids = {a["id"] for a in ativos}
    res["ativos"] = ativos
    res["propostas"] = [p for p in res.get("propostas") or [] if p.get("ativo") in ids]
    res["certificados"] = []
    res["so_hosts"] = True
    r = res.setdefault("resumo", {})
    r["ativos"] = len(ativos)
    r["por_tipo"] = dict(Counter(a["tipo"] for a in ativos))
    r["lacunas"] = dict(Counter(lac for a in ativos for lac in a.get("lacunas") or []))
    r["software"] = sum(len(a.get("software") or []) for a in ativos)


def aplicar_opcoes(store: JsonStore, settings: Settings) -> bool:
    """O resultado guardado segue a opção atual sem esperar pela próxima recolha (ex.: VF_INVENTARIO_SO_HOSTS
    ligado depois de uma recolha com todos os servidores das fontes). Devolve se mudou."""
    res = resultado(store)
    if settings.inventario_so_hosts and res.get("ativos") is not None and not res.get("so_hosts"):
        so_registados(res)
        res["candidatos"], res["servidores"] = [], []
        store.set_state("inventario.resultado", res)
        return True
    return False


def resultado(store: JsonStore) -> dict[str, Any]:
    return store.get_state("inventario.resultado", {}) or {}


def importar_ficheiro(
    store: JsonStore, settings: Settings, nome: str, conteudo: bytes, nome_ficheiro: str, tipo: str = ""
) -> dict[str, Any]:
    nome = re.sub(r"[^a-z0-9_-]+", "-", (nome or "").strip().lower()).strip("-")[:40]
    if not nome:
        raise ValueError("dê um nome à lista (ex.: rvtools, firewalls, aplicacoes)")
    rows = fich.linhas(conteudo, nome_ficheiro)
    obs, mapa = fich.converter(nome, rows, tipo)
    if not obs:
        raise ValueError("o ficheiro não tem linhas")
    guardar_fonte(
        store,
        f"ficheiro:{nome}",
        obs,
        "ficheiro",
        campos=[f"{k} → {v}" for k, v in mapa.items()],
        ficheiro=nome_ficheiro[:120],
    )
    reconciliar(store, settings)
    return {"fonte": f"ficheiro:{nome}", "registos": len(obs), "colunas": mapa}


# ---------------------------------------------------------------------- correções para a CMDB
CSV_CAMPOS = ["acao", "nome", "ucmdb_id", "ucmdb_tipo", "campo", "valor_atual", "valor_proposto", "motivo"]


def exportar_propostas_csv(store: JsonStore) -> str:
    buf = io.StringIO()
    w = csv_seguro.Escritor(buf, delimiter=";")
    w.writerow(CSV_CAMPOS)
    for p in resultado(store).get("propostas", []):
        if (p.get("decisao") or {}).get("estado") in ("aplicada", "rejeitada"):
            continue
        campos = p.get("campos") or {"": ["", ""]}
        for campo, val in campos.items():
            atual, novo = (val if isinstance(val, list) else ["", val])[:2]
            w.writerow(
                [p["acao"], p["nome"], p.get("ucmdb_id", ""), p.get("ucmdb_tipo", ""), campo, atual, novo, p["motivo"]]
            )
    return buf.getvalue()


def exportar_ativos_csv(store: JsonStore) -> str:
    buf = io.StringIO()
    w = csv_seguro.Escritor(buf, delimiter=";")
    w.writerow(
        [
            "tipo",
            "nome",
            "fqdn",
            "ips",
            "so",
            "so_versao",
            "dono",
            "ambiente",
            "criticidade",
            "estado",
            "fontes",
            "lacunas",
            "software",
            "cves",
        ]
    )
    for a in resultado(store).get("ativos", []):
        w.writerow(
            [
                a["tipo"],
                a["nome"],
                a["fqdn"],
                " ".join(a["ips"]),
                a["so"],
                a["so_versao"],
                a["dono"],
                a["ambiente"],
                a["criticidade"],
                a["estado"],
                " ".join(sorted({rec.familia(f) for f in a["fontes"]})),
                " ".join(a["lacunas"]),
                len(a["software"]),
                len(a["cves"]),
            ]
        )
    return buf.getvalue()


def decidir(
    store: JsonStore,
    settings: Settings,
    proposta_id: str,
    aplicar: bool,
    por: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """Rejeitar, ou aplicar na UCMDB (só com VF_UCMDB_ESCRITA=true e para criar/atualizar)."""
    res = resultado(store)
    p = next((x for x in res.get("propostas", []) if x["id"] == proposta_id), None)
    if p is None:
        raise ValueError("proposta desconhecida (o inventário pode ter sido recalculado)")
    decisao: dict[str, Any] = {"por": por, "em": utcnow().isoformat()}
    if not aplicar:
        decisao["estado"] = "rejeitada"
    else:
        if p["acao"] not in ("criar", "atualizar"):
            raise ValueError("esta proposta é para corrigir à mão na CMDB (exporte o CSV)")
        if not settings.ucmdb_escrita:
            raise ValueError("a escrita na UCMDB está desligada (VF_UCMDB_ESCRITA=false): exporte o CSV")
        decisao["estado"] = "aplicada"
        decisao["detalhe"] = aplicar_ucmdb(settings, p, session)
    dec = store.get_state("inventario.decisoes", {}) or {}
    dec[proposta_id] = decisao
    store.set_state("inventario.decisoes", dec)
    for x in res.get("propostas", []):
        if x["id"] == proposta_id:
            x["decisao"] = decisao
    store.set_state("inventario.resultado", res)
    return decisao


def aplicar_ucmdb(settings: Settings, p: dict[str, Any], session: requests.Session | None = None) -> str:
    u = Ucmdb(settings, session)
    headers = u.autenticar()
    if p["acao"] == "atualizar":
        props = {k: v[1] for k, v in (p.get("campos") or {}).items() if isinstance(v, list) and v[1]}
        body = {"ucmdbId": p["ucmdb_id"], "type": p.get("ucmdb_tipo") or "node", "properties": props}
        r = u.http.put(
            f"{u.base}/dataModel/ci/{p['ucmdb_id']}", json=body, headers=headers, timeout=(10, 60), verify=u._verify()
        )
    else:
        campos = {k: v for k, v in (p.get("campos") or {}).items() if k != "ip" and v}
        body = {
            "cis": [{"ucmdbId": "adamastor-1", "type": settings.ucmdb_tipo_servidor, "properties": campos}],
            "relations": [],
        }
        r = u.http.post(f"{u.base}/dataModel", json=body, headers=headers, timeout=(10, 60), verify=u._verify())
    if r.status_code != 200:
        raise ValueError(f"a UCMDB recusou: HTTP {r.status_code} {r.text[:200]}")
    try:
        data = r.json() or {}
    except ValueError:
        data = {}
    listas = {k: len(data.get(k) or []) for k in ("addedCis", "updatedCis", "ignoredCis")}
    if listas.get("ignoredCis") and not (listas.get("addedCis") or listas.get("updatedCis")):
        raise ValueError("a UCMDB ignorou o pedido (ignoredCis): verifique os atributos e as permissões")
    return ", ".join(f"{k}={v}" for k, v in listas.items())


def acrescentar_candidatos(store: JsonStore, nomes: list[str], ambiente: str, greenbone: bool, por: str) -> list[str]:
    """Candidatos escolhidos na página → hosts do Vigia (o WPScan corre se a deteção disser WordPress)."""
    from vulnflux.hosts import normalize_name
    from vulnflux.models import Host

    feitos = []
    validos = {c["nome"] for c in resultado(store).get("candidatos", []) if c["estado"] == "candidato"}
    for n in nomes:
        if n not in validos:
            continue
        nome = normalize_name(n)
        if store.get_host_by_name(nome):
            continue
        store.save_host(
            Host(
                name=nome,
                url=f"https://{nome}/",
                environment=ambiente,
                greenbone_enabled=greenbone,
                tags=["inventario", "certificado"],
                notes=f"Acrescentado do inventário (certificado ativo) por {por}",
            )
        )
        feitos.append(nome)
    return feitos


def acrescentar_servidores(store: JsonStore, nomes: list[str], ambiente: str, wpscan: bool, por: str) -> list[str]:
    """Servidores da CMDB escolhidos na página → hosts do Vigia com o Greenbone ligado.

    O alvo do Greenbone é o IP da CMDB (o nome pode não resolver no scanner); o WPScan só com `wpscan`, em
    https://nome/. A criticidade e o ambiente vêm da CMDB, normalizados como no radar."""
    from vulnflux.hosts import normalize_name
    from vulnflux.models import Host
    from vulnflux.radar import risco

    por_nome = {c["nome"]: c for c in resultado(store).get("servidores", []) if c["estado"] == "candidato"}
    feitos = []
    for n in nomes:
        c = por_nome.get(n)
        if not c:
            continue
        nome = normalize_name(n)
        if store.get_host_by_name(nome):
            continue
        store.save_host(
            Host(
                name=nome,
                scan_target=c["ip"] or None,
                url=f"https://{nome}/" if wpscan else None,
                wpscan_enabled=wpscan,
                greenbone_enabled=True,
                environment=ambiente or c.get("ambiente") or "",
                criticality=risco.criticidade(c.get("criticidade") or "") or "medio",
                exposure="interno",
                tags=["inventario", "cmdb"],
                notes=f"Servidor da CMDB ({c.get('so') or 'sistema desconhecido'}) acrescentado por {por}",
            )
        )
        feitos.append(nome)
    return feitos
