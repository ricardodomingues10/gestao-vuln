"""Conectores do inventário: uma fonte por módulo.

Todos seguem o mesmo contrato, para acrescentar uma fonte nova ser escrever um ficheiro:

    id, nome, para          como aparece na página Inventário
    chamadas                as chamadas que faz (método, endereço, para quê), mostradas na página
    configurado() → (bool, texto)
    recolher() → {fonte: [Observacao]}   uma fonte pode entregar várias listas (ex.: relatórios da UCMDB)

Só leitura, salvo a escrita na UCMDB (inventario/cmdb.py), que é pedida e confirmada na página.
"""

from __future__ import annotations

from typing import Any

import requests

from vulnflux.config import Settings
from vulnflux.inventario.modelo import Observacao

TIMEOUT = (10, 120)
UA = "Adamastor-SOC-inventario/1"


class ErroConector(RuntimeError):
    pass


class Conector:
    id = ""
    nome = ""
    para = ""
    chamadas: tuple[tuple[str, str, str], ...] = ()
    # Com o n8n: as credenciais estão nele (vêm do cofre) e é ele quem se autentica e acrescenta o token a
    # cada pedido; o conector só diz o que ler e converte o que ele trouxe.
    via_n8n = False

    def __init__(self, settings: Settings, session: requests.Session | None = None) -> None:
        self.settings = settings
        self.http = session or requests.Session()
        self.http.headers.setdefault("User-Agent", UA)

    def configurado(self) -> tuple[bool, str]:
        raise NotImplementedError

    @property
    def credenciais_no_n8n(self) -> bool:
        return getattr(self.settings, "agendador", "interno") == "n8n"

    def recolher(self) -> dict[str, list[Observacao]]:
        raise NotImplementedError

    def descricao(self) -> dict[str, Any]:
        ok, texto = self.configurado()
        return {
            "id": self.id,
            "nome": self.nome,
            "para": self.para,
            "configurado": ok,
            "estado": texto,
            "chamadas": [{"metodo": m, "endereco": e, "para": p} for m, e, p in self.chamadas],
        }


def verify(flag: bool, ca: str) -> bool | str:
    if not flag:
        return False
    return ca or True


def erro_http(resp: requests.Response, what: str) -> ErroConector:
    detalhe = ""
    try:
        data = resp.json()
        if isinstance(data, dict):
            err = data.get("error") or data.get("message") or ""
            detalhe = (err.get("message") if isinstance(err, dict) else str(err))[:200]
    except ValueError:
        detalhe = resp.text[:200]
    return ErroConector(f"{what}: HTTP {resp.status_code}{' — ' + detalhe if detalhe else ''}")


def todos(settings: Settings, store: Any = None, session: requests.Session | None = None) -> list[Conector]:
    from vulnflux.inventario.conectores import ad, defender, internos, ucmdb, vcenter

    return [
        ucmdb.Ucmdb(settings, session, store=store),
        defender.Defender(settings, session),
        vcenter.VCenter(settings, session),
        ad.ActiveDirectory(settings, session),
        internos.Internos(settings, session, store=store),
    ]
