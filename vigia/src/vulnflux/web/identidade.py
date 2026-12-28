"""Entrada única (SSO) atrás da entrada do SOC: quem é a pessoa chega do oauth2-proxy (Entra ID).

Modos (VF_AUTH_MODO / SP_AUTH_MODO):
  local   cada aplicação tem o seu login (o laboratório; e o acesso de emergência em produção)
  proxy   a entrada (nginx) só deixa passar quem se autenticou no Entra ID, com MFA pedido pelo próprio
          Entra ID (acesso condicional), e manda o utilizador nos cabeçalhos X-Auth-Request-*

Os cabeçalhos só valem com o segredo partilhado entre a entrada e a aplicação (X-Entrada-Segredo, do
cofre): quem fala diretamente com a porta da aplicação, ou de outro contentor, não se faz passar por
ninguém. Com um grupo de escrita definido, quem não é desse grupo só consulta (pedidos que alteram dados
recebem 403).

O mesmo ficheiro existe no Vigia e no Portal (scripts/sync-shared.sh copia-o; o CI verifica que são iguais).
"""

from __future__ import annotations

import hmac
import json
import os
import threading
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response

CAB_SEGREDO = "x-entrada-segredo"
CAB_EMAIL = "x-auth-request-email"
CAB_UTILIZADOR = "x-auth-request-user"
CAB_GRUPOS = "x-auth-request-groups"
SEGUROS = frozenset({"GET", "HEAD", "OPTIONS"})


def _igual(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8", "surrogateescape"), b.encode("utf-8", "surrogateescape"))


class IdentidadeProxy(BaseHTTPMiddleware):
    """Abre a sessão com a pessoa que a entrada autenticou. Tem de ficar por dentro do SessionMiddleware."""

    def __init__(
        self,
        app,  # noqa: ANN001
        *,
        modo: str,
        segredo: Callable[[], str],
        horas: int = 12,
        grupo_escrita: str = "",
        isentos: tuple[str, ...] = (),
    ) -> None:
        super().__init__(app)
        self.modo = (modo or "local").strip().lower()
        self.segredo = segredo
        self.horas = horas
        self.grupo_escrita = grupo_escrita.strip()
        self.isentos = isentos  # caminhos com autenticação própria (tokens): não passam pela regra de escrita

    def _quem(self, request: Request) -> tuple[str, list[str]] | None:
        recebido = request.headers.get(CAB_SEGREDO, "")
        esperado = self.segredo() or ""
        if not (recebido and esperado and _igual(recebido, esperado)):
            return None
        quem = (request.headers.get(CAB_EMAIL) or request.headers.get(CAB_UTILIZADOR) or "").strip()
        if not quem:
            return None
        grupos = [g.strip() for g in request.headers.get(CAB_GRUPOS, "").split(",") if g.strip()]
        return quem, grupos

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if self.modo != "proxy":
            return await call_next(request)
        sessao = request.session
        quem = self._quem(request)
        if quem is None:
            # uma sessão aberta pelo SSO não vale sem a entrada (ex.: alguém na porta direta da aplicação)
            if sessao.get("sso"):
                sessao.clear()
            return await call_next(request)
        utilizador, grupos = quem
        if sessao.get("user") != utilizador or not sessao.get("sso"):
            sessao.clear()
            sessao["iat"] = time.time()
        sessao["user"] = utilizador
        sessao["sso"] = True
        sessao["expires"] = time.time() + self.horas * 3600
        sessao["escrita"] = not self.grupo_escrita or self.grupo_escrita in grupos
        caminho = request.url.path
        if caminho == "/login":
            destino = request.query_params.get("next", "/")
            return RedirectResponse(destino if destino.startswith("/") and not destino.startswith("//") else "/", 303)
        if caminho == "/logout" and request.method == "POST":
            sessao.clear()
            return RedirectResponse(f"/oauth2/sign_out?rd={quote('/')}", 303)
        if (
            request.method not in SEGUROS
            and not sessao["escrita"]
            and not any(caminho.startswith(p) for p in self.isentos)
        ):
            return PlainTextResponse("Só consulta: o teu grupo do Entra ID não tem permissão para alterar.", 403)
        return await call_next(request)


class SessoesRevogadas:
    """Sair termina todas as sessões desse utilizador, também as cópias do cookie (M5 da análise).

    As sessões são cookies assinados, sem estado no servidor: sem isto, um cookie copiado continuava
    válido até expirar. Guarda-se, por utilizador, a hora do último "sair"; uma sessão aberta antes vale
    zero. O ficheiro fica no volume de dados da aplicação.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        try:
            self._dados: dict[str, float] = json.loads(path.read_text())
        except (OSError, ValueError):
            self._dados = {}

    def revogar(self, utilizador: str) -> None:
        with self._lock:
            self._dados[utilizador] = time.time()
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._dados))
            os.replace(tmp, self.path)

    def valida(self, utilizador: str, aberta_em: float) -> bool:
        return aberta_em >= self._dados.get(utilizador, 0.0)


def sessao_valida(request: Request) -> bool:
    """Para o require_user: a sessão não foi terminada por um "sair" posterior (app.state.revogacoes)."""
    rev = getattr(request.app.state, "revogacoes", None)
    utilizador = request.session.get("user")
    return rev is None or not utilizador or rev.valida(str(utilizador), float(request.session.get("iat", 0)))
