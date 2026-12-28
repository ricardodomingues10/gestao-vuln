"""Sentinela dos containers: diz ao Portal que containers do SOC existem e em que estado, e mais nada.

O Portal precisa de saber o que está a correr no servidor para mostrar sozinho um serviço novo (e
avisar quando algo corre sem estar no catálogo). Dar-lhe o socket do Docker/Podman seria dar-lhe root
na máquina. Este processo é o único com o socket e expõe uma única rota de leitura:

    GET /containers   →  [{"servico", "nome", "imagem", "estado", "saude", "estado_texto"}]

Só os containers do projeto (rótulo com.docker.compose.project), só estes campos: sem variáveis de
ambiente, montagens, comandos ou rótulos. Qualquer outro método ou caminho dá 404/405. O pedido ao
motor é sempre o mesmo (GET /containers/json com filtro): nada do que o cliente envia passa para o socket.

    python -m vulnflux.sentinela          (SENTINELA_SOCKET, SENTINELA_PROJETO, SENTINELA_PORTA)
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import quote, urlsplit

CACHE_S = 5.0
_HEALTH = re.compile(r"\((healthy|unhealthy|health: starting|starting)\)")


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _ligacao(motor: str) -> http.client.HTTPConnection:
    """Socket Unix (caminho) ou o proxy do socket (http://host:porta, só GET /containers/json)."""
    if motor.startswith("http://"):
        alvo = urlsplit(motor)
        return http.client.HTTPConnection(alvo.hostname or "localhost", alvo.port or 80, timeout=5.0)
    return _UnixHTTPConnection(motor)


def engine_containers(sock_path: str, project: str) -> list[dict[str, Any]]:
    filters = quote(json.dumps({"label": [f"com.docker.compose.project={project}"]}))
    conn = _ligacao(sock_path)
    try:
        conn.request("GET", f"/containers/json?all=1&filters={filters}")
        resp = conn.getresponse()
        body = resp.read()
    finally:
        conn.close()
    if resp.status != 200:
        raise RuntimeError(f"motor respondeu {resp.status}")
    data = json.loads(body)
    return data if isinstance(data, list) else []


def sanitize(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for c in raw:
        labels = c.get("Labels") or {}
        status = str(c.get("Status") or "")
        m = _HEALTH.search(status)
        health = {"health: starting": "starting"}.get(m.group(1), m.group(1)) if m else ""
        names = c.get("Names") or []
        image = str(c.get("Image") or "")
        out.append(
            {
                "servico": str(labels.get("com.docker.compose.service") or ""),
                "nome": str(names[0] if names else "").lstrip("/"),
                "imagem": image.split("@", 1)[0],
                "estado": str(c.get("State") or "").lower(),
                "saude": health,
                "estado_texto": status[:80],
                "uma_vez": labels.get("com.docker.compose.oneoff") == "True",
            }
        )
    return sorted(out, key=lambda x: (x["servico"], x["nome"]))


class _State:
    def __init__(self, sock_path: str, project: str) -> None:
        self.sock_path, self.project = sock_path, project
        self.at = 0.0
        self.body = b"[]"

    def get(self) -> bytes:
        if time.monotonic() - self.at > CACHE_S:
            self.body = json.dumps(sanitize(engine_containers(self.sock_path, self.project))).encode()
            self.at = time.monotonic()
        return self.body


def make_handler(state: _State) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "sentinela"
        sys_version = ""

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/containers":
                try:
                    self._send(200, state.get())
                except (OSError, RuntimeError, ValueError) as exc:
                    self._send(502, json.dumps({"erro": f"motor de containers: {exc}"}).encode())
            elif self.path == "/saude":
                self._send(200, b"ok", "text/plain")
            else:
                self._send(404, b'{"erro": "nao existe"}')

        def _deny(self) -> None:
            self._send(405, b'{"erro": "so leitura"}')

        do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = _deny  # noqa: N815

        def log_message(self, fmt: str, *args: Any) -> None:  # sem registo de cada consulta
            return

    return Handler


def main() -> int:
    sock_path = os.environ.get("SENTINELA_MOTOR") or os.environ.get("SENTINELA_SOCKET", "/var/run/docker.sock")
    project = os.environ.get("SENTINELA_PROJETO", "vulnflux-lab")
    port = int(os.environ.get("SENTINELA_PORTA", "2375"))
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", project):
        print("sentinela: SENTINELA_PROJETO inválido", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(_State(sock_path, project)))  # noqa: S104
    print(f"sentinela: projeto {project}, porta {port}", file=sys.stderr, flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
