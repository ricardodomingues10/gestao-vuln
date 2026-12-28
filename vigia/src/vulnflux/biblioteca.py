"""Biblioteca do SOC: semeia o BookStack a partir do repositório (privado) de documentação.

    python -m vulnflux.biblioteca semear FONTE [--forcar]   stdin: JSON {url, token_id, token_secret, grupos?}
    python -m vulnflux.biblioteca estado                    stdin: o mesmo JSON; prateleiras, livros, páginas

FONTE é a pasta do repositório de documentação. O ficheiro ``FONTE/biblioteca.toml`` diz que prateleiras e
livros existem e de que pasta vem cada livro. Cada ficheiro ``.md`` é uma página (o título vem do
front matter ``title:``), cada subpasta é um capítulo (título e descrição no ``index.md`` da subpasta,
como uma secção do MkDocs), por ordem do nome. As imagens locais vão para a galeria da página e os
anexos (``anexos = [...]``, por exemplo os .docx) ficam na primeira página do livro.

A mesma pasta é o site MkDocs/Zensical: uma só fonte de Markdown, duas vistas.

Regras (pensadas para pessoas que editam no BookStack):
  - cada página, capítulo e livro semeado leva a etiqueta ``adamastor-origem`` com o caminho na fonte;
  - uma página que alguém alterou no BookStack depois da última sementeira NÃO é substituída (aviso);
    ``--forcar`` substitui na mesma. Nos livros ``gerado = true`` (a referência gerada pelo Adamastor) a
    fonte ganha sempre e as páginas que saíram da fonte são apagadas;
  - páginas, livros e prateleiras criados à mão no BookStack nunca são tocados;
  - os papéis (``[[papel]]``) ligam os grupos da AD (external_auth_id) às permissões de leitura ou edição.

Sem segredos na fonte: o token da API chega pelo stdin, lido do cofre pelo lab.sh.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import requests

TAG_ORIGEM = "adamastor-origem"
TAG_FONTE = "adamastor-fonte"  # hash da fonte (Markdown + imagens) da última sementeira
TAG_ESCRITO = "adamastor-escrito"  # hash do Markdown como ficou no BookStack depois de o escrevermos
TAG_ANEXOS = "adamastor-anexos"

PERMISSOES = {
    "leitura": [
        "bookshelf-view-all",
        "book-view-all",
        "chapter-view-all",
        "page-view-all",
        "comment-create-all",
        "comment-update-own",
        "comment-delete-own",
        "content-export",
        "receive-notifications",
    ],
}
PERMISSOES["edicao"] = [
    *PERMISSOES["leitura"],
    *(f"{t}-{a}-all" for t in ("bookshelf", "book", "chapter", "page") for a in ("create", "update", "delete")),
    *(f"{t}-{a}-all" for t in ("attachment", "image") for a in ("create", "update", "delete")),
    "comment-update-all",
    "comment-delete-all",
    "templates-manage",
    "editor-change",
]

_FRONT = re.compile(r"\A---\n(.*?)\n---\n?", re.S)
_IMG = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")


class BibliotecaErro(Exception):
    pass


# ----------------------------------------------------------------------------------------- fonte


@dataclass
class Pagina:
    origem: str  # caminho relativo à fonte
    titulo: str
    markdown: str
    imagens: dict[str, Path]  # referência no Markdown -> ficheiro
    ordem: int

    @property
    def hash(self) -> str:
        h = hashlib.sha256(self.markdown.encode())
        for ref in sorted(self.imagens):
            h.update(ref.encode() + self.imagens[ref].read_bytes())
        return h.hexdigest()[:16]


@dataclass
class Capitulo:
    origem: str
    titulo: str
    descricao: str
    paginas: list[Pagina]
    ordem: int


@dataclass
class Livro:
    nome: str
    origem: str
    descricao: str
    paginas: list[Pagina]
    capitulos: list[Capitulo]
    anexos: list[Path]
    gerado: bool


@dataclass
class Prateleira:
    nome: str
    descricao: str
    livros: list[Livro]


@dataclass
class Papel:
    nome: str
    descricao: str
    grupo_ad: str
    permissoes: list[str]


@dataclass
class Fonte:
    prateleiras: list[Prateleira]
    papeis: list[Papel] = field(default_factory=list)

    def livros(self) -> Iterable[Livro]:
        for p in self.prateleiras:
            yield from p.livros


def _front(texto: str) -> tuple[dict[str, str], str]:
    m = _FRONT.match(texto)
    if not m:
        return {}, texto
    meta = {}
    for linha in m.group(1).splitlines():
        k, sep, v = linha.partition(":")
        if sep:
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, texto[m.end() :]


def _bonito(nome: str) -> str:
    nome = re.sub(r"^\d+[-_ ]*", "", nome).replace("-", " ").replace("_", " ").strip()
    return nome[:1].upper() + nome[1:]


def ler_pagina(raiz: Path, ficheiro: Path, ordem: int) -> Pagina:
    meta, corpo = _front(ficheiro.read_text(encoding="utf-8"))
    corpo = corpo.lstrip("\n")
    titulo = meta.get("title", "")
    m = re.match(r"# (.+)\n", corpo)
    if m:  # o BookStack mostra o nome da página: o título não se repete no corpo
        titulo = titulo or m.group(1).strip()
        corpo = corpo[m.end() :].lstrip("\n")
    titulo = titulo or _bonito(ficheiro.stem)
    imagens = {}
    for _alt, ref in _IMG.findall(corpo):
        if re.match(r"^[a-z]+:", ref) or ref.startswith("/"):
            continue  # só imagens locais, relativas à página
        alvo = (ficheiro.parent / ref).resolve()
        if not alvo.is_relative_to(raiz.resolve()) or not alvo.is_file():
            raise BibliotecaErro(f"{ficheiro.relative_to(raiz)}: imagem em falta ou fora da fonte: {ref}")
        imagens[ref] = alvo
    return Pagina(ficheiro.relative_to(raiz).as_posix(), titulo, corpo.rstrip() + "\n", imagens, ordem)


def _ficheiros(pasta: Path) -> list[Path]:
    """Páginas (.md) e capítulos (subpastas com .md) por ordem do nome; pastas de imagens ficam de fora."""
    return sorted(
        p
        for p in pasta.iterdir()
        if not p.name.startswith((".", "_"))
        and ((p.is_dir() and any(p.glob("*.md"))) or (p.is_file() and p.suffix == ".md"))
    )


def ler_fonte(raiz: Path) -> Fonte:
    raiz = raiz.resolve()
    cfg_path = raiz / "biblioteca.toml"
    if not cfg_path.is_file():
        raise BibliotecaErro(f"falta {cfg_path}")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    prateleiras = []
    for pr in cfg.get("prateleira", []):
        livros = []
        for lv in pr.get("livro", []):
            pasta = raiz / lv["pasta"]
            if not pasta.is_dir():
                raise BibliotecaErro(f"livro {lv['nome']!r}: falta a pasta {lv['pasta']}")
            paginas, capitulos = [], []
            for i, item in enumerate(_ficheiros(pasta)):
                if item.is_dir():
                    titulo, descricao = _bonito(item.name), ""
                    cap_md = item / "index.md"
                    if cap_md.is_file():
                        meta, corpo = _front(cap_md.read_text(encoding="utf-8"))
                        titulo = meta.get("title", titulo)
                        descricao = re.sub(r"^# .*\n", "", corpo.strip() + "\n").strip()
                    pags = [
                        ler_pagina(raiz, f, j)
                        for j, f in enumerate(_ficheiros(item))
                        if f.is_file() and f.name != "index.md"
                    ]
                    capitulos.append(Capitulo(item.relative_to(raiz).as_posix(), titulo, descricao, pags, i))
                else:
                    paginas.append(ler_pagina(raiz, item, i))
            anexos = []
            for a in lv.get("anexos", []):
                f = (raiz / a).resolve()
                if not f.is_relative_to(raiz) or not f.is_file():
                    raise BibliotecaErro(f"livro {lv['nome']!r}: anexo em falta: {a}")
                anexos.append(f)
            if anexos and not (paginas or any(c.paginas for c in capitulos)):
                raise BibliotecaErro(f"livro {lv['nome']!r}: os anexos precisam de pelo menos uma página")
            livros.append(
                Livro(
                    lv["nome"],
                    pasta.relative_to(raiz).as_posix(),
                    lv.get("descricao", ""),
                    paginas,
                    capitulos,
                    anexos,
                    bool(lv.get("gerado", False)),
                )
            )
        prateleiras.append(Prateleira(pr["nome"], pr.get("descricao", ""), livros))
    papeis = []
    for p in cfg.get("papel", []):
        perm = p.get("permissoes", "leitura")
        if perm not in PERMISSOES:
            raise BibliotecaErro(f"papel {p['nome']!r}: permissoes tem de ser {' ou '.join(PERMISSOES)}")
        papeis.append(Papel(p["nome"], p.get("descricao", ""), p.get("grupo_ad", ""), PERMISSOES[perm]))
    return Fonte(prateleiras, papeis)


# ------------------------------------------------------------------------------------------- API


class Api(Protocol):
    def listar(self, recurso: str, **filtros: Any) -> list[dict[str, Any]]: ...
    def ler(self, recurso: str, ident: int) -> dict[str, Any]: ...
    def criar(self, recurso: str, dados: dict[str, Any]) -> dict[str, Any]: ...
    def atualizar(self, recurso: str, ident: int, dados: dict[str, Any]) -> dict[str, Any]: ...
    def apagar(self, recurso: str, ident: int) -> None: ...
    def enviar(self, recurso: str, campos: dict[str, Any], ficheiro: tuple[str, bytes], nome_campo: str) -> dict: ...


def _progresso(msg: str) -> None:
    """Progresso no stderr (a sementeira faz centenas de pedidos; o relatório só sai no fim)."""
    if os.environ.get("BIBLIOTECA_SILENCIO") != "1":
        print(f"biblioteca: {msg}…", file=sys.stderr, flush=True)


class BookStack:
    """Cliente mínimo da API REST do BookStack (Authorization: Token id:segredo)."""

    def __init__(self, url: str, token_id: str, token_secret: str, timeout: float = 30) -> None:
        if not (url and token_id and token_secret):
            raise BibliotecaErro("faltam o url ou o token da API do BookStack")
        self.base = url.rstrip("/") + "/api/"
        self.s = requests.Session()
        self.s.headers["Authorization"] = f"Token {token_id}:{token_secret}"
        self.s.headers["Accept"] = "application/json"
        self.timeout = timeout

    def _pedido(self, metodo: str, caminho: str, **kw: Any) -> Any:
        for tentativa in range(6):
            r = self.s.request(metodo, self.base + caminho, timeout=self.timeout, **kw)
            if r.status_code == 429 and tentativa < 5:  # limite de pedidos por minuto da API
                espera = min(60, int(r.headers.get("Retry-After", "5") or 5))
                _progresso(f"limite de pedidos da API do BookStack: a aguardar {espera}s")
                time.sleep(espera)
                continue
            if r.status_code >= 400:
                try:
                    msg = r.json().get("error", {}).get("message") or r.text[:300]
                except ValueError:
                    msg = r.text[:300]
                raise BibliotecaErro(f"{metodo} /api/{caminho}: HTTP {r.status_code} {msg}")
            return r.json() if r.content else None
        raise BibliotecaErro(f"{metodo} /api/{caminho}: demasiados pedidos")

    def listar(self, recurso: str, **filtros: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        params: dict[str, Any] = {f"filter[{k}]": v for k, v in filtros.items()}
        while True:
            params.update(count=500, offset=len(out))
            d = self._pedido("GET", recurso, params=params)
            out += d.get("data", [])
            if len(out) >= d.get("total", 0) or not d.get("data"):
                return out

    def ler(self, recurso: str, ident: int) -> dict[str, Any]:
        return self._pedido("GET", f"{recurso}/{ident}")

    def criar(self, recurso: str, dados: dict[str, Any]) -> dict[str, Any]:
        return self._pedido("POST", recurso, json=dados)

    def atualizar(self, recurso: str, ident: int, dados: dict[str, Any]) -> dict[str, Any]:
        return self._pedido("PUT", f"{recurso}/{ident}", json=dados)

    def apagar(self, recurso: str, ident: int) -> None:
        self._pedido("DELETE", f"{recurso}/{ident}")

    def enviar(self, recurso: str, campos: dict[str, Any], ficheiro: tuple[str, bytes], nome_campo: str) -> dict:
        return self._pedido("POST", recurso, data=campos, files={nome_campo: ficheiro})


# ---------------------------------------------------------------------------------------- semear


def _norm(md: str | None) -> str:
    return (md or "").replace("\r\n", "\n").strip()


def _h(texto: str) -> str:
    return hashlib.sha256(_norm(texto).encode()).hexdigest()[:16]


def _tags(obj: dict[str, Any]) -> dict[str, str]:
    return {t.get("name", ""): t.get("value", "") for t in obj.get("tags") or []}


def _com_tags(atuais: list[dict[str, Any]] | None, novas: dict[str, str]) -> list[dict[str, str]]:
    """Mantém as etiquetas das pessoas e põe as nossas por cima."""
    fica = [{"name": t["name"], "value": t.get("value", "")} for t in atuais or [] if t.get("name") not in novas]
    return fica + [{"name": k, "value": v} for k, v in novas.items()]


@dataclass
class Relatorio:
    criados: list[str] = field(default_factory=list)
    atualizados: list[str] = field(default_factory=list)
    iguais: int = 0
    mantidos: list[str] = field(default_factory=list)  # editados no BookStack: não substituídos
    apagados: list[str] = field(default_factory=list)

    def linhas(self) -> list[str]:
        out = [
            f"criados: {len(self.criados)} · atualizados: {len(self.atualizados)} · sem alterações: {self.iguais}"
            + (f" · apagados: {len(self.apagados)}" if self.apagados else "")
        ]
        out += [f"  + {x}" for x in self.criados]
        out += [f"  ~ {x}" for x in self.atualizados]
        out += [f"  - {x}" for x in self.apagados]
        out += [f"  ! {x}: alterada no BookStack, não substituída (--forcar para substituir)" for x in self.mantidos]
        return out


class Semeador:
    def __init__(self, api: Api, fonte: Fonte, forcar: bool = False, grupos: dict[str, str] | None = None) -> None:
        self.api, self.fonte, self.forcar = api, fonte, forcar
        self.grupos = grupos or {}
        self.rel = Relatorio()

    # -- livros, capítulos, prateleiras
    def _livro(self, lv: Livro) -> dict[str, Any]:
        achado = None
        for b in self.api.listar("books", name=lv.nome):
            b = self.api.ler("books", b["id"])
            if _tags(b).get(TAG_ORIGEM) in (lv.origem, None):
                achado = b
                break
        dados = {"name": lv.nome, "description": lv.descricao}
        if achado is None:
            dados["tags"] = [{"name": TAG_ORIGEM, "value": lv.origem}]
            achado = self.api.criar("books", dados)
            self.rel.criados.append(f"livro {lv.nome}")
        elif _tags(achado).get(TAG_ORIGEM) != lv.origem or (achado.get("description") or "") != lv.descricao:
            dados["tags"] = _com_tags(achado.get("tags"), {TAG_ORIGEM: lv.origem})
            achado = self.api.atualizar("books", achado["id"], dados)
        return achado

    def _capitulo(self, livro_id: int, cap: Capitulo, existentes: list[dict[str, Any]]) -> dict[str, Any]:
        for c in existentes:
            if _tags(c).get(TAG_ORIGEM) == cap.origem:
                if (c.get("name"), c.get("priority"), c.get("description") or "") != (
                    cap.titulo,
                    cap.ordem,
                    cap.descricao,
                ):
                    c = self.api.atualizar(
                        "chapters",
                        c["id"],
                        {
                            "name": cap.titulo,
                            "description": cap.descricao,
                            "priority": cap.ordem,
                            "tags": c.get("tags"),
                        },
                    )
                return c
        c = self.api.criar(
            "chapters",
            {
                "book_id": livro_id,
                "name": cap.titulo,
                "description": cap.descricao,
                "priority": cap.ordem,
                "tags": [{"name": TAG_ORIGEM, "value": cap.origem}],
            },
        )
        self.rel.criados.append(f"capítulo {cap.titulo}")
        return c

    def _prateleira(self, pr: Prateleira, ids: list[int]) -> None:
        achadas = self.api.listar("shelves", name=pr.nome)
        if not achadas:
            self.api.criar("shelves", {"name": pr.nome, "description": pr.descricao, "books": ids})
            self.rel.criados.append(f"prateleira {pr.nome}")
            return
        sh = self.api.ler("shelves", achadas[0]["id"])
        atuais = [b["id"] for b in sh.get("books") or []]
        juntos = atuais + [i for i in ids if i not in atuais]  # os livros postos à mão ficam
        if juntos != atuais or (sh.get("description") or "") != pr.descricao:
            self.api.atualizar("shelves", sh["id"], {"name": pr.nome, "description": pr.descricao, "books": juntos})

    # -- páginas
    def _imagens(self, page_id: int, pag: Pagina) -> str:
        """Envia as imagens locais para a galeria da página (uma vez por conteúdo) e troca os endereços."""
        if not pag.imagens:
            return pag.markdown
        existentes = {i.get("name"): i for i in self.api.listar("image-gallery", uploaded_to=page_id)}
        md = pag.markdown
        for ref, f in pag.imagens.items():
            data = f.read_bytes()
            nome = f"{f.stem}-{hashlib.sha256(data).hexdigest()[:8]}{f.suffix}"
            img = existentes.get(nome) or self.api.enviar(
                "image-gallery", {"type": "gallery", "uploaded_to": page_id, "name": nome}, (nome, data), "image"
            )
            md = md.replace(f"]({ref})", f"]({img['url']})")
        return md

    def _escrever(self, pid: int, pag: Pagina, tags_atuais: list[dict[str, Any]] | None, extra: dict[str, Any]) -> None:
        md = self._imagens(pid, pag)
        tags = _com_tags(tags_atuais, {TAG_ORIGEM: pag.origem, TAG_FONTE: pag.hash})
        self.api.atualizar(
            "pages", pid, {"name": pag.titulo, "markdown": md, "priority": pag.ordem, "tags": tags, **extra}
        )
        escrito = _h(self.api.ler("pages", pid).get("markdown"))
        tags = _com_tags(tags, {TAG_ESCRITO: escrito})
        self.api.atualizar("pages", pid, {"tags": tags})

    def _pagina(self, pag: Pagina, onde: dict[str, Any], existentes: dict[str, dict[str, Any]], gerado: bool) -> int:
        atual = existentes.pop(pag.origem, None)
        if atual is None:
            criado = self.api.criar(
                "pages",
                {
                    **onde,
                    "name": pag.titulo,
                    "markdown": pag.markdown if not pag.imagens else "…",
                    "priority": pag.ordem,
                },
            )
            self._escrever(criado["id"], pag, criado.get("tags"), {})
            self.rel.criados.append(f"página {pag.origem}")
            return criado["id"]
        t = _tags(atual)
        mexida = _h(atual.get("markdown")) != t.get(TAG_ESCRITO)  # alguém a alterou no BookStack
        igual = t.get(TAG_FONTE) == pag.hash
        if igual and (not mexida or not (gerado or self.forcar)):
            self.rel.iguais += 1
            if (atual.get("chapter_id") or 0) != (onde.get("chapter_id") or 0):  # mudou de capítulo na fonte
                self.api.atualizar("pages", atual["id"], onde)
            return atual["id"]
        if mexida and not (gerado or self.forcar):
            self.rel.mantidos.append(pag.origem)
            return atual["id"]
        self._escrever(atual["id"], pag, atual.get("tags"), onde)
        self.rel.atualizados.append(f"página {pag.origem}")
        return atual["id"]

    def _anexos(self, page_id: int, lv: Livro) -> None:
        if not lv.anexos:
            return
        h = hashlib.sha256()
        for f in lv.anexos:
            h.update(f.name.encode() + f.read_bytes())
        digest = h.hexdigest()[:16]
        page = self.api.ler("pages", page_id)
        if _tags(page).get(TAG_ANEXOS) == digest:
            return
        nomes = {f.name for f in lv.anexos}
        for a in self.api.listar("attachments", uploaded_to=page_id):
            if a.get("name") in nomes:
                self.api.apagar("attachments", a["id"])
        for f in lv.anexos:
            self.api.enviar("attachments", {"name": f.name, "uploaded_to": page_id}, (f.name, f.read_bytes()), "file")
        self.api.atualizar("pages", page_id, {"tags": _com_tags(page.get("tags"), {TAG_ANEXOS: digest})})
        self.rel.atualizados.append(f"anexos de {lv.nome} ({', '.join(sorted(nomes))})")

    def _semear_livro(self, lv: Livro) -> int:
        livro = self._livro(lv)
        bid = livro["id"]
        capitulos = [self.api.ler("chapters", c["id"]) for c in self.api.listar("chapters", book_id=bid)]
        existentes: dict[str, dict[str, Any]] = {}
        for p in self.api.listar("pages", book_id=bid):
            full = self.api.ler("pages", p["id"])
            origem = _tags(full).get(TAG_ORIGEM)
            if origem:
                existentes[origem] = full
        primeira = None
        for pag in lv.paginas:
            pid = self._pagina(pag, {"book_id": bid}, existentes, lv.gerado)
            primeira = primeira or pid
        for cap in lv.capitulos:
            c = self._capitulo(bid, cap, capitulos)
            for pag in cap.paginas:
                pid = self._pagina(pag, {"chapter_id": c["id"]}, existentes, lv.gerado)
                primeira = primeira or pid
        if primeira:
            self._anexos(primeira, lv)
        if lv.gerado:  # na referência gerada, o que saiu da fonte sai do BookStack
            for origem, p in existentes.items():
                self.api.apagar("pages", p["id"])
                self.rel.apagados.append(f"página {origem}")
        return bid

    def _papeis(self) -> None:
        for p in self.fonte.papeis:
            grupo = self.grupos.get(p.nome, p.grupo_ad)
            dados = {
                "display_name": p.nome,
                "description": p.descricao,
                "external_auth_id": grupo,
                "permissions": p.permissoes,
            }
            achados = [r for r in self.api.listar("roles") if r.get("display_name") == p.nome]
            if not achados:
                self.api.criar("roles", dados)
                self.rel.criados.append(f"papel {p.nome}" + (f" (grupo {grupo})" if grupo else ""))
                continue
            atual = self.api.ler("roles", achados[0]["id"])
            if (
                set(atual.get("permissions") or []) != set(p.permissoes)
                or (atual.get("external_auth_id") or "") != grupo
                or (atual.get("description") or "") != p.descricao
            ):
                self.api.atualizar("roles", atual["id"], dados)
                self.rel.atualizados.append(f"papel {p.nome}")

    def semear(self) -> Relatorio:
        _progresso("papéis")
        self._papeis()
        for pr in self.fonte.prateleiras:
            ids = []
            for lv in pr.livros:
                _progresso(f"{pr.nome} / {lv.nome}")
                ids.append(self._semear_livro(lv))
            self._prateleira(pr, ids)
        return self.rel


def estado(api: Api) -> dict[str, int]:
    return {r: len(api.listar(r)) for r in ("shelves", "books", "chapters", "pages", "attachments")}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        cfg = json.loads(sys.stdin.read() or "{}")
        api = BookStack(cfg.get("url", ""), cfg.get("token_id", ""), cfg.get("token_secret", ""))
        if args[:1] == ["semear"] and len(args) in (2, 3):
            fonte = ler_fonte(Path(args[1]))
            rel = Semeador(api, fonte, forcar="--forcar" in args, grupos=cfg.get("grupos") or {}).semear()
            print("\n".join(rel.linhas()))
        elif args[:1] == ["estado"]:
            print(" · ".join(f"{k}: {v}" for k, v in estado(api).items()))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (BibliotecaErro, requests.RequestException, tomllib.TOMLDecodeError, KeyError, ValueError) as exc:
        print(f"biblioteca: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
