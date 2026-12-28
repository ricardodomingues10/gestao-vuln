"""Cliente mínimo do Vaultwarden (API do Bitwarden) para o lab.sh: conta, organização e itens.

O Vaultwarden não vê os segredos: tudo é cifrado no cliente (aqui), como faz o cofre web. Este módulo
implementa só o necessário do protocolo do Bitwarden, sem o CLI oficial (Node, com um histórico recente
de pacote comprometido no npm):

    chave mestra   = PBKDF2-SHA256(password mestra, email, iterações)      (Argon2id se a conta o usar)
    hash de login  = PBKDF2-SHA256(chave mestra, password mestra, 1)
    chave esticada = HKDF-Expand(chave mestra, "enc") ‖ HKDF-Expand(chave mestra, "mac")
    EncString 2    = "2." iv | AES-256-CBC(dados) | HMAC-SHA256(mac, iv ‖ cifrado)
    EncString 4    = "4." RSA-OAEP-SHA1(chave da organização, chave pública do utilizador)

Comandos (tudo o que é secreto entra por stdin, em JSON; nada em argumentos nem em disco):

    python -m vulnflux.vaultwarden registar     {"email", "senha"}
    python -m vulnflux.vaultwarden organizacao  {"email", "senha", "organizacao", "colecao"}
    python -m vulnflux.vaultwarden guardar      {"email", "senha", "organizacao", "colecao",
                                                 "itens": [{"nome", "utilizador", "password", "notas"}]}
    python -m vulnflux.vaultwarden listar       {"email", "senha", "organizacao"}   → nomes (sem valores)
    python -m vulnflux.vaultwarden ler          {"email", "senha", "organizacao", "nome"} → a password

VW_URL (por omissão http://vaultwarden) diz onde está o servidor.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
import uuid
from dataclasses import dataclass
from typing import Any

import requests
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

PBKDF2_ITERACOES = 600_000
DEVICE_TYPE = 14  # CLI (Linux)


class VaultwardenErro(Exception):
    pass


# ------------------------------------------------------------------------------------------- cripto
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


@dataclass(frozen=True)
class Chave:
    """Chave simétrica do Bitwarden: 32 bytes de cifra + 32 de MAC."""

    enc: bytes
    mac: bytes

    @classmethod
    def de_bytes(cls, data: bytes) -> Chave:
        if len(data) != 64:
            raise VaultwardenErro("chave simétrica com tamanho inesperado")
        return cls(data[:32], data[32:])

    @classmethod
    def nova(cls) -> Chave:
        return cls.de_bytes(os.urandom(64))

    def bytes(self) -> bytes:
        return self.enc + self.mac


def chave_mestra(senha: str, email: str, kdf: dict[str, Any]) -> bytes:
    tipo = int(kdf.get("kdf", 0) or 0)
    salt = email.strip().lower().encode()
    if tipo == 0:
        return hashlib.pbkdf2_hmac("sha256", senha.encode(), salt, int(kdf.get("kdfIterations") or PBKDF2_ITERACOES))
    if tipo == 1:
        try:
            from argon2.low_level import Type, hash_secret_raw
        except ImportError as exc:
            raise VaultwardenErro("a conta usa Argon2id: falta o pacote argon2-cffi") from exc
        return hash_secret_raw(
            senha.encode(),
            hashlib.sha256(salt).digest(),
            time_cost=int(kdf["kdfIterations"]),
            memory_cost=int(kdf["kdfMemory"]) * 1024,
            parallelism=int(kdf["kdfParallelism"]),
            hash_len=32,
            type=Type.ID,
        )
    raise VaultwardenErro(f"KDF {tipo} não suportado")


def hash_login(master: bytes, senha: str) -> str:
    return _b64(hashlib.pbkdf2_hmac("sha256", master, senha.encode(), 1))


def esticar(master: bytes) -> Chave:
    def expand(info: bytes) -> bytes:
        return HKDFExpand(algorithm=hashes.SHA256(), length=32, info=info).derive(master)

    return Chave(expand(b"enc"), expand(b"mac"))


def cifrar(dados: bytes, chave: Chave) -> str:
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    plano = padder.update(dados) + padder.finalize()
    enc = Cipher(algorithms.AES(chave.enc), modes.CBC(iv)).encryptor()
    ct = enc.update(plano) + enc.finalize()
    mac = hmac.new(chave.mac, iv + ct, hashlib.sha256).digest()
    return f"2.{_b64(iv)}|{_b64(ct)}|{_b64(mac)}"


def decifrar(enc_string: str, chave: Chave) -> bytes:
    tipo, _, resto = enc_string.partition(".")
    if tipo != "2":
        raise VaultwardenErro(f"EncString do tipo {tipo} não suportada")
    iv_b, ct_b, mac_b = (_unb64(x) for x in resto.split("|"))
    esperado = hmac.new(chave.mac, iv_b + ct_b, hashlib.sha256).digest()
    if not hmac.compare_digest(esperado, mac_b):
        raise VaultwardenErro("MAC inválido (password mestra errada ou dados alterados)")
    dec = Cipher(algorithms.AES(chave.enc), modes.CBC(iv_b)).decryptor()
    plano = dec.update(ct_b) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(plano) + unpadder.finalize()


def cifrar_txt(texto: str | None, chave: Chave) -> str | None:
    return None if texto is None else cifrar(texto.encode(), chave)


def rsa_cifrar(dados: bytes, publica_der: bytes) -> str:
    pub = serialization.load_der_public_key(publica_der)
    if not isinstance(pub, rsa.RSAPublicKey):
        raise VaultwardenErro("chave pública que não é RSA")
    ct = pub.encrypt(dados, rsa_padding.OAEP(mgf=rsa_padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))  # noqa: S303 - o protocolo do Bitwarden usa OAEP-SHA1
    return f"4.{_b64(ct)}"


def rsa_decifrar(enc_string: str, privada_der: bytes) -> bytes:
    tipo, _, resto = enc_string.partition(".")
    if tipo not in ("4", "6"):
        raise VaultwardenErro(f"EncString assimétrica do tipo {tipo} não suportada")
    priv = serialization.load_der_private_key(privada_der, password=None)
    if not isinstance(priv, rsa.RSAPrivateKey):
        raise VaultwardenErro("chave privada que não é RSA")
    return priv.decrypt(
        _unb64(resto.split("|")[0]),
        rsa_padding.OAEP(mgf=rsa_padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),  # noqa: S303
    )


def par_rsa(chave: Chave) -> tuple[str, str]:
    """(chave pública SPKI em base64, chave privada PKCS8 cifrada com a chave simétrica)."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_der = priv.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_der = priv.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return _b64(pub_der), cifrar(priv_der, chave)


# ------------------------------------------------------------------------------------------- cliente
class Vaultwarden:
    def __init__(self, url: str, timeout: float = 20) -> None:
        self.url = url.rstrip("/")
        self.http = requests.Session()
        self.timeout = timeout
        self.token = ""
        self.chave: Chave | None = None
        self.privada: bytes | None = None

    def _req(self, method: str, path: str, **kw: Any) -> Any:
        headers = kw.pop("headers", {})
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        r = self.http.request(method, self.url + path, headers=headers, timeout=self.timeout, **kw)
        if r.status_code >= 400:
            try:
                msg = r.json().get("message") or r.json().get("error_description") or r.text[:200]
            except ValueError:
                msg = r.text[:200]
            raise VaultwardenErro(f"{method} {path}: HTTP {r.status_code} {msg}")
        return r.json() if r.content else None

    def prelogin(self, email: str) -> dict[str, Any]:
        for path in ("/identity/accounts/prelogin", "/api/accounts/prelogin"):
            try:
                return self._req("POST", path, json={"email": email})
            except VaultwardenErro as exc:
                if "HTTP 404" not in str(exc):
                    raise
        raise VaultwardenErro("prelogin não encontrado")

    def registar(self, email: str, senha: str, nome: str = "") -> None:
        if len(senha) < 12:
            raise VaultwardenErro("a password mestra tem de ter pelo menos 12 caracteres")
        kdf = {"kdf": 0, "kdfIterations": PBKDF2_ITERACOES}
        master = chave_mestra(senha, email, kdf)
        user_key = Chave.nova()
        pub, priv_enc = par_rsa(user_key)
        body = {
            "email": email.strip().lower(),
            "name": nome or email.split("@")[0],
            "masterPasswordHash": hash_login(master, senha),
            "masterPasswordHint": None,
            "key": cifrar(user_key.bytes(), esticar(master)),
            "kdf": 0,
            "kdfIterations": PBKDF2_ITERACOES,
            "keys": {"publicKey": pub, "encryptedPrivateKey": priv_enc},
        }
        last: VaultwardenErro | None = None
        for path in ("/identity/accounts/register", "/api/accounts/register"):
            try:
                self._req("POST", path, json=body)
                return
            except VaultwardenErro as exc:
                last = exc
                if "HTTP 404" not in str(exc):
                    raise
        raise last or VaultwardenErro("registo não disponível")

    def entrar(self, email: str, senha: str) -> None:
        email = email.strip().lower()
        kdf = self.prelogin(email)
        master = chave_mestra(senha, email, kdf)
        form = {
            "grant_type": "password",
            "username": email,
            "password": hash_login(master, senha),
            "scope": "api offline_access",
            "client_id": "cli",
            "deviceType": str(DEVICE_TYPE),
            "deviceIdentifier": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"adamastor-soc/{email}")),
            "deviceName": "adamastor-soc",
        }
        try:
            r = self._req("POST", "/identity/connect/token", data=form)
        except VaultwardenErro as exc:
            raise VaultwardenErro(f"login recusado ({exc})") from exc
        self.token = r["access_token"]
        self.chave = Chave.de_bytes(decifrar(r["Key"], esticar(master)))
        self.privada = decifrar(r["PrivateKey"], self.chave) if r.get("PrivateKey") else None

    def sync(self) -> dict[str, Any]:
        return self._req("GET", "/api/sync?excludeDomains=true")

    def chave_org(self, org: dict[str, Any]) -> Chave:
        if not self.privada:
            raise VaultwardenErro("a conta não tem par de chaves")
        return Chave.de_bytes(rsa_decifrar(org["key"], self.privada))

    def organizacao(self, nome: str, *, criar: bool = False, colecao: str = "SOC") -> tuple[dict[str, Any], Chave]:
        data = self.sync()
        for org in data.get("profile", {}).get("organizations", []):
            if org.get("name") == nome:
                return org, self.chave_org(org)
        if not criar:
            raise VaultwardenErro(f"a organização '{nome}' não existe nesta conta")
        org_key = Chave.nova()
        profile = data["profile"]
        if not self.privada:
            raise VaultwardenErro("a conta não tem par de chaves")
        priv = serialization.load_der_private_key(self.privada, password=None)
        pub_user = priv.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        org_pub, org_priv = par_rsa(org_key)
        self._req(
            "POST",
            "/api/organizations",
            json={
                "name": nome,
                "billingEmail": profile["email"],
                "collectionName": cifrar_txt(colecao, org_key),
                "key": rsa_cifrar(org_key.bytes(), pub_user),
                "keys": {"publicKey": org_pub, "encryptedPrivateKey": org_priv},
                "planType": 0,
            },
        )
        return self.organizacao(nome)

    def colecao(self, org: dict[str, Any], chave: Chave, nome: str) -> str:
        data = self.sync()
        for col in data.get("collections", []):
            if col.get("organizationId") == org["id"] and decifrar(col["name"], chave).decode() == nome:
                return str(col["id"])
        r = self._req(
            "POST",
            f"/api/organizations/{org['id']}/collections",
            json={"name": cifrar_txt(nome, chave), "groups": [], "users": []},
        )
        return str(r["id"])

    def itens(self, org: dict[str, Any], chave: Chave) -> list[tuple[str, dict[str, Any]]]:
        out = []
        for c in self.sync().get("ciphers", []):
            if c.get("organizationId") == org["id"] and not c.get("deletedDate"):
                out.append((decifrar(c["name"], chave).decode(), c))
        return out

    def guardar(self, org: dict[str, Any], chave: Chave, col_id: str, item: dict[str, Any]) -> str:
        cipher = {
            "type": 1,
            "organizationId": org["id"],
            "name": cifrar_txt(item["nome"], chave),
            "notes": cifrar_txt(item.get("notas"), chave),
            "favorite": False,
            "reprompt": 1 if item.get("reprompt", True) else 0,  # pede a password mestra para ver
            "login": {
                "username": cifrar_txt(item.get("utilizador"), chave),
                "password": cifrar_txt(item.get("password"), chave),
                "uris": None,
            },
            "fields": None,
        }
        existente = next((c for n, c in self.itens(org, chave) if n == item["nome"]), None)
        if existente:
            self._req("PUT", f"/api/ciphers/{existente['id']}", json={**cipher, "collectionIds": [col_id]})
            return "atualizado"
        self._req("POST", "/api/ciphers/create", json={"cipher": cipher, "collectionIds": [col_id]})
        return "criado"


# ------------------------------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = args[0]
    try:
        p = json.loads(sys.stdin.read() or "{}")
        vw = Vaultwarden(os.environ.get("VW_URL", "http://vaultwarden"))
        if cmd == "registar":
            vw.registar(p["email"], p["senha"], p.get("nome", ""))
            print("conta criada")
            return 0
        vw.entrar(p["email"], p["senha"])
        if cmd == "organizacao":
            org, chave = vw.organizacao(p["organizacao"], criar=True, colecao=p.get("colecao", "SOC"))
            vw.colecao(org, chave, p.get("colecao", "SOC"))
            print(f"organização '{org['name']}' pronta")
        elif cmd == "guardar":
            org, chave = vw.organizacao(p["organizacao"], criar=True, colecao=p.get("colecao", "SOC"))
            col = vw.colecao(org, chave, p.get("colecao", "SOC"))
            for item in p.get("itens", []):
                print(f"{vw.guardar(org, chave, col, item)}: {item['nome']}")
        elif cmd == "listar":
            org, chave = vw.organizacao(p["organizacao"])
            for nome, _ in vw.itens(org, chave):
                print(nome)
        elif cmd == "ler":
            org, chave = vw.organizacao(p["organizacao"])
            c = next((c for n, c in vw.itens(org, chave) if n == p["nome"]), None)
            if c is None:
                raise VaultwardenErro(f"sem o item '{p['nome']}'")
            print(decifrar(c["login"]["password"], chave).decode())
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (VaultwardenErro, requests.RequestException, KeyError, ValueError) as exc:
        print(f"vaultwarden: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
