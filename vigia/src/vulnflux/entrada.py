"""Certificados da entrada (nginx): uma CA interna do SOC e o certificado dos nomes dos serviços.

A CA e as chaves vivem no cofre (caminho "entrada"); o agente do cofre entrega ao nginx só o certificado
e a chave do servidor, em memória. Para usar um certificado da PKI da empresa em vez da CA interna:
./scripts/lab.sh entrada importar (fica no mesmo sítio do cofre).

    python -m vulnflux.entrada emitir DOMINIO   stdin: JSON do caminho "entrada" do cofre (pode vir vazio)
                                                stdout: JSON com ca_cert, ca_key, tls_cert, tls_key
    python -m vulnflux.entrada validar DOMINIO  stdin: JSON {tls_cert, tls_key}; confirma que a chave é do
                                                certificado e que cobre os nomes; stdout: resumo
    python -m vulnflux.entrada info             stdin: JSON {tls_cert}; stdout: emissor, nomes, validade
    python -m vulnflux.entrada local            stdin: JSON {tls_cert}; sai com 0 se cobre localhost

Os nomes cobertos: DOMINIO e *.DOMINIO (vigia.DOMINIO, portal.DOMINIO, …), e localhost/127.0.0.1 para
abrir o Vaultwarden em https://localhost:VW_PORT sem DNS (o browser avisa até confiares na CA interna).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import sys
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERVICOS = {
    "portal": "Portal SOC",
    "vigia": "Vigia",
    "dojo": "DefectDojo",
    "cofre": "Cofre (OpenBao)",
    "vault": "Vaultwarden",
    "atalaia": "Atalaia Cert",
    "docs": "Biblioteca do SOC (BookStack)",
    "manual": "Documentação gerada (MkDocs)",
    "agentes": "Agentes dos servidores (só a API dos agentes)",
}
CA_DIAS = 3650
TLS_DIAS = 397  # o máximo que os browsers aceitam para certificados de servidor
_DOMINIO = re.compile(r"^(?=.{1,200}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")


class EntradaErro(Exception):
    pass


def dominio_valido(d: str) -> str:
    d = (d or "").strip().lower().rstrip(".")
    if not _DOMINIO.match(d):
        raise EntradaErro(f"domínio inválido: {d!r} (ex.: soc.empresa.pt)")
    return d


LOCAL = "localhost"  # o Vaultwarden em https://localhost:VW_PORT no posto do lab (sem DNS nem hosts)


def nomes(dominio: str) -> list[str]:
    return [dominio, f"*.{dominio}", LOCAL]


def _agora() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _pem_key(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()


def _pem_cert(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def ca_nova(organizacao: str = "Adamastor SOC") -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP384R1())
    nome = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organizacao),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{organizacao} · CA interna"),
        ]
    )
    agora = _agora()
    cert = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(nome)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=5))
        .not_valid_after(agora + dt.timedelta(days=CA_DIAS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA384())
    )
    return _pem_cert(cert), _pem_key(key)


def emitir_servidor(dominio: str, ca_cert_pem: str, ca_key_pem: str) -> tuple[str, str]:
    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode())
    ca_key = serialization.load_pem_private_key(ca_key_pem.encode(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    agora = _agora()
    sans: list[x509.GeneralName] = [x509.DNSName(n) for n in nomes(dominio)]
    sans.append(x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"*.{dominio}")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(agora - dt.timedelta(minutes=5))
        .not_valid_after(agora + dt.timedelta(days=TLS_DIAS))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),  # type: ignore[arg-type]
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())  # type: ignore[arg-type]
    )
    # cadeia: servidor + CA (o nginx envia as duas)
    return _pem_cert(cert) + _pem_cert(ca_cert), _pem_key(key)


def _certs(pem: str) -> list[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificates(pem.encode())
    except ValueError as exc:
        raise EntradaErro("certificado PEM inválido") from exc


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return []
    out = [str(n) for n in ext.value.get_values_for_type(x509.DNSName)]
    out += [str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress) if isinstance(ip, ipaddress.IPv4Address)]
    return out


def cobre(cert: x509.Certificate, nome: str) -> bool:
    for san in _sans(cert):
        if san == nome or (san.startswith("*.") and nome.count(".") == san.count(".") and nome.endswith(san[1:])):
            return True
    return False


def validar(dominio: str, tls_cert: str, tls_key: str) -> dict[str, Any]:
    chain = _certs(tls_cert)
    if not chain:
        raise EntradaErro("sem certificado")
    leaf = chain[0]
    try:
        key = serialization.load_pem_private_key(tls_key.encode(), password=None)
    except (ValueError, TypeError) as exc:
        raise EntradaErro("chave privada inválida (PEM sem password)") from exc
    pub = key.public_key()
    if not isinstance(pub, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        raise EntradaErro("tipo de chave não suportado (RSA ou EC)")
    if pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise EntradaErro("a chave privada não é a deste certificado")
    falta = [f"{s}.{dominio}" for s in SERVICOS if not cobre(leaf, f"{s}.{dominio}")]
    if falta:
        raise EntradaErro(f"o certificado não cobre: {', '.join(falta)}")
    if leaf.not_valid_after_utc <= _agora():
        raise EntradaErro("o certificado já expirou")
    return info(tls_cert)


def info(tls_cert: str) -> dict[str, Any]:
    leaf = _certs(tls_cert)[0]
    return {
        "emissor": leaf.issuer.rfc4514_string(),
        "nomes": _sans(leaf),
        "valido_ate": leaf.not_valid_after_utc.date().isoformat(),
        "dias": (leaf.not_valid_after_utc - _agora()).days,
        "sha256": leaf.fingerprint(hashes.SHA256()).hex(":"),
    }


def cobre_local(tls_cert: str) -> bool:
    chain = _certs(tls_cert)
    return bool(chain) and cobre(chain[0], LOCAL)


def emitir(dominio: str, atual: dict[str, str]) -> dict[str, str]:
    """Reutiliza a CA interna que já existir no cofre; emite um certificado novo para o domínio."""
    ca_cert, ca_key = atual.get("ca_cert", ""), atual.get("ca_key", "")
    if not (ca_cert and ca_key):
        ca_cert, ca_key = ca_nova()
    tls_cert, tls_key = emitir_servidor(dominio, ca_cert, ca_key)
    return {"ca_cert": ca_cert, "ca_key": ca_key, "tls_cert": tls_cert, "tls_key": tls_key}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        dados = json.loads(sys.stdin.read() or "{}")
        if args[:1] == ["emitir"] and len(args) == 2:
            print(json.dumps(emitir(dominio_valido(args[1]), dados)))
        elif args[:1] == ["validar"] and len(args) == 2:
            print(json.dumps(validar(dominio_valido(args[1]), dados.get("tls_cert", ""), dados.get("tls_key", ""))))
        elif args[:1] == ["local"]:
            return 0 if cobre_local(dados.get("tls_cert", "")) else 1
        elif args[:1] == ["info"]:
            print(json.dumps(info(dados.get("tls_cert", ""))))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (EntradaErro, ValueError) as exc:
        print(f"entrada: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
