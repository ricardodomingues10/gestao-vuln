"""Validação e normalização de hosts (formulário e importação em lote).

O nome canónico é o hostname em minúsculas, sem esquema, porta nem caminho. É ele
que liga as fontes no DefectDojo, por isso tem de ser estável e único:
"https://WWW.exemplo.pt/noticias" e "www.exemplo.pt" são o mesmo host.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from vulnflux.models import Host
from vulnflux.risk.context import (
    CRITICALITY,
    DATA_CLASS,
    DEFAULT_CRITICALITY,
    DEFAULT_DATA_CLASS,
    DEFAULT_EXPOSURE,
    EXPOSURE,
    normalize,
)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TAG = re.compile(r"^[\w.-]{1,40}$")


class HostValidationError(ValueError):
    def __init__(self, errors: dict[str, str]) -> None:
        super().__init__("; ".join(f"{k}: {v}" for k, v in errors.items()))
        self.errors = errors


def _valid_hostname(name: str, curto: bool = False) -> bool:
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    if len(name) > 253 or ("." not in name and not curto):
        return False
    return all(_LABEL.match(label) for label in name.split("."))


def normalize_name(value: str, curto: bool = False) -> str:
    """Hostname canónico. `curto`: aceita um nome sem domínio (servidores só registados, como estão na CMDB)."""
    raw = (value or "").strip().lower()
    if not raw:
        raise ValueError("obrigatório")
    if "://" in raw:
        raw = urlsplit(raw).hostname or ""
    else:
        raw = raw.split("/", 1)[0]
        # host:porta (mas não IPv6 entre parênteses retos)
        if raw.count(":") == 1:
            raw = raw.split(":", 1)[0]
    raw = raw.strip("[]").rstrip(".")
    if not _valid_hostname(raw, curto):
        raise ValueError(f"'{value}' não é um hostname ou IP válido")
    return raw


def normalize_url(value: str | None) -> str | None:
    raw = (value or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https"):
        raise ValueError("só http:// ou https://")
    if not parts.hostname or not _valid_hostname(parts.hostname.rstrip(".")):
        raise ValueError(f"'{value}' não tem um hostname válido")
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, parts.query, ""))


def normalize_target(value: str | None) -> str | None:
    raw = (value or "").strip()
    if not raw:
        return None
    # Greenbone aceita hostname, IP ou CIDR; validamos os dois primeiros e CIDR.
    try:
        ipaddress.ip_network(raw, strict=False)
        return raw
    except ValueError:
        pass
    short = raw.lower().rstrip(".")
    if "." not in short and _LABEL.match(short):
        return short  # nome curto da rede local / serviço do compose (ex.: alvo-vulneravel)
    return normalize_name(raw)


def parse_tags(value: str | list[str] | None) -> list[str]:
    if not value:
        return []
    items = value if isinstance(value, list) else re.split(r"[,\s]+", value)
    tags: list[str] = []
    for item in items:
        tag = item.strip().lower()
        if not tag:
            continue
        if not _TAG.match(tag):
            raise ValueError(f"etiqueta inválida: '{item}'")
        if tag not in tags:
            tags.append(tag)
    return tags


def _truthy(value: object) -> bool:
    return str(value).lower() in ("1", "true", "on", "yes", "sim")


def host_from_form(form: dict[str, object], existing: Host | None = None) -> Host:
    """Constrói um Host a partir dos campos do formulário, com erros por campo."""
    errors: dict[str, str] = {}

    def take(key: str) -> str:
        value = form.get(key)
        return str(value).strip() if value is not None else ""

    url = name = target = None
    tags: list[str] = []
    passivo = _truthy(form["passivo"]) if "passivo" in form else (existing.passivo if existing else False)
    try:
        url = normalize_url(take("url"))
    except ValueError as exc:
        errors["url"] = str(exc)
    name_input = take("name") or (url or "")
    try:
        # um servidor registado com o nome curto da CMDB mantém-no quando passa a ser testado (com um alvo)
        curto_ok = passivo or bool(existing and existing.passivo and "." not in existing.name)
        name = normalize_name(name_input, curto=curto_ok)
    except ValueError as exc:
        # Com um URL inválido, o erro já aparece no campo do URL.
        if take("name") or "url" not in errors:
            errors["name"] = str(exc) if name_input else "indica um nome ou um URL"
    try:
        target = normalize_target(take("scan_target"))
    except ValueError as exc:
        errors["scan_target"] = str(exc)
    try:
        tags = parse_tags(take("tags"))
    except ValueError as exc:
        errors["tags"] = str(exc)

    wpscan = _truthy(form.get("wpscan_enabled"))
    greenbone = _truthy(form.get("greenbone_enabled"))
    if wpscan and not url and "url" not in errors:
        errors["url"] = "o WPScan precisa de um URL"
    server = _server_fields(form, existing, errors)
    gb_profile = (
        take("greenbone_profile") if "greenbone_profile" in form else (existing.greenbone_profile if existing else "")
    )
    if gb_profile not in ("", "rapido", "descoberta", "completo"):
        errors["greenbone_profile"] = "perfil inválido"
    cmdb_sw = (
        _truthy(form["cmdb_software"]) if "cmdb_software" in form else (existing.cmdb_software if existing else False)
    )
    if passivo and (wpscan or greenbone or server["server_enabled"]):
        errors["sources"] = "«Só registo» está ligado: desligue-o para ativar o WPScan, o Greenbone ou o agente"
    elif not wpscan and not greenbone and not server["server_enabled"] and not passivo and not cmdb_sw:
        errors["sources"] = "ativa pelo menos uma fonte (ou «Só registo»)"
    elif not passivo and name and "." not in name and not target and greenbone and "name" not in errors:
        errors["scan_target"] = "o nome não tem domínio: indique o alvo do Greenbone (IP ou FQDN)"

    environment = take("environment")
    if len(environment) > 100:
        errors["environment"] = "máximo 100 caracteres"
    notes = take("notes")
    if len(notes) > 2000:
        errors["notes"] = "máximo 2000 caracteres"

    # Contexto de risco: campo ausente (ex.: importação antiga) mantém o valor atual
    context: dict[str, str] = {}
    for key, allowed, default in (
        ("criticality", CRITICALITY, DEFAULT_CRITICALITY),
        ("exposure", EXPOSURE, DEFAULT_EXPOSURE),
        ("data_class", DATA_CLASS, DEFAULT_DATA_CLASS),
    ):
        current = getattr(existing, key) if existing else default
        try:
            context[key] = normalize(take(key), allowed, current) if key in form else current
        except ValueError as exc:
            errors[key] = str(exc)

    if errors:
        raise HostValidationError(errors)

    data = {
        "name": name,
        "url": url,
        "scan_target": target if target != name else None,
        "environment": environment,
        "wpscan_enabled": wpscan,
        "greenbone_enabled": greenbone,
        # O formulário envia sempre o campo (hidden "off" + checkbox "on"); a importação
        # em lote não o envia e os hosts novos ficam ativos.
        "enabled": _truthy(form["enabled"]) if "enabled" in form else True,
        "tags": tags,
        "notes": notes,
        **context,
        **server,
        "greenbone_profile": gb_profile,
        "passivo": passivo,
        "cmdb_software": cmdb_sw,
    }
    if existing:
        return existing.model_copy(update=data)
    return Host(**data)


PATCH_MODES = {"verificar": "Só verificar", "seguranca": "Atualizações de segurança", "tudo": "Todas as atualizações"}


def _server_fields(form: dict[str, object], existing: Host | None, errors: dict[str, str]) -> dict[str, object]:
    """Campos de servidor (agente). Ausentes do formulário: mantém o atual (importação, formulários antigos)."""
    keys = ("server_enabled", "patch_ring", "patch_mode", "patch_reboot", "lynis")
    cur = {k: getattr(existing, k) for k in keys} if existing else {k: Host.model_fields[k].default for k in keys}
    field_name = "server_enabled" if "server_enabled" in form else "ssh_enabled" if "ssh_enabled" in form else ""
    if not field_name:
        return cur
    out = dict(cur)
    out["server_enabled"] = _truthy(form.get(field_name))
    out["patch_reboot"] = _truthy(form.get("patch_reboot"))
    if "lynis" in form:
        out["lynis"] = _truthy(form.get("lynis"))
    try:
        ring = int(str(form.get("patch_ring") or "2"))
        if ring not in (0, 1, 2, 3):
            raise ValueError
        out["patch_ring"] = ring
    except ValueError:
        errors["patch_ring"] = "anel de 0 a 3"
    mode = str(form.get("patch_mode") or "verificar")
    if mode not in PATCH_MODES:
        errors["patch_mode"] = "modo inválido"
    out["patch_mode"] = mode
    return out


@dataclass
class BulkResult:
    hosts: list[Host] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)


def parse_bulk(
    text: str,
    *,
    default_environment: str,
    wpscan: bool,
    greenbone: bool,
    existing_names: set[str],
    registo: bool = False,
    default_tags: str = "",
    default_criticality: str = "",
    default_exposure: str = "",
) -> BulkResult:
    """Uma linha por host: `url-ou-host [; ambiente] [; etiquetas] [; criticidade] [; exposição] [; dados]`.

    Linhas vazias e começadas por # são ignoradas. Hosts já existentes ou repetidos
    no texto são reportados como duplicados e não importados.

    Com `registo`: servidores só registados (passivos, o Vigia nunca os contacta), com o SO e o software lidos
    na CMDB; sem WPScan nem Greenbone. As etiquetas, a criticidade e a exposição por omissão aplicam-se às
    linhas que não as trazem.
    """
    if registo:
        wpscan = greenbone = False
    result = BulkResult()
    seen = set(existing_names)
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in re.split(r"[;\t]", line)]
        entry = parts[0]
        environment = parts[1] if len(parts) > 1 and parts[1] else default_environment
        tags = parts[2] if len(parts) > 2 and parts[2] else default_tags
        extra = {
            key: parts[i]
            for i, key in ((3, "criticality"), (4, "exposure"), (5, "data_class"))
            if len(parts) > i and parts[i]
        }
        for key, val in (("criticality", default_criticality), ("exposure", default_exposure)):
            if val and key not in extra:
                extra[key] = val
        if registo:
            extra["passivo"] = "on"
            extra["cmdb_software"] = "on"
        form = {
            **extra,
            "url": entry if wpscan else "",
            "name": entry,
            "environment": environment,
            "tags": tags,
            "wpscan_enabled": wpscan,
            "greenbone_enabled": greenbone,
        }
        try:
            host = host_from_form(form)
        except HostValidationError as exc:
            result.errors.append(f"linha {lineno} ({entry}): {exc}")
            continue
        if host.name in seen:
            result.duplicates.append(host.name)
            continue
        seen.add(host.name)
        result.hosts.append(host)
    return result
