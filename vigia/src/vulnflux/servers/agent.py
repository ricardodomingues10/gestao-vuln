"""Agente nos servidores: o servidor liga ao Vigia, o Vigia nunca entra no servidor.

O agente (scripts/agente.sh, instalado por scripts gerados aqui) corre como root no servidor, de 15 em
15 minutos, e só faz pedidos HTTPS ao Vigia com o token desse servidor:

    GET  /api/agente/politica                 o que o Vigia pede: relatório já? atualização autorizada?
    POST /api/agente/relatorio                recolha (saúde, hardening, atualizações), pacotes, Lynis, SBOM
    POST /api/agente/atualizacao/<execução>   antes, saída do gestor de pacotes e depois de uma atualização

O Vigia guarda só o hash de cada token. Não há chaves SSH, contas de serviço nem portas abertas nos
servidores; quem controla o Vigia não consegue correr comandos nos servidores: o agente só corre os
scripts instalados localmente e só atualiza onde o administrador do servidor o permitiu.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from datetime import timedelta
from importlib import resources
from typing import Any

from vulnflux import events
from vulnflux.config import Settings
from vulnflux.defectdojo import DefectDojo
from vulnflux.errors import ErrorKind, VFError
from vulnflux.models import Host, Run, RunStatus, Source, Trigger, utcnow
from vulnflux.pipeline import RunRecorder, _internal, create_run
from vulnflux.servers import checks, osv
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

STATE_KEY = "agentes"
WAITING = "À espera do agente"
MAX_FILE = {"recolha": 2_000_000, "pacotes": 5_000_000, "lynis": 2_000_000, "sbom": 20_000_000}
_PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_:~-]{0,200}$")


def script(name: str) -> str:
    return resources.files("vulnflux.servers").joinpath("scripts", name).read_text("utf-8")


# ---------------------------------------------------------------------------- tokens
def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def issue_token(store: JsonStore, host_id: str) -> str:
    """Token novo para o servidor (mostrado uma só vez); o anterior deixa de valer."""
    token = "adm_" + secrets.token_urlsafe(32)
    with store.locked():
        state = store.get_state(STATE_KEY, {}) or {}
        entry = state.get(host_id) or {}
        entry.update(hash=_hash(token), created_at=utcnow().isoformat())
        entry.pop("revoked_at", None)
        state[host_id] = entry
        store.set_state(STATE_KEY, state)
    return token


def revoke(store: JsonStore, host_id: str) -> None:
    with store.locked():
        state = store.get_state(STATE_KEY, {}) or {}
        if host_id in state:
            state[host_id].pop("hash", None)
            state[host_id]["revoked_at"] = utcnow().isoformat()
            store.set_state(STATE_KEY, state)


def info(store: JsonStore, host_id: str) -> dict[str, Any]:
    entry = dict((store.get_state(STATE_KEY, {}) or {}).get(host_id) or {})
    entry["has_token"] = bool(entry.pop("hash", None))
    return entry


def host_for_token(store: JsonStore, token: str) -> Host | None:
    if not token.startswith("adm_") or len(token) > 200:
        return None
    wanted = _hash(token)
    found = None
    for host_id, entry in (store.get_state(STATE_KEY, {}) or {}).items():
        stored = str((entry or {}).get("hash") or "")
        if stored and hmac.compare_digest(stored, wanted):  # todos comparados: tempo constante
            found = host_id
    host = store.get_host(found) if found else None
    return host if host and host.enabled and host.server_enabled else None


def touch(store: JsonStore, host: Host, *, version: str, ip: str) -> None:
    with store.locked():
        state = store.get_state(STATE_KEY, {}) or {}
        entry = state.get(host.id) or {}
        entry.update(last_seen=utcnow().isoformat(), version=version[:20], ip=ip[:64])
        state[host.id] = entry
        store.set_state(STATE_KEY, state)


def request_report(store: JsonStore, host_ids: list[str]) -> None:
    """Pede um relatório já: o agente vê o pedido na próxima consulta (até 15 min)."""
    with store.locked():
        state = store.get_state(STATE_KEY, {}) or {}
        for host_id in host_ids:
            state.setdefault(host_id, {})["report_requested"] = utcnow().isoformat()
        store.set_state(STATE_KEY, state)


# ---------------------------------------------------------------------------- instalação
def installer(url: str) -> str:
    """Script que o administrador corre no servidor (como root) para instalar o agente.

    Contém o agente e os scripts de recolha e de atualização: depois de instalado, nada que venha do
    Vigia é executado no servidor. O token é pedido no terminal (ou lido do stdin com --token-stdin).
    """
    parts = [
        "#!/bin/sh",
        "# Instala o agente do Adamastor SOC neste servidor. Corre como root:",
        "#   sh instalar.sh [--url URL] [--permitir-atualizar] [--lynis] [--intervalo HORAS] [--token-stdin]",
        "#                  [--permitir-http]   (http:// só para nomes sem domínio, como no laboratório)",
        "#   sh instalar.sh --remover",
        "# O token deste servidor é gerado na página Servidores do Vigia (mostrado uma só vez).",
        "set -eu",
        f"URL='{_sh_quote(url)}'",
        "PERMITIR=0; LYNIS=0; INTERVALO=6; TOKEN_STDIN=0; REMOVER=0; HTTP=0",
        'while [ $# -gt 0 ]; do case "$1" in',
        '  --url) URL="$2"; shift ;;',
        "  --permitir-atualizar) PERMITIR=1 ;;",
        "  --lynis) LYNIS=1 ;;",
        '  --intervalo) INTERVALO="$2"; shift ;;',
        "  --token-stdin) TOKEN_STDIN=1 ;;",
        "  --remover) REMOVER=1 ;;",
        "  --permitir-http) HTTP=1 ;;",
        '  *) echo "opção desconhecida: $1" >&2; exit 2 ;;',
        "esac; shift; done",
        '[ "$(id -u)" = 0 ] || { echo "corre como root (sudo sh instalar.sh)" >&2; exit 1; }',
        'if [ "$REMOVER" = 1 ]; then',
        "  systemctl disable --now adamastor-agente.timer 2>/dev/null || true",
        "  rm -f /etc/systemd/system/adamastor-agente.service /etc/systemd/system/adamastor-agente.timer"
        " /etc/cron.d/adamastor-agente",
        "  rm -rf /opt/adamastor-agente /etc/adamastor-agente /var/lib/adamastor-agente",
        '  echo "agente removido (revoga também o token na página Servidores)"; exit 0',
        "fi",
        'case "$URL" in https://* | http://*) ;; *) echo "falta --url do Vigia (https://…)" >&2; exit 2 ;; esac',
        # http:// mandaria o token em claro: só com --permitir-http, ou para um nome sem domínio (contentor do lab)
        'case "$URL" in http://*.*) [ "$HTTP" = 1 ] || { echo "o Vigia tem de estar em https:// (o token não'
        ' vai em claro); --permitir-http só se souberes o que fazes" >&2; exit 2; } ;; esac',
        'case "$INTERVALO" in *[!0-9]* | "") echo "--intervalo em horas" >&2; exit 2 ;; esac',
        'command -v curl >/dev/null 2>&1 || { echo "o agente precisa do curl" >&2; exit 1; }',
        'TOKEN=""',
        'if [ "$TOKEN_STDIN" = 1 ]; then read -r TOKEN || [ -n "$TOKEN" ]; else',
        '  printf "Token deste servidor (página Servidores do Vigia): " >/dev/tty',
        "  stty -echo </dev/tty 2>/dev/null || true",
        "  read -r TOKEN </dev/tty || true",
        "  stty echo </dev/tty 2>/dev/null || true",
        "  echo >/dev/tty",
        "fi",
        'case "$TOKEN" in adm_*) ;; *) echo "token inválido" >&2; exit 2 ;; esac',
        "umask 022",
        "mkdir -p /opt/adamastor-agente && chmod 755 /opt/adamastor-agente",
        "umask 077",
        "mkdir -p /etc/adamastor-agente /var/lib/adamastor-agente",
    ]
    for name in ("agente.sh", "collect.sh", "patch.sh"):
        body = script(name)
        marker = "ADAMASTOR_FIM_" + name.replace(".", "_").upper()
        if marker in body:
            raise ValueError(f"{name} contém o delimitador {marker}")
        parts += [f"cat >/opt/adamastor-agente/{name} <<'{marker}'", body.rstrip("\n"), marker]
    parts += [
        "chmod 755 /opt/adamastor-agente/agente.sh; chmod 644 /opt/adamastor-agente/collect.sh"
        " /opt/adamastor-agente/patch.sh",
        "chown -R root:root /opt/adamastor-agente",
        "printf '%s' \"$TOKEN\" >/etc/adamastor-agente/token; chmod 600 /etc/adamastor-agente/token",
        "cat >/etc/adamastor-agente/agente.conf <<EOF",
        "URL=$URL",
        "INTERVALO_H=$INTERVALO",
        "LYNIS=$LYNIS",
        "PERMITIR_ATUALIZAR=$PERMITIR",
        "SBOM_SYFT=0",
        "CA=",
        "EOF",
        "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then",
        "  cat >/etc/systemd/system/adamastor-agente.service <<'EOF'",
        "[Unit]",
        "Description=Agente do Adamastor SOC",
        "After=network-online.target",
        "[Service]",
        "Type=oneshot",
        "ExecStart=/opt/adamastor-agente/agente.sh ciclo",
        "Nice=10",
        "EOF",
        "  cat >/etc/systemd/system/adamastor-agente.timer <<'EOF'",
        "[Unit]",
        "Description=Agente do Adamastor SOC (15 em 15 min)",
        "[Timer]",
        "OnBootSec=2min",
        "OnUnitActiveSec=15min",
        "RandomizedDelaySec=120",
        "[Install]",
        "WantedBy=timers.target",
        "EOF",
        "  systemctl daemon-reload && systemctl enable --now adamastor-agente.timer",
        "else",
        "  echo '*/15 * * * * root /opt/adamastor-agente/agente.sh ciclo >/dev/null 2>&1'"
        " >/etc/cron.d/adamastor-agente",
        "fi",
        "/opt/adamastor-agente/agente.sh relatorio && echo 'agente instalado; primeiro relatório enviado'",
    ]
    return "\n".join(parts) + "\n"


def _sh_quote(value: str) -> str:
    if "'" in value or "\n" in value:
        raise ValueError("URL inválido")
    return value


# ---------------------------------------------------------------------------- relatórios
def accept_report(store: JsonStore, host: Host, files: dict[str, bytes]) -> Run | None:
    """Guarda o que o agente enviou como artefactos de uma execução nova (processada depois, fora do pedido)."""
    if not files.get("recolha", b"").strip():
        raise VFError(ErrorKind.DATA, "relatório sem recolha")
    run = create_run(store, host, Source.SERVER, Trigger.AGENT)
    if run is None:
        return None
    names = {"recolha": "recolha.txt", "pacotes": "pacotes.txt", "lynis": "lynis-report.dat", "sbom": "sbom-syft.json"}
    for key, name in names.items():
        if files.get(key):
            store.write_artifact(run.id, name, files[key])
            run.artifacts.append(name)
    store.save_run(run)
    return run


def _read(store: JsonStore, run_id: str, name: str) -> str:
    path = store.artifact_path(run_id, name)
    return path.read_text("utf-8", errors="replace") if path else ""


_SRC_RPM = re.compile(r"^(.+)-[^-]+-[^-]+\.src\.rpm$")


def sbom_from_packages(host: Host, text: str, report: dict[str, Any]) -> dict[str, Any]:
    """SBOM CycloneDX 1.5 a partir da lista de pacotes do sistema (purl deb/rpm/apk)."""
    fmt = "deb"
    distro = (report.get("os_id") or "linux").lower()
    comps = []
    seen = set()
    for line in text.splitlines():
        if line.startswith("#formato "):
            fmt = line.split(" ", 1)[1].strip()
            continue
        parts = line.split("\t")
        if len(parts) < 2 or not _PKG_NAME.match(parts[0]):
            continue
        name, version = parts[0], parts[1].strip()
        arch = parts[2].strip() if len(parts) > 2 and parts[2].strip() not in ("", "-") else ""
        source = parts[3].strip() if len(parts) > 3 else ""
        m = _SRC_RPM.match(source)
        if m:
            source = m.group(1)
        source = source.split(" ")[0] if _PKG_NAME.match(source.split(" ")[0] or "-") else ""
        if (name, version, arch) in seen:
            continue
        seen.add((name, version, arch))
        purl = f"pkg:{fmt}/{distro}/{name}@{version}" + (f"?arch={arch}" if arch else "")
        comp: dict[str, Any] = {"type": "library", "name": name, "version": version, "purl": purl, "bom-ref": purl}
        if source and source != name:
            comp["properties"] = [{"name": "adamastor:source", "value": source}]
        comps.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": utcnow().isoformat(),
            "component": {"type": "operating-system", "name": host.name, "version": report.get("os") or ""},
            "tools": [{"vendor": "Adamastor SOC", "name": "agente"}],
        },
        "components": comps,
    }


def parse_lynis(text: str) -> dict[str, Any]:
    """lynis-report.dat → índice de hardening, avisos e sugestões (ids e textos)."""
    out: dict[str, Any] = {"index": None, "warnings": [], "suggestions": []}
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key == "hardening_index":
            out["index"] = int(value) if value.isdigit() else None
        elif key in ("warning[]", "suggestion[]"):
            fields = value.split("|")
            item = {"id": fields[0][:40], "text": (fields[1] if len(fields) > 1 else "")[:300]}
            out["warnings" if key == "warning[]" else "suggestions"].append(item)
    return out


def lynis_checks(lynis: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "id": f"lynis_{w['id']}",
            "name": f"Lynis {w['id']}: {w['text']}",
            "status": "fail",
            "value": "",
            "expected": "",
            "severity": "media",
            "fix": f"https://cisofy.com/lynis/controls/{w['id']}/",
            "group": "Lynis",
        }
        for w in lynis.get("warnings") or []
    ]


def build_report(store: JsonStore, settings: Settings, host: Host, run_id: str) -> dict[str, Any]:
    out = _read(store, run_id, "recolha.txt")
    report = checks.build_report(out, settings.server_thresholds())
    report["checked_at"] = utcnow().isoformat()
    report["via"] = "agente"
    lynis_text = _read(store, run_id, "lynis-report.dat")
    if lynis_text:
        lyn = parse_lynis(lynis_text)
        report.setdefault("lynis", {}).update(
            present=True,
            index=lyn["index"] if lyn["index"] is not None else report["lynis"].get("index"),
            warnings=len(lyn["warnings"]),
            suggestions=len(lyn["suggestions"]),
        )
        report["hardening"] = [*report.get("hardening", []), *lynis_checks(lyn)]
    pkgs = _read(store, run_id, "pacotes.txt")
    if pkgs:
        sbom = sbom_from_packages(host, pkgs, report)
        report["packages"] = len(sbom["components"])
        store.write_artifact(run_id, "sbom.cdx.json", json.dumps(sbom, indent=1).encode())
    return report


def execute_ingest(store: JsonStore, settings: Settings, run_id: str, *, dd: DefectDojo | None = None) -> Run | None:
    """Avalia um relatório enviado pelo agente e importa no DefectDojo (como uma verificação)."""
    from vulnflux.servers.job import evaluate_and_import

    run = store.get_run(run_id)
    if run is None:
        return None
    rec = RunRecorder(store, run, settings)
    rec.start()
    host = store.get_host(run.host_id)
    try:
        if host is None:
            raise VFError(ErrorKind.PERMANENT, "o servidor foi removido")
        with rec.step("Relatório do agente") as st:
            report = build_report(store, settings, host, run.id)
            if "sbom.cdx.json" not in run.artifacts and store.artifact_path(run.id, "sbom.cdx.json"):
                run.artifacts.append("sbom.cdx.json")
            st.detail = f"{report.get('os') or '?'} · {report.get('packages', 0)} pacotes" + (
                f" · Lynis {report['lynis']['index']}" if (report.get("lynis") or {}).get("index") is not None else ""
            )
        sbom_path = store.artifact_path(run.id, "sbom.cdx.json")
        if settings.osv_enabled and sbom_path is not None:
            with rec.step("Pacotes × OSV") as st:
                try:
                    report["osv"] = osv.consultar(
                        settings, store, host.id, report, json.loads(sbom_path.read_text("utf-8"))
                    )
                    o = report["osv"]
                    st.detail = (
                        o["erro"]
                        or f"{o['consultados']} pacotes ({o['ecossistema']}) · {len(o['vulns'])} com vulnerabilidades"
                    )
                    if o["erro"]:
                        run.warnings.append(o["erro"])
                except (osv.ErroOsv, OSError, ValueError) as exc:
                    report["osv"] = {"erro": str(exc), "vulns": []}
                    run.warnings.append(f"OSV: {exc}")
                    st.detail = f"sem resposta do OSV: {exc}"
        evaluate_and_import(rec, store, settings, host, report, dd)
        rec.finish_ok()
    except VFError as exc:
        rec.fail(exc)
    except Exception as exc:
        rec.fail(_internal(exc))
    return rec.run


def check_silence(store: JsonStore, settings: Settings) -> list[str]:
    """Servidores cujo agente deixou de mandar relatórios: marcados como em falha (com alerta)."""
    limit = timedelta(hours=settings.servers_agent_stale_hours)
    state = store.get_state(STATE_KEY, {}) or {}
    silent = []
    now = utcnow()
    for host in store.list_hosts():
        if not host.source_enabled(Source.SERVER):
            continue
        data = store.get_server(host.id)
        rep = data.get("report") or {}
        last = rep.get("checked_at") or (state.get(host.id) or {}).get("created_at")
        if not last:
            continue
        from datetime import datetime

        try:
            age = now - datetime.fromisoformat(str(last))
        except ValueError:
            continue
        if age <= limit:
            continue
        un = data.get("unreachable") or {}
        if un.get("message", "").startswith("o agente não manda"):
            continue  # já marcado (um alerta só)
        hours = int(age.total_seconds() // 3600)
        msg = f"o agente não manda relatórios há {hours} h (servidor desligado, sem rede ou agente parado)"
        store.mark_server_unreachable(host.id, msg, now)
        events.server(store, settings, host, "unreachable", msg)
        silent.append(host.id)
    return silent


# ---------------------------------------------------------------------------- atualizações
def request_patch(store: JsonStore, settings: Settings, run: Run) -> None:
    rec = RunRecorder(store, run, settings)
    rec.start()
    run.stats["agent_state"] = "pedido"
    rec.begin_step(WAITING, "o agente vê o pedido na próxima consulta (até 15 min)")


def policy(store: JsonStore, settings: Settings, host: Host) -> list[tuple[str, str]]:
    """Linhas chave/valor para o agente. Pede o relatório e entrega uma atualização autorizada."""
    lines: list[tuple[str, str]] = []
    with store.locked():
        state = store.get_state(STATE_KEY, {}) or {}
        entry = state.get(host.id) or {}
        if entry.pop("report_requested", None):
            lines.append(("relatorio", "1"))
            state[host.id] = entry
            store.set_state(STATE_KEY, state)
    pending = next(
        (
            r
            for r in store.list_runs(host_id=host.id, source=Source.PATCH, statuses=[RunStatus.RUNNING], limit=5)
            if r.stats.get("agent_state") == "pedido"
        ),
        None,
    )
    if pending is None:
        return lines
    rec = RunRecorder(store, pending, settings)
    if not host.source_enabled(Source.PATCH):
        rec.fail(VFError(ErrorKind.CONFIG, "este servidor passou a 'só verificar'"))
        return lines
    free = _min_free_mb(store.get_server(host.id).get("report") or {})
    if free is not None and free < settings.patch_min_free_mb:
        rec.fail(
            VFError(
                ErrorKind.CONFIG, f"pouco espaço livre ({free} MB em / ou /var; mínimo {settings.patch_min_free_mb})"
            )
        )
        return lines
    pending.stats.update(agent_state="entregue", delivered_at=utcnow().isoformat())
    step = next((s for s in pending.steps if s.name == WAITING), None)
    if step is not None:
        rec.end_step(step, detail="pedido entregue ao agente")
    rec.begin_step("Atualização no servidor", f"modo {host.patch_mode}")
    lines += [("atualizacao", pending.id), ("modo", host.patch_mode), ("reiniciar", "1" if host.patch_reboot else "0")]
    return lines


def _min_free_mb(report: dict[str, Any]) -> int | None:
    values = [
        int(d.get("free_gb", 0) * 1024)
        for d in (report.get("metrics") or {}).get("disks", [])
        if d.get("mount") in ("/", "/var")
    ]
    return min(values) if values else None


def _markers(out: str) -> dict[str, str]:
    m = {}
    for line in out.splitlines():
        if line.startswith("@@"):
            k, _, v = line[2:].partition(" ")
            m[k.strip()] = v.strip()
    return m


def accept_patch(store: JsonStore, settings: Settings, host: Host, run_id: str, files: dict[str, bytes]) -> Run | None:
    run = store.get_run(run_id)
    if run is None or run.host_id != host.id or run.source is not Source.PATCH or run.status.finished:
        return None
    if run.stats.get("agent_state") != "entregue":
        return None
    rec = RunRecorder(store, run, settings)
    for name, key in (("antes.txt", "antes"), ("atualizacao.txt", "saida"), ("depois.txt", "depois")):
        if files.get(key):
            rec.artifact(name, files[key])
    th = settings.server_thresholds()
    saida = files.get("saida", b"").decode("utf-8", "replace")
    m = _markers(saida)
    step = next((s for s in run.steps if s.name == "Atualização no servidor"), None)
    run.stats["agent_state"] = "concluido"
    try:
        before = (
            checks.build_report(files.get("antes", b"").decode("utf-8", "replace"), th) if files.get("antes") else None
        )
        after = (
            checks.build_report(files.get("depois", b"").decode("utf-8", "replace"), th)
            if files.get("depois")
            else None
        )
        if m.get("error"):
            raise VFError(ErrorKind.CONFIG, m["error"])
        rc = int(m.get("rc", "0") or 0)
        if rc != 0:
            raise VFError(ErrorKind.DATA, f"o gestor de pacotes terminou com o código {rc}", detail=saida[-4000:])
        b_sec = (before or {}).get("updates", {}).get("security")
        a_sec = (after or {}).get("updates", {}).get("security")
        run.stats.update(
            before_security=b_sec,
            after_security=a_sec,
            nothing_to_do=m.get("method") == "nada" or b_sec == 0,
            reboot_pending=m.get("reboot") == "1",
            rebooted=m.get("reboot") == "1" and host.patch_reboot,
        )
        if step is not None:
            rec.end_step(
                step,
                detail=f"{m.get('pkg', '?')} · segurança {b_sec if b_sec is not None else '?'} → "
                f"{a_sec if a_sec is not None else '?'}" + (" · a reiniciar" if run.stats["rebooted"] else ""),
            )
        with rec.step("Pós-verificação") as st:
            if after is not None:
                after["checked_at"] = utcnow().isoformat()
                after["via"] = "agente"
                store.save_server_report(host.id, after)
            broke = sorted(
                set(_failed_units(after)) - set(_failed_units(before))
            )  # serviços que falham depois e não falhavam antes
            if broke:
                raise VFError(
                    ErrorKind.DATA, "serviços deixaram de arrancar depois da atualização: " + ", ".join(broke)
                )
            st.detail = "sem regressões" + (" · reinício pendente" if run.stats["reboot_pending"] else "")
        rec.finish_ok()
    except VFError as exc:
        rec.fail(exc)
    return rec.run


def _report(raw: bytes, th: dict[str, tuple[float, float]]) -> dict[str, Any] | None:
    text = raw.decode("utf-8", "replace")
    return checks.build_report(text, th) if text.strip() else None


def _failed_units(report: dict[str, Any] | None) -> list[str]:
    if not report:
        return []
    return [str(x) for x in ((report.get("metrics") or {}).get("failed_units") or [])]
