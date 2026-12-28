"""Ferramentas do ambiente de laboratório (compose.lab.yaml). Não usado em produção.

    python -m vulnflux.labtools dd-token
    python -m vulnflux.labtools dd-verificar URL [--sem-tls]      (stdin: token)
    python -m vulnflux.labtools risk [--no-download]
    python -m vulnflux.labtools add-server NOME [anel] [modo]     (stdout: token + instalador do agente)
    python -m vulnflux.labtools wait-server NOME [execução-anterior]
    python -m vulnflux.labtools gb-scan NOME ALVO [rapido|descoberta|completo] [minutos]

dd-token: entrega o token do DefectDojo ao Vigia e ao portal, conforme LAB_DD_MODO:
  local      espera que o DefectDojo do laboratório responda, obtém o token da API do admin
             (endpoint api-token-auth) e grava-o em /run/secrets/vf_dd_token (o Vigia lê-o como
             VF_DD_TOKEN)
  externo    usa o token do cofre (LAB_DD_TOKEN_API_FILE), confirma-o no DefectDojo de fora e grava-o;
             um token recusado não é entregue (o Vigia arranca e mostra o DefectDojo em falha)
  desligado  apaga o token: o Vigia continua a analisar, sem importar para o DefectDojo

dd-verificar URL [--sem-tls]: stdin = token; confirma-o na API do DefectDojo (sai 0 se for aceite).

risk: pede ao VulnFlux em execução (http://127.0.0.1:8080, dentro do container) que
recalcule as prioridades, espera pelo fim e mostra o resultado. Passa pela interface
web (login + CSRF) porque o VulnFlux é de processo único: o estado vive nesse processo.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import requests


def _secret(env: str, default_file: str = "") -> str:
    """Valor de VAR, VAR_FILE ou do ficheiro por omissão (os segredos do laboratório vêm do cofre, em ficheiros)."""
    if os.environ.get(env):
        return os.environ[env]
    path = os.environ.get(f"{env}_FILE") or default_file
    if path and Path(path).is_file():
        return Path(path).read_text().strip()
    raise SystemExit(f"falta o segredo {env} (nem variável nem ficheiro {path or env + '_FILE'})")


def dd_token(
    url: str,
    username: str,
    password: str,
    output: Path | list[Path],
    *,
    timeout_s: int = 1800,
    interval_s: int = 10,
) -> int:
    endpoint = url.rstrip("/") + "/api/v2/api-token-auth/"
    deadline = time.monotonic() + timeout_s
    last = ""
    while time.monotonic() < deadline:
        try:
            resp = requests.post(endpoint, data={"username": username, "password": password}, timeout=15)
            if resp.status_code == 200 and resp.json().get("token"):
                _gravar(output if isinstance(output, list) else [output], resp.json()["token"])
                return 0
            if resp.status_code == 400:
                # DefectDojo já responde mas recusa as credenciais: esperar não resolve
                # se o initializer já terminou; damos margem para ainda estar a criar o admin.
                last = f"credenciais recusadas ({resp.text[:200]})"
            else:
                last = f"HTTP {resp.status_code}"
        except requests.RequestException as exc:
            last = exc.__class__.__name__
        print(f"à espera do DefectDojo em {url}: {last}", flush=True)
        time.sleep(interval_s)
    print(f"DefectDojo não respondeu em {timeout_s}s: {last}", file=sys.stderr)
    return 1


def _gravar(output: list[Path], token: str) -> None:
    for out in output:
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_suffix(".tmp")
        tmp.write_text(token)
        tmp.chmod(0o644)  # lido pelo utilizador do VulnFlux (uid 10001) e do portal
        tmp.replace(out)
        print(f"token do DefectDojo gravado em {out}", flush=True)


def _apagar(output: list[Path]) -> None:
    for out in output:
        out.unlink(missing_ok=True)


LEITOR = "svc-portal"


def dd_token_leitor(url: str, token_admin: str, password: str, timeout: int = 15) -> str | None:
    """Token do portal sem poderes (M2 da análise): o utilizador svc-portal, sem staff nem superutilizador.

    No DefectDojo 3.x de código aberto um utilizador assim não altera nada e só vê os produtos em que for
    autorizado (nenhum): ao portal chega para saber se a API responde e que versão corre. Cria-o com a
    password do cofre; se a password já não bater certo, volta a criá-lo (a API não muda passwords).
    Devolve None se o DefectDojo não deixar (o portal fica com o token do admin, como antes).
    """
    base = url.rstrip("/") + "/api/v2"
    h = {"Authorization": f"Token {token_admin}"}
    pw = password + "!aA1"  # cumpre qualquer política de complexidade do DefectDojo
    dados = {
        "username": LEITOR,
        "first_name": "Portal",
        "last_name": "SOC (sem poderes)",
        "email": f"{LEITOR}@adamastor.local",
        "is_active": True,
        "is_staff": False,
        "is_superuser": False,
        "password": pw,
    }

    def token() -> requests.Response:
        return requests.post(f"{base}/api-token-auth/", data={"username": LEITOR, "password": pw}, timeout=timeout)

    try:
        r = requests.get(f"{base}/users/", params={"username": LEITOR}, headers=h, timeout=timeout)
        r.raise_for_status()
        found = r.json().get("results") or []
        if found:
            r = token()
            if r.status_code == 400:  # outra password: apaga e volta a criar
                requests.delete(f"{base}/users/{found[0]['id']}/", headers=h, timeout=timeout).raise_for_status()
                found = []
        if not found:
            r = requests.post(f"{base}/users/", json=dados, headers=h, timeout=timeout)
            if r.status_code >= 400:
                raise requests.HTTPError(f"HTTP {r.status_code}: {r.text[:300]}")
            r = token()
        r.raise_for_status()
        return str(r.json()["token"])
    except (requests.RequestException, KeyError, ValueError) as exc:
        print(
            f"utilizador sem poderes para o portal não ficou pronto ({exc}): o portal usa o token do admin",
            file=sys.stderr,
        )
        return None


def dd_verificar(url: str, token: str, *, verify: bool = True, timeout: int = 15) -> tuple[bool | None, str]:
    """True = aceite, False = recusado (401/403), None = não foi possível perguntar."""
    try:
        resp = requests.get(
            url.rstrip("/") + "/api/v2/user_profile/",
            headers={"Authorization": f"Token {token}"},
            timeout=timeout,
            verify=verify,
        )
    except requests.RequestException as exc:
        return None, f"sem resposta de {url}: {exc.__class__.__name__}"
    if resp.status_code == 200:
        try:
            user = resp.json().get("user", {}).get("username", "?")
        except ValueError:
            user = "?"
        return True, f"token aceite por {url} (utilizador {user})"
    if resp.status_code in (401, 403):
        return False, f"token recusado por {url} (HTTP {resp.status_code})"
    return None, f"{url} respondeu HTTP {resp.status_code}"


def dd_token_externo(url: str, token: str, output: list[Path], *, verify: bool = True, tentativas: int = 6) -> int:
    if not token:
        _apagar(output)
        print("modo externo sem token no cofre (defectdojo/token_api): o Vigia fica sem DefectDojo", file=sys.stderr)
        return 0
    estado, msg = None, ""
    for i in range(tentativas):
        estado, msg = dd_verificar(url, token, verify=verify)
        if estado is not None:
            break
        print(f"à espera do DefectDojo externo: {msg}", flush=True)
        time.sleep(min(10, 2**i))
    if estado is False:
        _apagar(output)
        print(f"{msg}: o token não foi entregue ao Vigia nem ao portal", file=sys.stderr)
        return 0
    _gravar(output, token)
    print(msg if estado else f"{msg}; entregue na mesma (o Vigia volta a tentar)", flush=True)
    return 0


def trigger_risk(base: str, username: str, password: str, *, download: bool = True, timeout_s: int = 1800) -> int:
    import re

    s = requests.Session()
    page = s.get(f"{base}/login", timeout=15)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    if not token:
        print("página de login sem token CSRF", file=sys.stderr)
        return 1
    resp = s.post(
        f"{base}/login",
        data={"username": username, "password": password, "csrf_token": token.group(1), "next": "/"},
        allow_redirects=False,
        timeout=15,
    )
    if resp.status_code != 303:
        print(f"login falhou ({resp.status_code})", file=sys.stderr)
        return 1
    csrf = re.search(r'name="csrf-token" content="([^"]+)"', s.get(f"{base}/risk", timeout=15).text)
    resp = s.post(
        f"{base}/actions/risk",
        params={"download": "1" if download else "0"},
        headers={"X-CSRF-Token": csrf.group(1) if csrf else "", "HX-Request": "true"},
        timeout=30,
    )
    run_id = resp.headers.get("X-Run-Id")
    if resp.status_code != 204 or not run_id:
        print(f"não foi possível iniciar ({resp.status_code}): já há um cálculo em curso?", file=sys.stderr)
        return 1
    print(f"execução {run_id} iniciada", flush=True)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        run = s.get(f"{base}/runs/{run_id}.json", timeout=15).json()
        if run["status"] not in ("queued", "running"):
            for step in run.get("steps", []):
                print(f"  {step['status']:8} {step['name']}: {step.get('detail', '')}")
            for w in run.get("warnings", []):
                print(f"  aviso: {w}")
            if run.get("error_message"):
                print(f"  erro: {run['error_message']}")
            print(json.dumps({"status": run["status"], **run.get("stats", {})}, ensure_ascii=False))
            return 0 if run["status"] in ("success", "warning") else 1
        time.sleep(3)
    print("o cálculo não terminou a tempo", file=sys.stderr)
    return 1


def _session(base: str, username: str, password: str):
    import re

    s = requests.Session()
    page = s.get(f"{base}/login", timeout=15)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    resp = s.post(
        f"{base}/login",
        data={"username": username, "password": password, "csrf_token": token.group(1) if token else "", "next": "/"},
        allow_redirects=False,
        timeout=15,
    )
    if resp.status_code != 303:
        raise SystemExit(f"login falhou ({resp.status_code})")
    csrf = re.search(r'name="csrf-token" content="([^"]+)"', s.get(f"{base}/servers", timeout=15).text)
    s.headers.update({"X-CSRF-Token": csrf.group(1) if csrf else "", "HX-Request": "true"})
    return s


def add_server(
    base: str,
    username: str,
    password: str,
    name: str,
    ring: str = "0",
    mode: str = "seguranca",
) -> int:
    """Regista (ou atualiza) um servidor e gera o token do agente.

    Escreve no stdout o token (1.ª linha) e a seguir o instalador do agente, para o lab.sh passar tudo ao
    servidor de demonstração sem tocar no disco: `... add-server X | exec lab-server sh -c 'read -r T; ...'`.
    """
    import re

    s = _session(base, username, password)
    existing = next((h for h in _hosts(s, base) if h["name"] == name), None)
    form = {
        "name": name,
        "url": "",
        "environment": "Laboratorio",
        "wpscan_enabled": "off",
        "greenbone_enabled": "off",
        "server_enabled": "on",
        "enabled": "on",
        "patch_ring": ring,
        "patch_mode": mode,
        "patch_reboot": "off",
        "lynis": "on",
        "criticality": "baixo",
        "exposure": "interno",
        "data_class": "interno",
        "tags": "laboratorio",
        "notes": "servidor de demonstração",
    }
    resp = s.post(f"{base}/hosts/{existing['id']}" if existing else f"{base}/hosts", data=form, timeout=15)
    if resp.status_code not in (200, 204):
        print(f"não foi possível gravar o servidor ({resp.status_code}): {_form_errors(resp.text)}", file=sys.stderr)
        return 1
    host = next(h for h in _hosts(s, base) if h["name"] == name)
    print(f"servidor {name} gravado: anel {ring}, modo {mode}", file=sys.stderr, flush=True)
    resp = s.post(f"{base}/servers/{host['id']}/agente", timeout=15)
    found = re.search(r'data-token="(adm_[A-Za-z0-9_-]+)"', resp.text)
    if resp.status_code != 200 or not found:
        print(f"token do agente não gerado ({resp.status_code})", file=sys.stderr)
        return 1
    installer = s.get(f"{base}/servers/agente/instalar.sh", timeout=15)
    if installer.status_code != 200:
        print(f"instalador não descarregado ({installer.status_code})", file=sys.stderr)
        return 1
    sys.stdout.write(found.group(1) + "\n" + installer.text)
    return 0


def wait_server(name: str, *, after: str = "", timeout_s: int = 300) -> int:
    """Espera pelo primeiro relatório avaliado do agente (lido do estado em disco, só leitura)."""
    from vulnflux.config import get_settings
    from vulnflux.models import Source
    from vulnflux.store import JsonStore

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        # o JsonStore carrega tudo para memória ao abrir: reabrir para ver o que o Vigia escreveu entretanto
        store = JsonStore(get_settings().data_dir)
        host = next((h for h in store.list_hosts() if h.name == name), None)
        run = store.last_run(host.id, Source.SERVER) if host else None
        if run and run.id != after and run.status.value not in ("queued", "running"):
            for step in run.steps:
                print(f"  {step.status.value:8} {step.name}: {step.detail or ''}")
            for w in run.warnings:
                print(f"  aviso: {w}")
            if run.error_message:
                print(f"  erro: {run.error_message}")
            return 0 if run.status.value in ("success", "warning") else 1
        time.sleep(3)
    print("o agente não mandou relatório a tempo", file=sys.stderr)
    return 1


def _form_errors(html: str) -> str:
    import re

    errs = re.findall(r'class="(?:err|flash flash-error)">([^<]+)<', html)
    return "; ".join(e.strip() for e in errs) or html[:300]


def _hosts(s, base: str) -> list[dict]:
    data = s.get(f"{base}/hosts/export.json", timeout=15).json()
    return data.get("hosts", data) if isinstance(data, dict) else data


def wait_run(s, base: str, run_id: str, timeout_s: int, *, every: int = 20) -> dict:
    """Espera pelo fim de uma execução, mostrando o passo atual quando muda."""
    deadline, last = time.monotonic() + timeout_s, ""
    while time.monotonic() < deadline:
        run = s.get(f"{base}/runs/{run_id}.json", timeout=30).json()
        cur = next((st for st in reversed(run.get("steps", [])) if st["status"] == "running"), None)
        line = f"{cur['name']}: {cur.get('detail', '')}" if cur else run["status"]
        if line != last:
            print(f"  [{time.strftime('%H:%M:%S')}] {line}", flush=True)
            last = line
        if run["status"] not in ("queued", "running"):
            return run
        time.sleep(every)
    return {"status": "timeout", "steps": [], "stats": {}}


def gb_scan(
    base: str,
    username: str,
    password: str,
    name: str,
    target: str,
    profile: str = "rapido",
    minutes: int = 240,
    *,
    scan: bool = True,
) -> int:
    """Regista (ou atualiza) um host só para o Greenbone, corre o scan e mostra a duração e os achados."""
    s = _session(base, username, password)
    existing = next((h for h in _hosts(s, base) if h["name"] == name), None)
    form = {
        "name": name,
        "url": "",
        "scan_target": target,
        "environment": "Laboratorio",
        "wpscan_enabled": "off",
        "greenbone_enabled": "on",
        "enabled": "on",
        "greenbone_profile": profile,
        "criticality": "alto",
        "exposure": "interno",
        "data_class": "interno",
        "tags": "laboratorio,alvo-vulneravel",
        "notes": "alvo de laboratório com vulnerabilidades conhecidas",
    }
    resp = s.post(f"{base}/hosts/{existing['id']}" if existing else f"{base}/hosts", data=form, timeout=15)
    if resp.status_code not in (200, 204):
        print(f"não foi possível gravar o host ({resp.status_code}): {_form_errors(resp.text)}", file=sys.stderr)
        return 1
    host = next(h for h in _hosts(s, base) if h["name"] == name)
    if not scan:
        print(f"host {name} → {target} pronto em Hosts (perfil {profile}): Greenbone → Correr agora")
        return 0
    resp = s.post(f"{base}/hosts/{host['id']}/run/greenbone", timeout=30)
    run_id = resp.headers.get("X-Run-Id")
    if not run_id:
        print(f"scan não iniciado ({resp.status_code}): {resp.headers.get('HX-Trigger', '')}", file=sys.stderr)
        return 1
    print(f"scan Greenbone {run_id}: {name} → {target}, perfil {profile}", flush=True)
    run = wait_run(s, base, run_id, minutes * 60)
    scan = next((st for st in run.get("steps", []) if st["name"] == "Scan"), None)
    scan_s = None
    if scan and scan.get("started_at") and scan.get("finished_at"):
        from datetime import datetime

        scan_s = (
            datetime.fromisoformat(scan["finished_at"]) - datetime.fromisoformat(scan["started_at"])
        ).total_seconds()
    for st in run.get("steps", []):
        print(f"  {st['status']:8} {st['name']}: {st.get('detail', '')}")
    out = {
        "status": run["status"],
        "profile": profile,
        "scan_minutes": round(scan_s / 60, 1) if scan_s else None,
        "by_severity": run.get("stats", {}).get("by_severity"),
        "findings": run.get("stats", {}).get("findings_total"),
        "cvss9": run.get("stats", {}).get("cvss9"),
        "top": run.get("stats", {}).get("top", [])[:12],
        "discovery": run.get("stats", {}).get("discovery"),
        "ports_detected": run.get("stats", {}).get("ports_detected"),
        "results": [f"{r['cvss']} {r['name']} ({r['port']})" for r in run.get("stats", {}).get("results", [])[:25]],
        "warnings": run.get("warnings", [])[:5],
        "error": run.get("error_message"),
    }
    print(json.dumps(out, ensure_ascii=False), flush=True)
    return 0 if run["status"] in ("success", "warning") else 1


def main(argv: list[str]) -> int:
    if argv[:1] == ["gb-scan"] and len(argv) >= 3:
        args = [a for a in argv[1:] if not a.startswith("--")]
        return gb_scan(
            os.environ.get("LAB_VF_URL", "http://127.0.0.1:8080"),
            os.environ.get("VF_ADMIN_USER", "admin"),
            _secret("VF_ADMIN_PASSWORD", "/run/secrets/vf_admin_password"),
            args[0],
            args[1],
            args[2] if len(args) > 2 else "rapido",
            int(args[3]) if len(args) > 3 else 240,
            scan="--sem-scan" not in argv,
        )
    if argv[:1] == ["add-server"] and len(argv) >= 2:
        return add_server(
            os.environ.get("LAB_VF_URL", "http://127.0.0.1:8080"),
            os.environ.get("VF_ADMIN_USER", "admin"),
            _secret("VF_ADMIN_PASSWORD", "/run/secrets/vf_admin_password"),
            *argv[1:4],
        )
    if argv[:1] == ["wait-server"] and len(argv) >= 2:
        return wait_server(argv[1], after=argv[2] if len(argv) > 2 else "")
    if argv[:1] == ["risk"]:
        return trigger_risk(
            os.environ.get("LAB_VF_URL", "http://127.0.0.1:8080"),
            os.environ.get("VF_ADMIN_USER", "admin"),
            _secret("VF_ADMIN_PASSWORD", "/run/secrets/vf_admin_password"),
            download="--no-download" not in argv,
        )
    if argv[:1] == ["dd-verificar"] and len(argv) >= 2:
        estado, msg = dd_verificar(argv[1], sys.stdin.read().strip(), verify="--sem-tls" not in argv)
        print(msg, file=sys.stderr if not estado else sys.stdout)
        return 0 if estado else 1
    if argv[:1] != ["dd-token"]:
        print(__doc__)
        return 2
    outputs = [
        Path(p) for p in os.environ.get("LAB_DD_TOKEN_FILES", os.environ.get("LAB_DD_TOKEN_FILE", "")).split(",") if p
    ] or [Path("/run/secrets/vf_dd_token")]
    url = os.environ.get("LAB_DD_URL", "http://dd-nginx:8080")
    modo = os.environ.get("LAB_DD_MODO", "local").strip().lower()
    todos = outputs + [Path(p) for p in os.environ.get("LAB_DD_PORTAL_TOKEN_FILES", "").split(",") if p]
    if modo == "desligado":
        _apagar(todos)
        print("DefectDojo desligado: sem token para o Vigia e o portal", flush=True)
        return 0
    if modo == "externo":
        path = os.environ.get("LAB_DD_TOKEN_API_FILE", "")
        token = Path(path).read_text().strip() if path and Path(path).is_file() else ""
        verify = os.environ.get("LAB_DD_VERIFY_TLS", "true").strip().lower() not in ("0", "false", "no", "nao")
        return dd_token_externo(url, token, todos, verify=verify)
    if modo != "local":
        print(f"LAB_DD_MODO desconhecido: {modo} (local | externo | desligado)", file=sys.stderr)
        return 2
    portal = [Path(p) for p in os.environ.get("LAB_DD_PORTAL_TOKEN_FILES", "").split(",") if p]
    rc = dd_token(url, os.environ.get("LAB_DD_USER", "admin"), _secret("LAB_DD_PASSWORD"), outputs)
    if rc != 0 or not portal:
        return rc
    # o portal só lê: token de um utilizador com o papel Reader, não o do admin
    admin = outputs[0].read_text().strip()
    pw_file = os.environ.get("LAB_DD_PORTAL_PASSWORD_FILE", "")
    pw = Path(pw_file).read_text().strip() if pw_file and Path(pw_file).is_file() else ""
    leitor = dd_token_leitor(url, admin, pw) if pw else None
    _gravar(portal, leitor or admin)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
