"""Avaliação dos relatórios dos servidores (enviados pelo agente) e importação no DefectDojo.

    Relatório do agente → Avaliar → Converter → Gate → Importar no DefectDojo

É uma execução normal do Vigia (página Execuções, erros, histórico). As atualizações por anéis estão
em vulnflux.servers.cycles e vulnflux.servers.agent: o Vigia autoriza, o agente aplica e relata.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from vulnflux import events
from vulnflux.config import Settings
from vulnflux.defectdojo import DefectDojo
from vulnflux.models import Host, Source, StepStatus
from vulnflux.pipeline import RunRecorder, _gate_and_import
from vulnflux.servers import findings
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)

TEST_TITLE = "Servidor (hardening e atualizações)"


def evaluate_and_import(
    rec: RunRecorder,
    store: JsonStore,
    settings: Settings,
    host: Host,
    report: dict[str, Any],
    dd: DefectDojo | None = None,
) -> None:
    run = rec.run
    with rec.step("Avaliar") as st:
        store.save_server_report(host.id, report)
        upd = report["updates"]
        run.stats.update(
            server_status=report["status"],
            score=report["score"],
            security_updates=upd["security"],
            updates=upd["total"],
            reboot=upd["reboot"],
            packages=report.get("packages"),
        )
        if not report["complete"]:
            run.warnings.append("recolha incompleta (o script não chegou ao fim)")
        if not report.get("sudo_rules"):
            run.warnings.append("o agente não corre como root: configuração SSH, firewall e pacotes com menos detalhe")
        events.server(store, settings, host, report["status"], report["summary"])
        st.detail = (
            f"{report['summary']} · hardening {report['score'] if report['score'] is not None else '?'}/100 · "
            f"{upd['security']} atualizações de segurança"
        )
    if settings.servers_import_dd and settings.dd_configured:
        with rec.step("Converter") as st:
            generic = findings.to_generic(host.name, report)
            run.stats["findings_total"] = len(generic["findings"])
            run.stats["by_severity"] = findings.severity_counts(generic)
            rec.artifact("defectdojo-generic.json", json.dumps(generic, indent=2, ensure_ascii=False).encode())
            st.detail = f"{len(generic['findings'])} findings"
        _gate_and_import(
            rec,
            settings,
            dd or DefectDojo(settings),
            host,
            source=Source.SERVER,
            content=json.dumps(generic).encode(),
            filename="vulnflux-server.json",
            scan_type="Generic Findings Import",
            test_title=TEST_TITLE,
        )
    else:
        step = rec.begin_step("Importar no DefectDojo")
        rec.end_step(
            step,
            StepStatus.SKIPPED,
            "DefectDojo não configurado" if not settings.dd_configured else "desligado (VF_SERVERS_IMPORT_DD=false)",
        )
