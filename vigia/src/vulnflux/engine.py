"""Motor: agendamento e filas de execução.

Duas filas independentes (um worker cada), para um lote do Greenbone de várias horas
não bloquear os scans WPScan diários. Dentro de cada fila as execuções são em série.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime
from typing import Any

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from vulnflux import pipeline, schedules
from vulnflux.config import Settings
from vulnflux.health import check_all
from vulnflux.models import Host, Run, Source, Trigger
from vulnflux.risk.job import create_risk_run, execute_risk
from vulnflux.servers import agent as servers_agent
from vulnflux.servers import cycles as patch_cycles
from vulnflux.store import JsonStore

log = logging.getLogger(__name__)


class Engine:
    def __init__(self, settings: Settings, store: JsonStore, *, start_scheduler: bool = True) -> None:
        self.settings = settings
        self.store = store
        self._start_scheduler = start_scheduler
        self.lanes = {
            "wpscan": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-wpscan"),
            "greenbone": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-greenbone"),
            "misc": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-misc"),
            "risk": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-risk"),
            "servers": ThreadPoolExecutor(
                max_workers=max(1, settings.servers_concurrency), thread_name_prefix="vf-servers"
            ),
            "patch": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-patch-ring"),
            "inventario": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-inventario"),
            "radar": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-radar"),
            "conhecidas": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-conhecidas"),
            "defender": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-defender"),
            "triagem": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-triagem-dd"),
            "watch": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-watch"),
            "wpdetect": ThreadPoolExecutor(max_workers=1, thread_name_prefix="vf-wpdetect-lane"),
        }
        self._busy: dict[str, int] = {name: 0 for name in self.lanes}
        # a última tarefa submetida em cada fila: os automatismos acompanham-na até acabar (resultado real)
        self.futuros: dict[str, Future[Any]] = {}
        self._lock = threading.Lock()
        self._perimetro_busy = False
        self.scheduler = BackgroundScheduler(timezone=settings.timezone)
        self.schedule_errors: dict[str, str] = {}

    # ------------------------------------------------------------------ ciclo de vida
    def start(self) -> None:
        recovered = self.store.recover_interrupted()
        if recovered:
            log.warning("%d execuções marcadas como interrompidas após reinício", recovered)
        purged = self.store.purge_older_than(self.settings.retention_days)
        if purged:
            log.info("%d execuções antigas removidas (retenção %d dias)", purged, self.settings.retention_days)
        if not self._start_scheduler:
            return
        if self.settings.agendador == "n8n":
            # cada automatismo é um workflow no n8n, que chama POST /api/automatismos/<id> (vulnflux.automatismos)
            log.info("agendador: n8n (o Vigia não agenda; espera os pedidos dos workflows)")
            return
        schedules.apply_overrides(self.settings, self.store)
        for job_id in self._cron_specs():
            self._schedule(job_id)
        if self.settings.servers_enabled:
            self.scheduler.add_job(
                self.advance_patch, "interval", minutes=10, id="patch_advance", name="Portões dos anéis"
            )
        if self.settings.watch_enabled:
            self.scheduler.add_job(
                self.trigger_watch,
                "interval",
                minutes=max(5, self.settings.watch_interval_minutes),
                id="watch",
                name="Vigilante de atualizações",
                max_instances=1,
                coalesce=True,
            )
        if self.settings.radar_enabled:
            self.scheduler.add_job(
                self.trigger_radar,
                "interval",
                minutes=max(10, self.settings.radar_minutos),
                id="radar",
                name="Radar de vulnerabilidades",
                max_instances=1,
                coalesce=True,
                next_run_time=datetime.now(self.scheduler.timezone),
            )
        self.scheduler.add_job(
            self.refresh_health,
            "interval",
            minutes=10,
            id="health",
            name="Saúde",
            next_run_time=datetime.now(self.scheduler.timezone),
        )
        self.scheduler.add_job(
            lambda: self.store.purge_older_than(self.settings.retention_days),
            CronTrigger(hour=4, minute=11, timezone=self.settings.timezone),
            id="purge",
            name="Limpeza",
        )
        self.scheduler.start()

    def _cron_specs(self) -> dict[str, tuple[str, str, Callable[[], Any], bool]]:
        """Tarefas com agenda cron: id → (nome, expressão, função, ativa)."""
        s = self.settings
        return {
            "wpscan_batch": ("Lote WPScan", s.wpscan_cron, lambda: self.trigger_wpscan_batch(Trigger.SCHEDULE), True),
            "wpscan_deep": (
                "Lote WPScan completo (semanal)",
                s.wpscan_deep_cron,
                lambda: self.trigger_wpscan_batch(Trigger.SCHEDULE, profile="completo"),
                s.wpscan_mode == "partilhado",
            ),
            "wp_detect": ("Deteção WordPress", s.wp_detect_cron, self.trigger_wp_detect, True),
            "greenbone_batch": (
                "Lote Greenbone",
                s.greenbone_cron,
                lambda: self.trigger_greenbone_batch(Trigger.SCHEDULE),
                s.greenbone_enabled,
            ),
            "risk_daily": (
                "Prioridades (KEV/EPSS/exploits)",
                s.risk_cron,
                lambda: self.trigger_risk(Trigger.SCHEDULE),
                s.risk_enabled,
            ),
            "servers_check": (
                "Verificação dos servidores",
                s.servers_cron,
                lambda: self.trigger_servers_check(Trigger.SCHEDULE),
                s.servers_enabled,
            ),
            "perimetro": (
                "Descoberta do perímetro",
                s.perimetro_cron,
                self.trigger_perimetro,
                True,
            ),
            "patch_cycle": (
                "Ciclo de atualizações (anéis)",
                s.patch_cron,
                lambda: self.start_patch_cycle(Trigger.SCHEDULE),
                s.servers_enabled,
            ),
            "inventario": (
                "Inventário (CMDB, Defender, vCenter, AD)",
                s.inventario_cron,
                self.trigger_inventario,
                True,
            ),
        }

    def _schedule(self, job_id: str) -> None:
        name, expr, fn, active = self._cron_specs()[job_id]
        if self.scheduler.get_job(job_id):
            self.scheduler.remove_job(job_id)
        self.schedule_errors.pop(job_id, None)
        if active and expr.strip():
            self._add_cron(job_id, name, expr, fn)

    def reschedule(self, job_id: str) -> None:
        """Depois de uma agenda mudar na interface: aplica já, sem reiniciar."""
        if self._start_scheduler and self.scheduler.running:
            self._schedule(job_id)

    def _add_cron(self, job_id: str, name: str, expr: str, fn: Callable[[], Any]) -> None:
        try:
            trigger = CronTrigger.from_crontab(expr, timezone=self.settings.timezone)
        except ValueError as exc:
            self.schedule_errors[job_id] = f"expressão cron inválida '{expr}': {exc}"
            log.error(self.schedule_errors[job_id])
            return
        self.scheduler.add_job(
            fn, trigger, id=job_id, name=name, max_instances=1, coalesce=True, misfire_grace_time=3600
        )

    def shutdown(self) -> None:
        if self.scheduler.running:
            self.scheduler.shutdown(wait=False)
        for lane in self.lanes.values():
            lane.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ filas
    def _submit(self, lane: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Future[Any]:
        def wrapper() -> Any:
            with self._lock:
                self._busy[lane] += 1
            try:
                return fn(*args, **kwargs)
            except Exception:
                log.exception("tarefa na fila %s falhou", lane)
                raise  # fica no Future: quem acompanha (automatismos) vê a falha
            finally:
                with self._lock:
                    self._busy[lane] -= 1

        fut = self.lanes[lane].submit(wrapper)
        self.futuros[lane] = fut
        return fut

    def busy(self, lane: str) -> bool:
        with self._lock:
            return self._busy[lane] > 0

    # ------------------------------------------------------------------ ações
    def trigger_wpscan_batch(self, trigger: Trigger = Trigger.MANUAL, profile: str | None = None) -> list[str]:
        run_ids = pipeline.plan_wpscan_batch(self.store, self.settings, trigger)
        self._submit("wpscan", pipeline.execute_wpscan_batch, self.store, self.settings, run_ids, profile=profile)
        return run_ids

    def trigger_greenbone_batch(
        self, trigger: Trigger = Trigger.MANUAL, host_ids: list[str] | None = None
    ) -> list[str]:
        run_ids = pipeline.plan_greenbone_batch(self.store, trigger, host_ids)
        if run_ids:
            self._submit("greenbone", pipeline.execute_greenbone_batch, self.store, self.settings, run_ids)
        return run_ids

    def trigger_wp_detect(self, host_ids: list[str] | None = None) -> bool:
        """Verifica que hosts são WordPress. False se já houver uma verificação em curso."""
        if self.busy("wpdetect"):
            return False
        from vulnflux.wordpress.detect import run

        self._submit("wpdetect", run, self.store, self.settings, host_ids)
        return True

    def trigger_watch(self) -> bool:
        """Verificação do vigilante na sua própria fila. False se já houver uma em curso."""
        if self.busy("watch"):
            return False
        from vulnflux.watch.watcher import run_watch

        self._submit("watch", run_watch, self.store, self.settings)
        return True

    def run_host(self, host: Host, source: Source) -> Run | None:
        """Execução manual de um host. Devolve None se já houver uma ativa (ou se for só registo)."""
        if host.passivo:
            return None
        if source is Source.GREENBONE:
            ids = self.trigger_greenbone_batch(Trigger.MANUAL, [host.id])
            return self.store.get_run(ids[0]) if ids else None
        if source is Source.SERVER:
            self.request_server_reports([host.id])  # o agente manda na próxima consulta
            return None
        run = pipeline.create_run(self.store, host, Source.WPSCAN, Trigger.MANUAL)
        if run:
            self._submit("wpscan", pipeline.execute_wpscan_batch, self.store, self.settings, [run.id])
        return run

    # ------------------------------------------------------------------ servidores
    def request_server_reports(self, host_ids: list[str] | None = None) -> list[str]:
        """Pede relatório já aos agentes (veem o pedido na próxima consulta, até 15 min)."""
        ids = [
            h.id
            for h in self.store.list_hosts()
            if h.source_enabled(Source.SERVER) and (host_ids is None or h.id in host_ids)
        ]
        servers_agent.request_report(self.store, ids)
        return ids

    def ingest_server_report(self, run_id: str) -> None:
        self._submit("servers", servers_agent.execute_ingest, self.store, self.settings, run_id)

    def trigger_servers_check(self, trigger: Trigger = Trigger.MANUAL, host_ids: list[str] | None = None) -> list[str]:
        """Agendado: marca os servidores cujo agente deixou de mandar relatórios."""
        return servers_agent.check_silence(self.store, self.settings)

    def start_patch_cycle(self, trigger: Trigger = Trigger.MANUAL, actor: str = "agendamento") -> dict | None:
        cycle = patch_cycles.new_cycle(self.store, self.settings, trigger, actor)
        if cycle is not None:
            self.advance_patch()
        return cycle

    def advance_patch(self) -> None:
        def start(cycle_id: str, idx: int) -> None:
            cycle = self.store.get_cycle(cycle_id) or {}
            patch_cycles.request_ring(
                self.store, self.settings, cycle_id, idx, Trigger(cycle.get("trigger", "schedule"))
            )

        patch_cycles.advance(self.store, self.settings, start)

    def trigger_perimetro(self) -> bool:
        """Descoberta do perímetro em segundo plano (uma de cada vez)."""
        from vulnflux import perimetro

        with self._lock:
            if self._perimetro_busy:
                return False
            self._perimetro_busy = True

        def job() -> None:
            try:
                perimetro.discover(self.store, self.settings)
            finally:
                with self._lock:
                    self._perimetro_busy = False

        self._submit("misc", job)
        return True

    def trigger_inventario(self, so: str | None = None) -> bool:
        """Recolha do inventário (todas as fontes ligadas, ou só `so`) e reconciliação, na sua fila."""
        if self.busy("inventario"):
            return False
        from vulnflux.inventario import servico

        def job() -> None:
            servico.recolher(self.store, self.settings, so)
            if self.settings.radar_enabled:
                self.trigger_radar()  # o inventário mudou: os avisos voltam a ser cruzados
            if self.settings.conhecidas_enabled:
                self.trigger_conhecidas()  # e as vulnerabilidades já conhecidas voltam a ser procuradas

        self._submit("inventario", job)
        return True

    def trigger_radar(self) -> bool:
        if self.busy("radar"):
            return False
        from vulnflux.radar import servico

        self._submit("radar", servico.ronda, self.store, self.settings)
        return True

    def trigger_risk(self, trigger: Trigger = Trigger.MANUAL, *, download: bool = True) -> Run | None:
        run = create_risk_run(self.store, trigger)
        if run is not None:
            self._submit("risk", execute_risk, self.store, self.settings, run.id, download=download)
        return run

    # ------------------------------------------------------------------ botões → n8n
    @property
    def via_n8n(self) -> bool:
        return self.settings.agendador == "n8n"

    def pedir_n8n(self, aid: str, dados: dict[str, Any] | None = None) -> tuple[bool, str]:
        """Um botão do Vigia com o n8n a mandar: chama o webhook do workflow (POST /webhook/adamastor/<id>).

        O n8n responde logo (202) e o workflow corre: faz o trabalho e entrega o resultado ao Vigia."""
        import requests

        from vulnflux.n8n_workflows import webhook_path

        url = f"{self.settings.n8n_url.rstrip('/')}/webhook/{webhook_path(aid)}"
        token = self.settings.n8n_webhook_token.get_secret_value()
        if not token:
            return False, "falta o token dos webhooks do n8n no cofre (n8n/webhook_token)"
        try:
            r = requests.post(url, json=dados or {}, headers={"Authorization": f"Bearer {token}"}, timeout=15)
        except requests.RequestException as exc:
            return False, f"o n8n não respondeu ({exc.__class__.__name__})"
        if r.status_code == 404:
            return False, "o workflow não está publicado no n8n (./scripts/lab.sh n8n workflows)"
        if r.status_code >= 400:
            return False, f"o n8n recusou o pedido (HTTP {r.status_code})"
        from vulnflux import automatismos

        automatismos.registar(self.store, aid, "pedido", "vigia", "botão no Vigia → workflow no n8n")
        return True, "pedido ao n8n"

    # ------------------------------------------------------------------ com o n8n (ponte)
    # O n8n foi buscar lá fora (feeds, fontes do radar); aqui só se processa o que ele trouxe.
    def trigger_risk_n8n(self, trigger: Trigger = Trigger.SCHEDULE) -> Run | None:
        from vulnflux import ponte
        from vulnflux.risk.feeds import FeedCache

        run = create_risk_run(self.store, trigger)
        if run is None:
            return None
        cache = FeedCache(self.settings, self.store, ponte.processar_com(self.settings, "feeds"))  # type: ignore[arg-type]

        def job() -> Run | None:
            try:
                return execute_risk(self.store, self.settings, run.id, download=True, cache=cache)
            finally:
                ponte.Respostas(self.settings, "feeds").limpar()

        self._submit("risk", job)
        return run

    def trigger_inventario_n8n(self) -> bool:
        """O n8n já trouxe as respostas da UCMDB, do Defender e do vCenter (e a AD): converter e reconciliar."""
        if self.busy("inventario"):
            return False
        from vulnflux import ponte
        from vulnflux.inventario import servico

        def job() -> dict[str, Any]:
            try:
                return servico.recolher(
                    self.store, self.settings, session=ponte.processar_com(self.settings, "inventario"), via_n8n=True
                )
            finally:
                ponte.Respostas(self.settings, "inventario").limpar()
                if self.settings.conhecidas_enabled:
                    self.trigger_conhecidas()

        self._submit("inventario", job)
        return True

    def trigger_cmdb_n8n(self) -> bool:
        """Só a UCMDB, pelo workflow «CMDB»: o n8n trouxe os relatórios, os IPs e o software dos servidores."""
        if self.busy("inventario"):
            return False
        from vulnflux import ponte
        from vulnflux.inventario import servico

        def job() -> dict[str, Any]:
            try:
                return servico.recolher(
                    self.store,
                    self.settings,
                    "ucmdb",
                    session=ponte.processar_com(self.settings, "cmdb"),
                    via_n8n=True,
                )
            finally:
                ponte.Respostas(self.settings, "cmdb").limpar()
                if self.settings.conhecidas_enabled:
                    self.trigger_conhecidas()

        self._submit("inventario", job)
        return True

    def trigger_defender(self) -> bool:
        """Sem o n8n: o Vigia pede o token ao Entra ID e procura os servidores registados no Defender."""
        if self.busy("defender"):
            return False
        from vulnflux.defender import servico

        def job() -> dict[str, Any]:
            res = servico.procurar(self.store, self.settings, servico.sessao_direta(self.settings))
            if not res.get("ok"):
                raise RuntimeError(res.get("erro") or "Defender: a leitura falhou")
            return res

        self._submit("defender", job)
        return True

    def trigger_defender_n8n(self) -> bool:
        """O n8n trouxe as respostas do Defender (com o token dele): encontrar cada servidor registado."""
        if self.busy("defender"):
            return False
        from vulnflux import ponte
        from vulnflux.defender import servico

        def job() -> dict[str, Any]:
            try:
                res = servico.procurar(self.store, self.settings, ponte.processar_com(self.settings, "defender"))
            finally:
                ponte.Respostas(self.settings, "defender").limpar()
            if not res.get("ok"):
                raise RuntimeError(res.get("erro") or "Defender: a leitura falhou")
            return res

        self._submit("defender", job)
        return True

    def trigger_envio_dd(self, host_ids: list[str] | None = None) -> bool:
        """Os verdadeiros positivos da triagem → DefectDojo (todos os servidores, ou só estes)."""
        if not self.settings.dd_configured:
            return False
        from vulnflux import envio_dd

        self._submit("triagem", envio_dd.enviar, self.store, self.settings, host_ids)
        return True

    def trigger_conhecidas(self) -> bool:
        """Vulnerabilidades já conhecidas do que temos (KEV, fim de suporte, NVD, Red Hat), pedidas pelo Vigia.
        Para passar pelo n8n: a sonda "conhecidas" já está na ponte; o processamento seria
        `servico.executar(store, settings, ponte.processar_com(settings, "conhecidas"), pausa=False)`."""
        if self.busy("conhecidas"):
            return False
        from vulnflux.conhecidas import servico

        self._submit("conhecidas", servico.executar, self.store, self.settings)
        return True

    def trigger_perimetro_n8n(self) -> bool:
        """O n8n já trouxe o RIPE, o RIPEstat, o crt.sh e o RDAP: gerar sugestões e reavaliar a exposição."""
        from vulnflux import perimetro, ponte

        with self._lock:
            if self._perimetro_busy:
                return False
            self._perimetro_busy = True

        def job() -> dict[str, Any]:
            try:
                return perimetro.discover(
                    self.store,
                    self.settings,
                    session=ponte.processar_com(self.settings, "perimetro"),
                    sleep=lambda _s: None,
                )
            finally:
                ponte.Respostas(self.settings, "perimetro").limpar()
                with self._lock:
                    self._perimetro_busy = False

        self._submit("misc", job)
        return True

    def trigger_watch_n8n(self) -> bool:
        """O n8n já trouxe as versões (WordPress.org, GitHub, RSS) e o feed da Wordfence: comparar e avisar."""
        if self.busy("watch"):
            return False
        from vulnflux import ponte
        from vulnflux.watch.watcher import run_watch

        def job() -> dict[str, Any]:
            tok = ponte.SESSAO.set(ponte.processar_com(self.settings, "watch"))
            try:
                return run_watch(self.store, ponte._sem_wpscan(self.settings))  # noqa: SLF001
            finally:
                ponte.SESSAO.reset(tok)
                ponte.Respostas(self.settings, "watch").limpar()

        self._submit("watch", job)
        return True

    def trigger_radar_n8n(self) -> bool:
        if self.busy("radar"):
            return False
        from vulnflux import ponte
        from vulnflux.radar import servico

        agora = ponte._inicio(self.settings, "radar")  # noqa: SLF001

        def job() -> dict[str, Any]:
            try:
                return servico.ronda(
                    self.store, self.settings, ponte.processar_com(self.settings, "radar"), agora=agora
                )
            finally:
                ponte.Respostas(self.settings, "radar").limpar()

        self._submit("radar", job)
        return True

    def refresh_health(self) -> None:
        self._submit("misc", check_all, self.settings, self.store)

    def next_runs(self) -> list[dict[str, Any]]:
        out = []
        if self.settings.agendador == "n8n":
            from vulnflux.automatismos import registo

            return [{"id": a.id, "name": a.nome, "next": None, "por": "n8n"} for a in registo(self).values() if a.ativo]
        if not self.scheduler.running:
            return out
        for job in self.scheduler.get_jobs():
            out.append({"id": job.id, "name": job.name, "next": job.next_run_time})
        return sorted(out, key=lambda j: (j["next"] is None, j["next"] or datetime.max))
