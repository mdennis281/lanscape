"""Port scanning stage."""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import List

from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.scan_context import ScanContext
from lanscape.core.models.enums import StageType
from lanscape.core.models.scan import ScanErrorInfo
from lanscape.core.scan_config import PortScanStageConfig, ResilienceConfig
from lanscape.core.models.scan import ScanWarningInfo
from lanscape.core.net_tools.device import Device
from lanscape.core.port_manager import PortManager
from lanscape.core.decorators import job_tracker
from lanscape.core.threadpool_retry import (
    ThreadPoolRetryManager, RetryJob, RetryConfig, MultiplierController,
)


log = logging.getLogger(__name__)


def settings_key(cfg: PortScanStageConfig) -> str:
    """Identify the settings that change a port scan's results.

    The port list and thread counts are left out: the list is what gets
    diffed, and thread counts change speed, not results.
    """
    return cfg.model_dump_json(
        include={'port_scan_config', 'service_scan_config', 'scan_services'})


class PortScanStage(ScanStageMixin):
    """Scan open ports and identify services on discovered devices.

    A port is skipped only when an earlier stage already tested it on the
    same device **with the same result-affecting settings** (port-scan
    config, service-scan config, whether services are scanned; see
    :func:`settings_key`). So a later stage with a larger port list scans
    just the new ports, while a stage with different settings rescans
    everything. A rescanned port's service result replaces the old one.
    """

    stage_type = StageType.PORT_SCAN
    stage_name = "Port Scan"
    counter_label = "ports scanned"

    def __init__(
        self,
        cfg: PortScanStageConfig,
        *,
        resilience: ResilienceConfig | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.resilience = resilience or ResilienceConfig()

    def execute(self, context: ScanContext) -> None:
        all_ports = set(int(p) for p in PortManager().get_port_list(self.cfg.port_list).keys())

        key = settings_key(self.cfg)

        # Per device: ports not yet tested with these settings
        device_port_map: list[tuple[Device, list[int]]] = []
        for device in context.devices:
            new_ports = sorted(all_ports - context.get_scanned_ports(device.ip, key))
            if new_ports:
                device_port_map.append((device, new_ports))

        if not device_port_map:
            self.log.info(
                "Every port already scanned with these settings — skipping port scan")
            return

        self.total = sum(len(ports) for _, ports in device_port_map)

        def on_warning(warning: ScanWarningInfo) -> None:
            context.warnings.append(warning)

        mc = MultiplierController(
            initial_multiplier=self.resilience.t_multiplier,
            decrease_percent=self.resilience.failure_multiplier_decrease,
            debounce_sec=self.resilience.failure_debounce_sec,
            min_multiplier=0.1,
            on_warning=on_warning,
        )
        mc.stage_name = self.stage_name
        retry_config = RetryConfig(
            max_retries=self.resilience.failure_retry_cnt,
            multiplier_decrease=self.resilience.failure_multiplier_decrease,
            debounce_sec=self.resilience.failure_debounce_sec,
        )

        def on_error(job_id: str, error: Exception, tb_str: str) -> None:
            context.errors.append(ScanErrorInfo(
                basic=f"Error scanning ports on {job_id}: {error}",
                traceback=tb_str,
            ))

        # Pass the unscaled base count — MultiplierController (initial_multiplier=t_multiplier)
        # applies the multiplier itself, so pre-scaling here would double-apply it.
        retry_manager = ThreadPoolRetryManager(
            max_workers=max(1, self.cfg.t_cnt_device),
            retry_config=retry_config,
            multiplier_controller=mc,
            thread_name_prefix="PortScan",
            on_job_error=on_error,
            should_stop=lambda: self.terminate_requested,
        )

        jobs = [
            RetryJob(
                job_id=device.ip,
                func=self._scan_device,
                args=(device, ports, context),
                max_retries=self.resilience.failure_retry_cnt,
            )
            for device, ports in device_port_map
        ]
        retry_manager.execute_all(jobs)

    @job_tracker
    def _scan_device(
        self,
        device: Device,
        ports: List[int],
        context: ScanContext,
    ) -> None:
        """Scan all ports on a single device, then record the ports tested.

        Workers pull ports from a shared iterator instead of each port being
        queued as its own future, so a full port list costs nothing up front
        and termination takes effect after the probes already in flight.
        """
        if self.terminate_requested:
            return

        device.stage = 'scanning'
        device.ports_scanned = 0
        device.ports_to_scan = len(ports)

        pending = iter(ports)
        tested: set[int] = set()
        lock = threading.Lock()
        abort = threading.Event()

        def _drain_ports() -> None:
            while not (abort.is_set() or self.terminate_requested):
                with lock:
                    port = next(pending, None)
                if port is None:
                    return
                try:
                    self._test_port(device, port)
                except Exception as exc:  # pylint: disable=broad-except
                    log.debug('Port scan of %s:%s raised: %s', device.ip, port, exc)
                # A port cut short by termination may lack its service result,
                # so leave it unrecorded for a later stage to test again.
                if not self.terminate_requested:
                    with lock:
                        tested.add(port)

        # Leaving the block waits for the workers, so once this returns
        # nothing is still probing the device.
        with ThreadPoolExecutor(
            max_workers=self.cfg.t_cnt_port,
            thread_name_prefix=f"{device.ip}-PortScan",
        ) as executor:
            try:
                for _ in range(min(self.cfg.t_cnt_port, len(ports))):
                    executor.submit(_drain_ports)
            except Exception:
                abort.set()  # the retry manager will rerun the whole device
                raise

        device.stage = 'complete'
        context.mark_port_scanned(device.ip, tested, settings_key(self.cfg))

    @job_tracker
    def _test_port(self, device: Device, port: int) -> bool:
        """Test a single port and optionally scan its service."""
        is_open = device.test_port(port, self.cfg.port_scan_config)
        self.increment()
        if is_open and self.cfg.scan_services and not self.terminate_requested:
            device.scan_service(port, self.cfg.service_scan_config)
        return is_open
