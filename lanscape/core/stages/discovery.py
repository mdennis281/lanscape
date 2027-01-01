"""Address-enumerating device discovery stages (ICMP, ARP, Poke+ARP)."""

from typing import List, Optional

from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.scan_context import ScanContext
from lanscape.core.models.enums import StageType, WarningCategory
from lanscape.core.models.scan import ScanErrorInfo, StageEvalContext
from lanscape.core.scan_config import (
    ICMPDiscoveryStageConfig,
    ARPDiscoveryStageConfig,
    PokeARPDiscoveryStageConfig,
    ICMPARPDiscoveryStageConfig,
    ResilienceConfig,
)
from lanscape.core.models.scan import ScanWarningInfo
from lanscape.core.net_tools.device import Device
from lanscape.core.device_alive import IcmpLookup, ArpLookup, ArpCacheLookup, Poker
from lanscape.core.ip_parser import IPAddress
from lanscape.core.decorators import job_tracker
from lanscape.core.threadpool_retry import (
    ThreadPoolRetryManager, RetryJob, RetryConfig, MultiplierController,
)


def _check_icmp_fallback(stage: ScanStageMixin, context: ScanContext) -> None:
    """Emit a one-time warning if ICMP fell back to system ping."""
    if IcmpLookup.used_fallback():
        context.warnings.append(ScanWarningInfo(
            category=WarningCategory.CAPABILITY,
            title="Using system ping fallback",
            body=(
                "Raw ICMP sockets are unavailable (permission denied). "
                "Falling back to the system `ping` command, which is slower.\n\n"
                "Run with elevated privileges for faster ICMP scanning."
            ),
            stage=stage.stage_name,
        ))
        IcmpLookup.reset_fallback_flag()


def _build_retry_infra(
    stage: ScanStageMixin,
    context: ScanContext,
    t_cnt: int,
    resilience: ResilienceConfig,
):
    """Build the retry manager + multiplier controller used by all discovery stages."""
    def on_warning(warning: ScanWarningInfo):
        context.warnings.append(warning)
        stage.log.warning("Stage warning [%s]: %s", warning.category, warning.title)

    mc = MultiplierController(
        initial_multiplier=resilience.t_multiplier,
        decrease_percent=resilience.failure_multiplier_decrease,
        debounce_sec=resilience.failure_debounce_sec,
        min_multiplier=0.1,
        on_warning=on_warning,
    )
    mc.stage_name = stage.stage_name

    retry_config = RetryConfig(
        max_retries=resilience.failure_retry_cnt,
        multiplier_decrease=resilience.failure_multiplier_decrease,
        debounce_sec=resilience.failure_debounce_sec,
    )

    def on_error(job_id: str, error: Exception, tb_str: str):
        context.errors.append(ScanErrorInfo(
            basic=f"Error scanning IP {job_id}: {error}",
            traceback=tb_str,
        ))

    # Pass the unscaled base count — MultiplierController (initial_multiplier=t_multiplier)
    # applies the multiplier itself, so pre-scaling here would double-apply it.
    retry_manager = ThreadPoolRetryManager(
        max_workers=max(1, t_cnt),
        retry_config=retry_config,
        multiplier_controller=mc,
        thread_name_prefix=stage.__class__.__name__,
        on_job_error=on_error,
        should_stop=lambda: stage.terminate_requested,
    )
    return retry_manager, resilience.failure_retry_cnt


# ═══════════════════════════════════════════════════════════════════
#  ICMP Discovery
# ═══════════════════════════════════════════════════════════════════


class ICMPDiscoveryStage(ScanStageMixin):
    """Discover devices via ICMP / ICMPv6 echo requests (ping)."""

    stage_type = StageType.ICMP_DISCOVERY
    stage_name = "ICMP Discovery"
    counter_label = "IPs scanned"

    def __init__(
        self,
        cfg: ICMPDiscoveryStageConfig,
        subnet_ips: List[IPAddress],
        *,
        resilience: ResilienceConfig | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.subnet_ips = subnet_ips
        self.resilience = resilience or ResilienceConfig()

    def execute(self, context: ScanContext) -> None:
        self.total = len(self.subnet_ips)
        retry_mgr, max_retries = _build_retry_infra(
            self, context, self.cfg.t_cnt, self.resilience,
        )

        @job_tracker
        def _check(ip_str: str):
            if not self.running:
                return
            device = Device(ip=ip_str)
            IcmpLookup.execute(device, self.cfg.ping_config)
            self.increment()
            if device.alive:
                self.log.debug("[%s] alive via ICMP", ip_str)
                device.stage = 'resolving'
                context.add_device(device)
                device.get_metadata(hostname_config=self.cfg.hostname_config)
                device.stage = 'found'

        jobs = [
            RetryJob(job_id=str(ip), func=_check, args=(str(ip),), max_retries=max_retries)
            for ip in self.subnet_ips
        ]
        retry_mgr.execute_all(jobs)
        _check_icmp_fallback(self, context)


# ═══════════════════════════════════════════════════════════════════
#  ARP Broadcast Discovery  (IPv4 only)
# ═══════════════════════════════════════════════════════════════════


class ARPDiscoveryStage(ScanStageMixin):
    """Discover devices via Scapy ARP broadcast requests (IPv4 only)."""

    stage_type = StageType.ARP_DISCOVERY
    stage_name = "ARP Discovery"
    counter_label = "IPs scanned"

    def __init__(
        self,
        cfg: ARPDiscoveryStageConfig,
        subnet_ips: List[IPAddress],
        *,
        resilience: ResilienceConfig | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.subnet_ips = subnet_ips
        self.resilience = resilience or ResilienceConfig()

    @classmethod
    def check_availability(cls, eval_ctx: StageEvalContext) -> Optional[str]:
        if eval_ctx.is_ipv6:
            return "ARP discovery is IPv4-only"
        if not eval_ctx.is_local:
            return "ARP requires a local IPv4 subnet"
        if not eval_ctx.arp_supported:
            return "ARP not supported on this system"
        return None

    def execute(self, context: ScanContext) -> None:
        self.total = len(self.subnet_ips)
        retry_mgr, max_retries = _build_retry_infra(
            self, context, self.cfg.t_cnt, self.resilience,
        )

        @job_tracker
        def _check(ip_str: str):
            if not self.running:
                return
            device = Device(ip=ip_str)
            ArpLookup.execute(device, self.cfg.arp_config)
            self.increment()
            if device.alive:
                self.log.debug("[%s] alive via ARP", ip_str)
                device.stage = 'resolving'
                context.add_device(device)
                device.get_metadata(hostname_config=self.cfg.hostname_config)
                device.stage = 'found'

        jobs = [
            RetryJob(job_id=str(ip), func=_check, args=(str(ip),), max_retries=max_retries)
            for ip in self.subnet_ips
        ]
        retry_mgr.execute_all(jobs)


# ═══════════════════════════════════════════════════════════════════
#  Poke → ARP Cache Discovery
# ═══════════════════════════════════════════════════════════════════


class PokeARPDiscoveryStage(ScanStageMixin):
    """Discover devices by TCP-poking then reading the OS ARP cache."""

    stage_type = StageType.POKE_ARP_DISCOVERY
    stage_name = "Poke → ARP Discovery"
    counter_label = "IPs scanned"

    def __init__(
        self,
        cfg: PokeARPDiscoveryStageConfig,
        subnet_ips: List[IPAddress],
        *,
        resilience: ResilienceConfig | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.subnet_ips = subnet_ips
        self.resilience = resilience or ResilienceConfig()

    @classmethod
    def check_availability(cls, eval_ctx: StageEvalContext) -> Optional[str]:
        if eval_ctx.is_ipv6:
            return "Poke+ARP discovery is IPv4-only"
        if not eval_ctx.is_local:
            return "Poke+ARP requires a local IPv4 subnet"
        return None

    def execute(self, context: ScanContext) -> None:
        self.total = len(self.subnet_ips)
        retry_mgr, max_retries = _build_retry_infra(
            self, context, self.cfg.t_cnt, self.resilience,
        )

        @job_tracker
        def _check(ip_str: str):
            if not self.running:
                return
            device = Device(ip=ip_str)
            Poker.execute(device, self.cfg.poke_config)
            if not device.alive:
                ArpCacheLookup.execute(device, self.cfg.arp_cache_config)
            self.increment()
            if device.alive:
                self.log.debug("[%s] alive via Poke→ARP", ip_str)
                device.stage = 'resolving'
                context.add_device(device)
                device.get_metadata(hostname_config=self.cfg.hostname_config)
                device.stage = 'found'

        jobs = [
            RetryJob(job_id=str(ip), func=_check, args=(str(ip),), max_retries=max_retries)
            for ip in self.subnet_ips
        ]
        retry_mgr.execute_all(jobs)


# ═══════════════════════════════════════════════════════════════════
#  ICMP → ARP Cache Discovery
# ═══════════════════════════════════════════════════════════════════


class ICMPARPDiscoveryStage(ScanStageMixin):
    """Discover devices by ICMP ping then reading the OS ARP / NDP cache."""

    stage_type = StageType.ICMP_ARP_DISCOVERY
    stage_name = "ICMP → ARP Discovery"
    counter_label = "IPs scanned"

    def __init__(
        self,
        cfg: ICMPARPDiscoveryStageConfig,
        subnet_ips: List[IPAddress],
        *,
        resilience: ResilienceConfig | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.subnet_ips = subnet_ips
        self.resilience = resilience or ResilienceConfig()

    @classmethod
    def check_availability(cls, eval_ctx: StageEvalContext) -> Optional[str]:
        if not eval_ctx.is_local:
            return "ICMP+ARP requires a local subnet"
        return None

    def execute(self, context: ScanContext) -> None:
        self.total = len(self.subnet_ips)
        retry_mgr, max_retries = _build_retry_infra(
            self, context, self.cfg.t_cnt, self.resilience,
        )

        @job_tracker
        def _check(ip_str: str):
            if not self.running:
                return
            device = Device(ip=ip_str)
            IcmpLookup.execute(device, self.cfg.ping_config)
            if not device.alive:
                ArpCacheLookup.execute(device, self.cfg.arp_cache_config)
            self.increment()
            if device.alive:
                self.log.debug("[%s] alive via ICMP→ARP", ip_str)
                device.stage = 'resolving'
                context.add_device(device)
                device.get_metadata(hostname_config=self.cfg.hostname_config)
                device.stage = 'found'

        jobs = [
            RetryJob(job_id=str(ip), func=_check, args=(str(ip),), max_retries=max_retries)
            for ip in self.subnet_ips
        ]
        retry_mgr.execute_all(jobs)
        _check_icmp_fallback(self, context)
