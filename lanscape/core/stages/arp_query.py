"""ARP query stage: harvest devices from the OS ARP table without probing."""

import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, List, Optional

from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.scan_context import ScanContext
from lanscape.core.models.enums import StageType, WarningCategory
from lanscape.core.models.scan import StageEvalContext, ScanWarningInfo
from lanscape.core.scan_config import ARPQueryStageConfig
from lanscape.core.net_tools.device import Device
from lanscape.core.neighbor_table import NeighborTableService, NeighborEntry
from lanscape.core.ip_parser import parse_ip_input


def build_ipv4_target_filter(subnet: str) -> Callable[[str], bool]:
    """Return a predicate: is this IPv4 address one of the scan's targets?

    Mirrors how the subnet input is enumerated elsewhere: CIDR parts match by
    containment (excluding the network and broadcast addresses, except for
    /31 and /32); ranges and single addresses match exactly.
    """
    networks: List[ipaddress.IPv4Network] = []
    exact: set[str] = set()
    for part in (p.strip() for p in subnet.split(',')):
        if not part:
            continue
        if '/' in part:
            net = ipaddress.ip_network(part, strict=False)
            if net.version == 4:
                networks.append(net)
        else:
            exact.update(str(ip) for ip in parse_ip_input(part) if ip.version == 4)

    def _matches(ip: str) -> bool:
        if ip in exact:
            return True
        addr = ipaddress.ip_address(ip)
        for net in networks:
            if addr in net and (
                net.prefixlen >= 31
                or addr not in (net.network_address, net.broadcast_address)
            ):
                return True
        return False

    return _matches


class ARPQueryStage(ScanStageMixin):
    """Discover IPv4 devices by reading the OS ARP table — no packets sent.

    Assumes the table is already primed, by an earlier discovery stage (ICMP,
    poke) or by normal traffic on the network. It waits for one fresh table
    refresh, takes every unicast IPv4 entry inside the target subnet, and
    resolves metadata (hostname, manufacturer) for each new device.
    """

    stage_type = StageType.ARP_QUERY
    stage_name = "ARP Query"
    counter_label = "devices resolved"
    beta = True

    def __init__(self, cfg: ARPQueryStageConfig, *, subnet: str) -> None:
        super().__init__()
        self.cfg = cfg
        self.subnet = subnet

    @classmethod
    def check_availability(cls, eval_ctx: StageEvalContext) -> Optional[str]:
        if eval_ctx.is_ipv6:
            return "ARP query is IPv4-only"
        if not eval_ctx.is_local:
            return "ARP query requires a local IPv4 subnet"
        return None

    def execute(self, context: ScanContext) -> None:
        svc = NeighborTableService.instance()
        owns_service = not svc.is_running
        ntc = self.cfg.neighbor_table_config
        svc.start(refresh_interval=ntc.refresh_interval, command_timeout=ntc.command_timeout)
        try:
            # One fresh snapshot, so whatever an earlier stage primed is in it.
            # start() already refreshed synchronously if we just started it.
            if not owns_service:
                svc.wait_for_refresh(timeout=ntc.refresh_interval + ntc.command_timeout)
            if self.running:
                self._harvest(context, svc)
            for reason in svc.drain_fetch_failures():
                context.warnings.append(ScanWarningInfo(
                    category=WarningCategory.RESILIENCE,
                    title="Neighbor table refresh issue",
                    body=reason,
                    stage=self.stage_name,
                ))
        finally:
            if owns_service:
                svc.stop()

    def _candidates(self, svc: NeighborTableService) -> List[NeighborEntry]:
        """Unicast IPv4 table entries that fall inside the target subnet."""
        in_target = build_ipv4_target_filter(self.subnet)
        found: List[NeighborEntry] = []
        for ip, entry in svc.get_table(want_v6=False).entries.items():
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.version != 4 or addr.is_multicast or addr.is_loopback:
                continue
            if in_target(ip):
                found.append(entry)
        return found

    def _harvest(self, context: ScanContext, svc: NeighborTableService) -> None:
        """Add each candidate as a device and resolve its metadata."""
        candidates = self._candidates(svc)
        self.total = len(candidates)
        if not candidates:
            self.log.info("No ARP table entries in %s", self.subnet)
            return

        def _resolve(dev: Device) -> None:
            if not self.terminate_requested:
                dev.get_metadata(hostname_config=self.cfg.hostname_config)
            dev.stage = 'found'

        workers = max(1, min(self.cfg.t_cnt, len(candidates)))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="ARPQuery") as pool:
            futures = {}
            for entry in candidates:
                if not self.running:
                    break
                device = Device(ip=entry.ip, alive=True, macs=[entry.mac], stage='resolving')
                if context.add_device(device):
                    futures[pool.submit(_resolve, device)] = entry.ip
                else:
                    self.increment()  # already known; nothing to resolve
            for future in as_completed(futures):
                exc = future.exception()
                if exc is not None:
                    self.log.debug("Error resolving %s: %s", futures[future], exc)
                self.increment()
