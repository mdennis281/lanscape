"""
Tests for the ARP query stage and per-stage availability reporting.

The ARP query stage reads the OS ARP table (via NeighborTableService) and
never probes; these tests feed it a fake table and check which entries
become devices. Availability tests cover the class-level guards the UI uses
to disable stages.
"""

from unittest.mock import MagicMock, patch

import pytest

from lanscape.core.models.enums import StageType
from lanscape.core.models.scan import StageEvalContext
from lanscape.core.neighbor_table import NeighborEntry, build_table
from lanscape.core.net_tools.device import Device
from lanscape.core.scan_config import ARPQueryStageConfig, StageConfig, PipelineConfig
from lanscape.core.scan_context import ScanContext
from lanscape.core.stage_builder import STAGE_CLASSES, build_stages, get_stage_availability
from lanscape.core.stages.arp_query import ARPQueryStage, build_ipv4_target_filter


def _ctx(*, ipv6: bool = False, local: bool = True, arp: bool = True) -> StageEvalContext:
    return StageEvalContext(
        subnet="fd00::/64" if ipv6 else "192.168.1.0/24",
        is_ipv6=ipv6, is_local=local, matching_interface="eth0" if local else None,
        arp_supported=arp, os_platform="windows",
    )


def _fake_service(entries: list[tuple[str, str]], *, running: bool = True) -> MagicMock:
    """A NeighborTableService stand-in serving a fixed IPv4 table."""
    table = build_table([NeighborEntry(ip=ip, mac=mac, ip_version=4) for ip, mac in entries])
    svc = MagicMock()
    svc.is_running = running
    svc.get_table.return_value = table
    svc.drain_fetch_failures.return_value = []
    return svc


def _run(entries, subnet="192.168.1.0/24", *, running=True, context=None):
    """Run an ARPQueryStage against a fake table; return (stage, context, svc)."""
    svc = _fake_service(entries, running=running)
    context = context or ScanContext(subnet)
    stage = ARPQueryStage(ARPQueryStageConfig(), subnet=subnet)
    with patch("lanscape.core.stages.arp_query.NeighborTableService.instance", return_value=svc), \
            patch.object(Device, "get_metadata"):
        stage.run(context)
    return stage, context, svc


# ---------------------------------------------------------------------------
# Target filter
# ---------------------------------------------------------------------------

class TestTargetFilter:
    """Which table IPs count as inside the scan target."""

    def test_cidr_excludes_network_and_broadcast(self):
        """A /24 matches its hosts, not .0 or .255, and nothing outside it."""
        match = build_ipv4_target_filter("192.168.1.0/24")
        assert match("192.168.1.10")
        assert not match("192.168.1.0")
        assert not match("192.168.1.255")
        assert not match("192.168.2.10")

    def test_slash_31_and_32_keep_every_address(self):
        """Point-to-point and single-host prefixes have no reserved addresses."""
        assert build_ipv4_target_filter("10.0.0.0/31")("10.0.0.0")
        assert build_ipv4_target_filter("10.0.0.5/32")("10.0.0.5")

    def test_ranges_and_lists(self):
        """Ranges and comma-separated parts match exactly."""
        match = build_ipv4_target_filter("10.0.0.1-10.0.0.3, 10.0.5.7, 172.16.0.0/30")
        assert match("10.0.0.2")
        assert match("10.0.5.7")
        assert match("172.16.0.1")
        assert not match("10.0.0.4")


# ---------------------------------------------------------------------------
# Stage behaviour
# ---------------------------------------------------------------------------

class TestARPQueryStage:
    """Harvesting devices from the ARP table."""

    TABLE = [
        ("192.168.1.10", "aa:bb:cc:00:00:10"),
        ("192.168.1.20", "aa:bb:cc:00:00:20"),
        ("192.168.2.5", "aa:bb:cc:00:02:05"),   # other subnet
        ("192.168.1.255", "ff:ff:ff:ff:ff:ff"),  # broadcast (dropped by the table)
        ("224.0.0.251", "01:00:5e:00:00:fb"),    # multicast
    ]

    def test_adds_only_in_subnet_unicast_entries(self):
        """Devices come from in-subnet unicast entries, with their MACs."""
        stage, context, _ = _run(self.TABLE)
        found = {d.ip: d for d in context.devices}
        assert set(found) == {"192.168.1.10", "192.168.1.20"}
        assert found["192.168.1.10"].macs == ["aa:bb:cc:00:00:10"]
        assert all(d.alive and d.stage == "found" for d in found.values())
        assert stage.total == 2 and stage.completed == 2 and stage.finished

    def test_empty_table_finishes_cleanly(self):
        """Nothing in the table: no devices, stage still finishes."""
        stage, context, _ = _run([])
        assert not context.devices
        assert stage.total == 0 and stage.finished

    def test_already_known_device_is_not_resolved_again(self):
        """An IP an earlier stage found is counted, not re-resolved."""
        context = ScanContext("192.168.1.0/24")
        context.add_device(Device(ip="192.168.1.10", alive=True))
        with patch.object(Device, "get_metadata") as get_metadata:
            svc = _fake_service(self.TABLE)
            stage = ARPQueryStage(ARPQueryStageConfig(), subnet="192.168.1.0/24")
            with patch("lanscape.core.stages.arp_query.NeighborTableService.instance",
                       return_value=svc):
                stage.run(context)
        assert get_metadata.call_count == 1  # only 192.168.1.20
        assert stage.completed == 2

    def test_waits_for_fresh_table_when_service_already_running(self):
        """A running service (primed by earlier stages) gets one fresh refresh."""
        _, _, svc = _run(self.TABLE, running=True)
        svc.wait_for_refresh.assert_called_once()
        svc.stop.assert_not_called()

    def test_starts_and_stops_service_it_owns(self):
        """Run standalone: start the service (synchronous refresh) and stop it after."""
        _, _, svc = _run(self.TABLE, running=False)
        svc.start.assert_called_once()
        svc.wait_for_refresh.assert_not_called()
        svc.stop.assert_called_once()

    def test_is_beta_and_built_from_pipeline_config(self):
        """The stage is flagged beta and the builder wires it up with the subnet."""
        stages = build_stages(PipelineConfig(
            subnet="192.168.1.0/24",
            stages=[StageConfig(stage_type=StageType.ARP_QUERY)],
        ))
        assert isinstance(stages[0], ARPQueryStage)
        assert stages[0].subnet == "192.168.1.0/24"
        assert ARPQueryStage.beta is True


# ---------------------------------------------------------------------------
# Availability
# ---------------------------------------------------------------------------

class TestStageAvailability:
    """Class-level guards and the availability report built from them."""

    def test_arp_query_guard(self):
        """Local IPv4 only; unlike ARP discovery it doesn't need raw ARP support."""
        assert ARPQueryStage.check_availability(_ctx(arp=False)) is None
        assert ARPQueryStage.check_availability(_ctx(ipv6=True)) is not None
        assert ARPQueryStage.check_availability(_ctx(local=False)) is not None

    def test_every_stage_type_has_a_class(self):
        """The registry covers every StageType, so availability never misses one."""
        assert set(STAGE_CLASSES) == set(StageType)

    @pytest.mark.parametrize("stage_type", list(StageType))
    def test_instance_guard_matches_class_guard(self, stage_type):
        """can_execute on an instance gives the same answer as the class check."""
        cls = STAGE_CLASSES[stage_type]
        for ctx in (_ctx(), _ctx(ipv6=True), _ctx(local=False), _ctx(arp=False)):
            stage = object.__new__(cls)  # guards don't depend on instance state
            assert stage.can_execute(ctx) == cls.check_availability(ctx)

    def test_report_for_remote_ipv4_subnet(self):
        """ARP-based stages are unavailable, with reasons; only ARP query is beta."""
        with patch("lanscape.core.stage_builder.build_eval_context",
                   return_value=_ctx(local=False, arp=False)):
            report = {a.stage_type: a for a in get_stage_availability("10.99.0.0/16")}

        assert set(report) == set(StageType)
        for st in (StageType.ARP_DISCOVERY, StageType.ARP_QUERY, StageType.POKE_ARP_DISCOVERY):
            assert not report[st].available and report[st].reason
        assert report[StageType.ICMP_DISCOVERY].available
        assert report[StageType.ICMP_DISCOVERY].reason is None
        assert [st for st, a in report.items() if a.beta] == [StageType.ARP_QUERY]

    def test_arp_discovery_disabled_when_arp_unsupported(self):
        """The case the UI got wrong: local subnet, but no raw ARP on this system."""
        with patch("lanscape.core.stage_builder.build_eval_context",
                   return_value=_ctx(arp=False)):
            report = {a.stage_type: a for a in get_stage_availability("192.168.1.0/24")}
        assert not report[StageType.ARP_DISCOVERY].available
        assert report[StageType.ARP_QUERY].available
