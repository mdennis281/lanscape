"""Tests for scan termination, restart-after-terminate and shutdown behaviour."""
# pylint: disable=protected-access,redefined-outer-name

import asyncio
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from lanscape.core.decorators import JobStats
from lanscape.core.errors import SubnetScanTerminationFailure
from lanscape.core.models.enums import StageType
from lanscape.core.neighbor_table import NeighborEntry, NeighborTableService, build_table
from lanscape.core.net_tools.device import Device
from lanscape.core.scan_config import (
    ARPQueryStageConfig, IPv6MDNSDiscoveryStageConfig, IPv6NDPDiscoveryStageConfig,
    PipelineConfig, PortScanStageConfig, StageConfig,
)
from lanscape.core.scan_context import ScanContext
from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.stages.arp_query import ARPQueryStage
from lanscape.core.stages.ipv6_discovery import IPv6MDNSDiscoveryStage, IPv6NDPDiscoveryStage
from lanscape.core.stages.port_scan import PortScanStage, settings_key
from lanscape.core.subnet_scan import ScanManager, SubnetScanner
from lanscape.core.threadpool_retry import (
    MultiplierController, RetryConfig, RetryJob, ThreadPoolRetryManager,
)
from lanscape.ui.ws.handlers.scan import ScanHandler
from lanscape.ui.ws.protocol import WSRequest

WAIT = 5.0  # generous upper bound; every wait is expected to return at once


class _BlockingStage(ScanStageMixin):
    """Runs until released, ignoring termination like a slow in-flight probe."""

    stage_type = StageType.PORT_SCAN
    stage_name = "Blocking"

    def __init__(self) -> None:
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()
        self.executions = 0

    def execute(self, context: ScanContext) -> None:
        self.executions += 1
        self.entered.set()
        assert self.release.wait(WAIT)


class _InstantStage(_BlockingStage):
    """Finishes immediately."""

    stage_name = "Instant"

    def execute(self, context: ScanContext) -> None:
        self.executions += 1
        self.entered.set()


class _FailingStage(_BlockingStage):
    """Raises from execute()."""

    stage_name = "Failing"

    def execute(self, context: ScanContext) -> None:
        raise RuntimeError("boom")


@pytest.fixture(autouse=True)
def _no_neighbor_daemon():
    """Scans here never need the OS neighbor table."""
    with patch('lanscape.core.subnet_scan.NeighborTableService'):
        yield


def _scanner(*stages: ScanStageMixin) -> SubnetScanner:
    """A scanner whose pipeline runs exactly *stages*."""
    scanner = SubnetScanner(PipelineConfig(
        subnet='10.0.0.0/30',
        stages=[StageConfig(stage_type=StageType.PORT_SCAN)],
    ))
    scanner.pipeline.stages = list(stages)
    return scanner


def _launch(scanner: SubnetScanner) -> threading.Thread:
    """Start *scanner* the way ScanManager does."""
    return ScanManager()._start(scanner)


def _append(scanner: SubnetScanner, stage: ScanStageMixin) -> None:
    """Append a ready-made stage through the public append path."""
    with patch('lanscape.core.subnet_scan.build_stages', return_value=[stage]):
        scanner.append_stages([{'stage_type': 'port_scan', 'config': {}}])


def _wait_for(predicate) -> None:
    """Poll until *predicate* holds."""
    deadline = time.monotonic() + WAIT
    while not predicate():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.005)


class TestTerminate:
    """terminate() reflects this scan's own work."""

    def test_ignores_jobs_of_other_scans(self):
        """Work tracked globally by another scan must not block termination."""
        stage = _BlockingStage()
        scanner = _scanner(stage)
        _launch(scanner)
        assert stage.entered.wait(WAIT)
        JobStats().start_job('PortScanStage._test_port')
        try:
            scanner.request_terminate()
            stage.release.set()
            assert scanner.terminate(timeout=WAIT) is True
        finally:
            JobStats().finish_job('PortScanStage._test_port', 0)
        assert scanner.results.stage == 'terminated'

    def test_timeout_raises_then_settles_as_terminated(self):
        """A slow stop reports failure, but the scan still ends up terminated."""
        stage, never = _BlockingStage(), _InstantStage()
        scanner = _scanner(stage, never)
        thread = _launch(scanner)
        assert stage.entered.wait(WAIT)

        with pytest.raises(SubnetScanTerminationFailure):
            scanner.terminate(timeout=0)
        assert scanner.results.stage == 'terminating'

        stage.release.set()
        thread.join(WAIT)
        assert scanner.results.stage == 'terminated'
        assert never.executions == 0

    def test_finished_scan_stays_complete(self):
        """Terminating a scan that already finished changes nothing."""
        scanner = _scanner(_InstantStage())
        scanner.start()
        assert scanner.terminate() is True
        assert scanner.results.stage == 'complete'

    def test_terminate_before_thread_runs(self):
        """A scan cancelled before its thread gets going runs no stage."""
        stage = _InstantStage()
        scanner = _scanner(stage)
        scanner.claim_worker()
        assert scanner.running
        scanner.request_terminate()
        scanner.start()
        assert stage.executions == 0
        assert scanner.results.stage == 'terminated'

    def test_failed_pipeline_does_not_stay_running(self):
        """A crashed scan stops being 'running' and records the error."""
        scanner = _scanner(_FailingStage())
        with pytest.raises(RuntimeError):
            scanner.start()
        assert not scanner.running
        assert 'boom' in scanner.results.errors[0].basic

    def test_terminate_scans_signals_all_before_waiting(self):
        """One slow scan must not delay the stop request to the others."""
        stages = [_BlockingStage(), _BlockingStage()]
        scanners = [_scanner(s) for s in stages]
        manager = ScanManager()
        with patch.object(manager, 'scans', scanners):
            threads = [_launch(s) for s in scanners]
            assert all(s.entered.wait(WAIT) for s in stages)
            with pytest.raises(SubnetScanTerminationFailure):
                manager.terminate_scans(timeout=0)
            assert all(s.terminate_requested for s in stages)
            for stage in stages:
                stage.release.set()
            manager.terminate_scans(timeout=WAIT)
        for thread in threads:
            thread.join(WAIT)
        assert [s.results.stage for s in scanners] == ['terminated'] * 2


class TestAppendStages:
    """Appending never puts two workers on one pipeline."""

    def test_append_while_terminating_waits_for_old_run(self):
        """New stages start after the cancelled run drains; it isn't re-run."""
        old, new = _BlockingStage(), _InstantStage()
        scanner = _scanner(old)
        thread = _launch(scanner)
        assert old.entered.wait(WAIT)
        scanner.request_terminate()

        _append(scanner, new)
        assert not new.entered.wait(0.05)
        assert old.executions == 1

        old.release.set()
        thread.join(WAIT)
        assert (old.executions, new.executions) == (1, 1)
        assert scanner.results.stage == 'complete'

    def test_append_after_terminate_before_pipeline_executes(self):
        """A run cancelled while still starting up stays cancelled.

        The stages only run in the restarted run, with the scan marked running.
        """
        original, new = _InstantStage(), _InstantStage()
        scanner = _scanner(original)
        executes = []
        real_execute = scanner.pipeline.execute

        def _execute(context):
            executes.append((scanner.pipeline.terminated, scanner.running))
            real_execute(context)

        scanner.claim_worker()
        scanner.request_terminate()
        _append(scanner, new)
        with patch.object(scanner.pipeline, 'execute', _execute):
            scanner.start()

        assert executes == [(True, False), (False, True)]
        assert (original.executions, new.executions) == (1, 1)
        assert scanner.results.stage == 'complete'

    def test_terminate_cancels_queued_restart(self):
        """Terminating again drops stages that were waiting to start."""
        old, new = _BlockingStage(), _InstantStage()
        scanner = _scanner(old)
        thread = _launch(scanner)
        assert old.entered.wait(WAIT)
        scanner.request_terminate()
        _append(scanner, new)
        scanner.request_terminate()
        old.release.set()
        thread.join(WAIT)
        assert new.executions == 0
        assert scanner.results.stage == 'terminated'

    @pytest.mark.parametrize('terminate', [False, True])
    def test_append_to_idle_scan_restarts(self, terminate):
        """Both completed and terminated scans can be extended."""
        first, new = _BlockingStage(), _InstantStage()
        scanner = _scanner(first)
        thread = _launch(scanner)
        assert first.entered.wait(WAIT)
        if terminate:
            scanner.request_terminate()
        first.release.set()
        thread.join(WAIT)

        _append(scanner, new)
        _wait_for(lambda: not scanner.running)
        assert (first.executions, new.executions) == (1, 1)
        assert scanner.results.stage == 'complete'


class TestPortScanTermination:
    """A cancelled port scan stops promptly and is honest about coverage."""

    def test_untested_ports_are_not_marked_scanned(self):
        """Only ports actually tested are skipped by a later stage."""
        cfg = PortScanStageConfig(scan_services=False, t_cnt_port=1)
        stage = PortScanStage(cfg)
        ctx = ScanContext('10.0.0.0/30')
        device = Device(ip='10.0.0.1', alive=True)
        calls = []

        def _test_port(_self, port, _cfg):
            calls.append(port)
            if len(calls) == 3:
                stage.terminate()
            return False

        with patch.object(Device, 'test_port', _test_port):
            stage._scan_device(device, list(range(1, 65536)), ctx)
            stage._scan_device(device, [70, 71], ctx)  # queued behind it

        assert calls == [1, 2, 3]
        assert ctx.get_scanned_ports('10.0.0.1', settings_key(cfg)) == {1, 2}

    def test_every_port_tested_once(self):
        """Workers sharing the port list neither skip nor repeat ports."""
        stage = PortScanStage(PortScanStageConfig(scan_services=False))
        ctx = ScanContext('10.0.0.0/30')
        ports = list(range(1, 2001))
        calls = []

        def _test_port(_self, port, _cfg):
            calls.append(port)
            if port % 7 == 0:
                raise OSError("probe failed")
            return False

        with patch.object(Device, 'test_port', _test_port):
            stage._scan_device(Device(ip='10.0.0.1', alive=True), ports, ctx)

        assert sorted(calls) == ports
        assert ctx.get_scanned_ports('10.0.0.1') == set(ports)


class TestMetadataTermination:
    """Terminating during metadata resolution skips the devices still queued."""

    @staticmethod
    def _resolved_after_terminate(stage: ScanStageMixin, run) -> int:
        """Terminate on the first device resolved; return how many were."""
        resolved = []

        def _get_metadata(device, **_kwargs):
            resolved.append(device.ip)
            stage.terminate()

        with patch.object(Device, 'get_metadata', _get_metadata):
            run()
        return len(resolved)

    @pytest.mark.parametrize('version', [4, 6])
    def test_neighbor_table_stages(self, version):
        """ARP query and IPv6 NDP."""
        prefix = '10.0.0.' if version == 4 else 'fd00::'
        subnet = '10.0.0.0/24' if version == 4 else 'fd00::/64'
        svc = MagicMock()
        svc.get_table.return_value = build_table([
            NeighborEntry(ip=f'{prefix}{i}', mac=f'aa:bb:cc:00:00:0{i}', ip_version=version)
            for i in range(1, 6)
        ])
        ctx = ScanContext(subnet)
        if version == 4:
            stage = ARPQueryStage(ARPQueryStageConfig(t_cnt=1), subnet=subnet)
            stage.running = True
            count = self._resolved_after_terminate(stage, lambda: stage._harvest(ctx, svc))
        else:
            stage = IPv6NDPDiscoveryStage(IPv6NDPDiscoveryStageConfig(t_cnt=1))
            stage.running = True
            stage._neighbor_svc = svc
            count = self._resolved_after_terminate(
                stage, lambda: stage._harvest_ndp_devices(ctx))
        assert count == 1
        assert all(d.stage == 'found' for d in ctx.devices)

    def test_mdns_stage(self):
        """IPv6 mDNS resolves one device at a time."""
        stage = IPv6MDNSDiscoveryStage(IPv6MDNSDiscoveryStageConfig(timeout=0.1))
        ctx = ScanContext('fd00::/64')
        info = MagicMock(server=None)
        info.parsed_addresses.return_value = ['fd00::1', 'fd00::2', 'fd00::3']
        zeroconf = MagicMock()
        zeroconf.return_value.get_service_info.return_value = info

        def _browse(zc, svc_type, listener):
            listener.add_service(zc, svc_type, 'test')

        module = 'lanscape.core.stages.ipv6_discovery'
        with patch(f'{module}.Zeroconf', zeroconf), \
                patch(f'{module}.ServiceBrowser', _browse), \
                patch(f'{module}.NeighborTableService'):
            assert self._resolved_after_terminate(stage, lambda: stage.run(ctx)) == 1
        assert [d.stage for d in ctx.devices] == ['found'] * 3


def test_retry_manager_stops_submitting_and_retrying():
    """Once told to stop, queued jobs are dropped and failures not retried."""
    stop = threading.Event()
    controller = MultiplierController()
    calls = []

    def _job():
        calls.append(1)
        stop.set()
        raise RuntimeError("cancelled")

    manager = ThreadPoolRetryManager(
        max_workers=1, retry_config=RetryConfig(), multiplier_controller=controller,
        should_stop=stop.is_set,
    )
    assert manager.execute_all([RetryJob(job_id='a', func=_job)]) == {'a': None}
    assert not manager.execute_all([RetryJob(job_id='b', func=_job)])
    assert len(calls) == 1
    assert controller.multiplier == 1.0


def test_neighbor_service_outlives_first_of_two_users():
    """One scan finishing must not stop the service under another."""
    svc = NeighborTableService()
    with patch.object(svc, '_do_refresh'):
        svc.acquire()
        svc.acquire()
        svc.release()
        assert svc.is_running
        svc.release()
        assert not svc.is_running


def test_terminate_handler_invoke_is_synchronous():
    """invoke() returns the raw value, per its contract."""
    manager = MagicMock()
    result = ScanHandler(scan_manager=manager).invoke('terminate', {'scan_id': 'x'})
    assert result == {'success': True, 'scan_id': 'x'}
    manager.get_scan.return_value.terminate.assert_called_once()


def test_terminate_handler_keeps_event_loop_free():
    """A slow stop neither blocks other clients nor surfaces as an error."""
    unblock = threading.Event()

    def _slow_terminate():
        assert unblock.wait(WAIT)
        raise SubnetScanTerminationFailure({})

    manager = MagicMock()
    manager.get_scan.return_value.terminate = _slow_terminate
    handler = ScanHandler(scan_manager=manager)

    async def _run():
        task = asyncio.create_task(handler.handle(
            WSRequest(id='1', action='scan.terminate', params={'scan_id': 'x'})))
        await asyncio.sleep(0.02)  # only returns if the loop is free
        assert not task.done()
        unblock.set()
        return await task

    assert asyncio.run(_run()).success is True
