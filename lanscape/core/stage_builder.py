"""Factory for building stage instances from pipeline configuration."""

from typing import Dict, List, Type

from lanscape.core.scan_config import PipelineConfig
from lanscape.core.scan_stage import ScanStageMixin
from lanscape.core.scan_pipeline import build_eval_context
from lanscape.core.models.enums import StageType
from lanscape.core.models.scan import StageAvailability
from lanscape.core.ip_parser import parse_ip_input, get_address_count
from lanscape.core.stages.discovery import (
    ICMPDiscoveryStage,
    ARPDiscoveryStage,
    PokeARPDiscoveryStage,
    ICMPARPDiscoveryStage,
)
from lanscape.core.stages.ipv6_discovery import (
    IPv6NDPDiscoveryStage,
    IPv6MDNSDiscoveryStage,
)
from lanscape.core.stages.port_scan import PortScanStage
from lanscape.core.stages.arp_query import ARPQueryStage

# Stage types that enumerate the subnet IP list (IPv4 only)
_IPV4_ENUM_STAGES = {
    StageType.ICMP_DISCOVERY,
    StageType.ARP_DISCOVERY,
    StageType.POKE_ARP_DISCOVERY,
    StageType.ICMP_ARP_DISCOVERY,
}

# Dispatch map for IPv4 discovery stages (all share the same constructor signature)
_IPV4_DISCOVERY_MAP: dict = {
    StageType.ICMP_DISCOVERY: ICMPDiscoveryStage,
    StageType.ARP_DISCOVERY: ARPDiscoveryStage,
    StageType.POKE_ARP_DISCOVERY: PokeARPDiscoveryStage,
    StageType.ICMP_ARP_DISCOVERY: ICMPARPDiscoveryStage,
}


# Every stage class, by type
STAGE_CLASSES: Dict[StageType, Type[ScanStageMixin]] = {
    **_IPV4_DISCOVERY_MAP,
    StageType.ARP_QUERY: ARPQueryStage,
    StageType.IPV6_NDP_DISCOVERY: IPv6NDPDiscoveryStage,
    StageType.IPV6_MDNS_DISCOVERY: IPv6MDNSDiscoveryStage,
    StageType.PORT_SCAN: PortScanStage,
}


def get_stage_availability(subnet: str) -> List[StageAvailability]:
    """Report, for every stage type, whether it can run against *subnet*.

    Runs the same guards the pipeline uses to skip stages, without building
    any stage, so it is cheap enough to call whenever the subnet changes.
    """
    eval_ctx = build_eval_context(subnet)
    result: List[StageAvailability] = []
    for stage_type in StageType:
        cls = STAGE_CLASSES[stage_type]
        reason = cls.check_availability(eval_ctx)
        result.append(StageAvailability(
            stage_type=stage_type,
            beta=cls.beta,
            available=reason is None,
            reason=reason,
        ))
    return result


def _instantiate_stage(
    st: StageType,
    typed_cfg,
    subnet_ips: List,
    subnet: str,
    resilience,
) -> ScanStageMixin:
    """Instantiate a single stage from its type and resolved config."""
    if st in _IPV4_DISCOVERY_MAP:
        return _IPV4_DISCOVERY_MAP[st](typed_cfg, subnet_ips, resilience=resilience)
    if st == StageType.ARP_QUERY:
        return ARPQueryStage(typed_cfg, subnet=subnet)
    if st == StageType.IPV6_NDP_DISCOVERY:
        return IPv6NDPDiscoveryStage(typed_cfg, subnet_hint=subnet)
    if st == StageType.IPV6_MDNS_DISCOVERY:
        return IPv6MDNSDiscoveryStage(typed_cfg)
    if st == StageType.PORT_SCAN:
        return PortScanStage(typed_cfg, resilience=resilience)
    raise ValueError(f"Unknown stage type: {st}")


def build_stages(pipeline_cfg: PipelineConfig) -> List[ScanStageMixin]:
    """Instantiate concrete stage objects from a :class:`PipelineConfig`.

    Discovery stages receive the parsed subnet IPs; port scan and IPv6
    stages are constructed from their typed config alone.

    Raises:
        ValueError: If a stage's MAX_SUBNET_SIZE constraint is exceeded.
    """
    needs_enum = any(s.stage_type in _IPV4_ENUM_STAGES for s in pipeline_cfg.stages)

    subnet_ips: List = []
    if needs_enum:
        address_cnt = get_address_count(pipeline_cfg.subnet)
        # Validate per-stage size constraints before allocating the IP list
        for stage_cfg in pipeline_cfg.stages:
            if stage_cfg.stage_type not in _IPV4_ENUM_STAGES:
                continue
            typed_cfg = stage_cfg.get_typed_config()
            max_size = getattr(type(typed_cfg), 'MAX_SUBNET_SIZE', None)
            if max_size is not None and address_cnt > max_size:
                raise ValueError(
                    f"Stage '{stage_cfg.stage_type.value}' supports a maximum of "
                    f"{max_size:,} IPs, but subnet has {address_cnt:,} IPs."
                )
        subnet_ips = parse_ip_input(pipeline_cfg.subnet)

    resilience = pipeline_cfg.resilience
    stages: List[ScanStageMixin] = []

    for stage_cfg in pipeline_cfg.stages:
        typed_cfg = stage_cfg.get_typed_config()
        stage = _instantiate_stage(
            stage_cfg.stage_type, typed_cfg, subnet_ips,
            pipeline_cfg.subnet, resilience,
        )
        stage.auto = stage_cfg.auto
        stage.reason = stage_cfg.reason
        stages.append(stage)

    return stages
