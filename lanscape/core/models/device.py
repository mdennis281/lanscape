"""
Device-related Pydantic models for scanner results.
"""

import traceback as tb_module
from typing import List, Dict, Optional

from pydantic import BaseModel, Field, computed_field

from lanscape.core.models.enums import DeviceStage


class DeviceErrorInfo(BaseModel):
    """Serializable representation of a device error."""
    source: str = Field(description="Method/source where error occurred")
    message: str = Field(description="Error message")
    traceback: Optional[str] = Field(default=None, description="Full traceback if available")

    @classmethod
    def from_exception(cls, exc: Exception, method: str = "unknown") -> "DeviceErrorInfo":
        """Create from an exception."""
        return cls(
            source=method,
            message=str(exc),
            traceback=tb_module.format_exc() if exc.__traceback__ else None
        )


class ProbeResponseInfo(BaseModel):
    """A single probe request/response pair."""
    request: Optional[str] = Field(default=None, description="Probe payload sent")
    response: Optional[str] = Field(default=None, description="Response received")
    service: str = Field(default='Unknown', description="Service identified for this response")
    weight: int = Field(default=0, description="Match confidence weight")
    is_tls: bool = Field(default=False, description="Whether TLS/SSL was used")


class ServiceInfo(BaseModel):
    """Information about a service discovered on a port."""
    port: int = Field(description="Port number")
    service: str = Field(description="Identified service name")
    request: Optional[str] = Field(default=None, description="Request/probe that elicited response")
    response: Optional[str] = Field(default=None, description="Raw response from service probe")
    probes_sent: int = Field(default=0, description="Number of probes sent")
    probes_received: int = Field(default=0, description="Number of responses received")
    is_tls: bool = Field(default=False, description="Whether TLS/SSL was detected")
    all_responses: List[ProbeResponseInfo] = Field(
        default_factory=list,
        description="All probe/response pairs collected during scan"
    )


class WakeOnLanResult(BaseModel):
    """Outcome of sending a Wake-on-LAN packet (sent, not necessarily woken)."""
    mac: str = Field(description="Target MAC address, normalised to AA:BB:CC:DD:EE:FF")
    interfaces: List[str] = Field(
        description="Names of the network interfaces the packet was sent from")


class DeviceResult(BaseModel):
    """
    Result data for a discovered network device.

    This is the primary model for device information throughout the system,
    used for WebSocket communication and API responses.
    """
    ip: str = Field(description="IP address of the device")
    alive: Optional[bool] = Field(default=None, description="Whether the device responded")
    hostname: Optional[str] = Field(default=None, description="Resolved hostname")
    macs: List[str] = Field(default_factory=list, description="All discovered MAC addresses")
    manufacturer: Optional[str] = Field(default=None, description="MAC vendor/manufacturer")
    ports: List[int] = Field(default_factory=list, description="Open ports found")
    stage: DeviceStage = Field(default=DeviceStage.FOUND, description="Current scan stage")
    ports_scanned: int = Field(default=0, description="Number of ports tested so far this stage")
    ports_to_scan: int = Field(default=0, description="Total ports to test this stage")
    services: Dict[str, List[int]] = Field(
        default_factory=dict,
        description="Service name to list of ports mapping"
    )
    service_info: List[ServiceInfo] = Field(
        default_factory=list,
        description="Detailed service info with responses"
    )
    errors: List[DeviceErrorInfo] = Field(
        default_factory=list,
        description="Errors encountered during scanning"
    )
    ipv4_addresses: List[str] = Field(
        default_factory=list,
        description="All discovered IPv4 addresses for this device"
    )
    ipv6_addresses: List[str] = Field(
        default_factory=list,
        description="All discovered IPv6 addresses for this device"
    )
    found_with_stages: List[int] = Field(
        default_factory=list,
        description="0-based pipeline stage indexes that detected this device"
    )

    @computed_field  # type: ignore[misc]
    @property
    def mac_addr(self) -> str:
        """Primary MAC address (first in list or empty)."""
        if self.macs and len(self.macs) > 0:
            return self.macs[0]
        return ""

    model_config = {
        "json_schema_extra": {
            "example": {
                "ip": "192.168.1.100",
                "alive": True,
                "hostname": "mydevice.local",
                "macs": ["AA:BB:CC:DD:EE:FF"],
                "manufacturer": "Apple Inc.",
                "ports": [22, 80, 443],
                "stage": "complete",
                "ports_scanned": 100,
                "services": {"ssh": [22], "http": [80, 443]},
                "service_info": [
                    {"port": 22, "service": "SSH", "response": "SSH-2.0-OpenSSH_8.9"},
                    {"port": 80, "service": "HTTP", "response": "HTTP/1.1 200 OK\\nServer: nginx"}
                ],
                "errors": [],
                "ipv4_addresses": ["192.168.1.100"],
                "ipv6_addresses": ["fe80::1a2b:3c4d:5e6f:7890"]
            }
        }
    }
