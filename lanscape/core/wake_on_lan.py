"""Wake-on-LAN: broadcast a magic packet that powers on a sleeping device."""

import ipaddress
import logging
import re
import socket
from typing import List

import psutil

from lanscape.core.models.device import WakeOnLanResult

log = logging.getLogger('WakeOnLan')

# The packet is matched on its payload, so the port is only a convention.
# 9 (discard) is the usual one; some older firmware listens on 7 (echo).
WOL_PORTS = (9, 7)
# UDP broadcast is fire-and-forget; repeats cover a dropped frame.
_REPEATS = 3
_LIMITED_BROADCAST = '255.255.255.255'


class _Sender:
    """One local IPv4 address to send from, and where to send."""

    def __init__(self, interface: str, address: str, broadcasts: List[str]) -> None:
        self.interface = interface
        self.address = address
        self.broadcasts = broadcasts

    def send(self, packet: bytes) -> bool:
        """Broadcast *packet* from this address. Returns True if any send worked."""
        sent = False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                # Without this the OS sends every broadcast out of its default
                # interface, which may not be the one the device is on.
                sock.bind((self.address, 0))
                for broadcast in self.broadcasts:
                    for port in WOL_PORTS:
                        sent = self._send_to(sock, packet, broadcast, port) or sent
        except OSError as exc:
            log.debug("Cannot send from %s (%s): %s", self.address, self.interface, exc)
        return sent

    @staticmethod
    def _send_to(sock: socket.socket, packet: bytes, broadcast: str, port: int) -> bool:
        """Send *packet* to one broadcast address and port."""
        try:
            for _ in range(_REPEATS):
                sock.sendto(packet, (broadcast, port))
            return True
        except OSError as exc:
            log.debug("Magic packet to %s:%d failed: %s", broadcast, port, exc)
            return False


def normalize_mac(mac: str) -> str:
    """Return *mac* as ``AA:BB:CC:DD:EE:FF``.

    Accepts colon, dash, dot (Cisco) or no separators. Raises ValueError for
    anything that is not a 6-byte MAC address.
    """
    digits = re.sub(r'[:\-.\s]', '', mac or '')
    if not re.fullmatch(r'[0-9a-fA-F]{12}', digits):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    digits = digits.upper()
    return ':'.join(digits[i:i + 2] for i in range(0, 12, 2))


def build_magic_packet(mac: str) -> bytes:
    """Six 0xFF bytes followed by the MAC address repeated sixteen times."""
    return b'\xff' * 6 + bytes.fromhex(normalize_mac(mac).replace(':', '')) * 16


def _get_senders() -> List[_Sender]:
    """Every active, non-loopback IPv4 address that has a broadcast domain."""
    stats = psutil.net_if_stats()
    senders = []
    for interface, addresses in psutil.net_if_addrs().items():
        if interface not in stats or not stats[interface].isup:
            continue
        for addr in addresses:
            if addr.family != socket.AF_INET or not addr.netmask:
                continue
            iface = ipaddress.IPv4Interface(f"{addr.address}/{addr.netmask}")
            # /31 and /32 (point-to-point, VPN) links have nothing to broadcast to
            if iface.is_loopback or iface.network.prefixlen > 30:
                continue
            senders.append(_Sender(interface, addr.address, [
                str(iface.network.broadcast_address), _LIMITED_BROADCAST]))
    return senders


def send_wake_on_lan(mac: str) -> WakeOnLanResult:
    """Broadcast a Wake-on-LAN magic packet for *mac* on every active IPv4 interface.

    Success means the packet was sent, not that the device woke: Wake-on-LAN has
    no reply, and the device must support it and have it enabled.

    Raises ValueError for a malformed MAC address, and RuntimeError when the
    packet could not be sent from any interface.
    """
    mac = normalize_mac(mac)
    packet = build_magic_packet(mac)
    used: List[str] = []
    for sender in _get_senders():
        if sender.send(packet) and sender.interface not in used:
            used.append(sender.interface)
    if not used:
        raise RuntimeError("No active IPv4 network interface could send the wake packet")
    log.info("Sent Wake-on-LAN packet for %s via %s", mac, ', '.join(used))
    return WakeOnLanResult(mac=mac, interfaces=used)
