"""Tests for Wake-on-LAN: packet contents, interface choice and failures."""

import socket
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import lanscape
from lanscape.core import wake_on_lan
from lanscape.core.wake_on_lan import build_magic_packet, normalize_mac, send_wake_on_lan

MAC = "AA:BB:CC:DD:EE:FF"


def _addr(address: str, netmask: str | None, family: int = socket.AF_INET) -> SimpleNamespace:
    """A psutil-style interface address."""
    return SimpleNamespace(family=family, address=address, netmask=netmask)


class FakeSocket:
    """Records sends; refuses to bind addresses listed in ``broken``."""
    sent: list[tuple[str, str, int]] = []
    broken: set[str] = set()

    def __init__(self, *_args) -> None:
        self.source = ""

    def __enter__(self) -> "FakeSocket":
        return self

    def __exit__(self, *_args) -> None:
        return None

    def setsockopt(self, *_args) -> None:
        """Accept any option."""

    def bind(self, address: tuple[str, int]) -> None:
        """Remember the source address."""
        if address[0] in self.broken:
            raise OSError("cannot bind")
        self.source = address[0]

    def sendto(self, _packet: bytes, target: tuple[str, int]) -> None:
        """Record a datagram."""
        self.sent.append((self.source, *target))


@pytest.fixture(name="network")
def fixture_network():
    """A machine with two LANs, plus interfaces that must not be used."""
    FakeSocket.sent = []
    FakeSocket.broken = set()
    addrs = {
        "eth0": [_addr("192.168.1.5", "255.255.255.0"),
                 _addr("fe80::1", None, socket.AF_INET6)],
        "wlan0": [_addr("10.0.4.7", "255.255.0.0")],
        "lo": [_addr("127.0.0.1", "255.0.0.0")],
        "vpn": [_addr("100.64.0.1", "255.255.255.255")],
        "down": [_addr("172.16.0.2", "255.255.255.0")],
    }
    stats = {name: SimpleNamespace(isup=name != "down") for name in addrs}
    with patch.object(wake_on_lan.psutil, "net_if_addrs", return_value=addrs), \
            patch.object(wake_on_lan.psutil, "net_if_stats", return_value=stats), \
            patch.object(wake_on_lan.socket, "socket", FakeSocket):
        yield FakeSocket


@pytest.mark.parametrize("mac", [
    "aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "aabbccddeeff"])
def test_normalize_accepts_common_formats(mac: str) -> None:
    """Every usual way of writing a MAC gives the same address."""
    assert normalize_mac(mac) == MAC


@pytest.mark.parametrize("mac", ["", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "gg:bb:cc:dd:ee:ff"])
def test_normalize_rejects_bad_macs(mac: str) -> None:
    """Anything but six hex bytes is refused."""
    with pytest.raises(ValueError):
        normalize_mac(mac)


def test_magic_packet_layout() -> None:
    """Sync stream, then the MAC sixteen times."""
    packet = build_magic_packet(MAC)
    assert packet[:6] == b"\xff" * 6
    assert packet[6:] == bytes.fromhex("aabbccddeeff") * 16


def test_sends_from_each_lan_only(network) -> None:
    """Each LAN gets its own broadcast; loopback, VPN and down links are skipped."""
    result = send_wake_on_lan("aa-bb-cc-dd-ee-ff")
    assert result.mac == MAC
    assert result.interfaces == ["eth0", "wlan0"]
    routes = {(source, target) for source, target, _ in network.sent}
    assert ("192.168.1.5", "192.168.1.255") in routes
    assert ("10.0.4.7", "10.0.255.255") in routes
    assert {source for source, _ in routes} == {"192.168.1.5", "10.0.4.7"}


def test_one_broken_interface_does_not_stop_the_rest(network) -> None:
    """A failing interface is skipped and left out of the result."""
    network.broken = {"192.168.1.5"}
    assert send_wake_on_lan(MAC).interfaces == ["wlan0"]


def test_nothing_sent_raises(network) -> None:
    """Sending from nowhere is an error, never a quiet success."""
    network.broken = {"192.168.1.5", "10.0.4.7"}
    with pytest.raises(RuntimeError):
        send_wake_on_lan(MAC)


def test_exported_from_package() -> None:
    """Library users can import it from the top level."""
    assert lanscape.send_wake_on_lan is send_wake_on_lan
