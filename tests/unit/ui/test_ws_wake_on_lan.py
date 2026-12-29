"""Tests for the tools.wake_on_lan WebSocket action."""

import asyncio
from unittest.mock import patch

import pytest

from lanscape.core.models import WakeOnLanResult
from lanscape.ui.ws.handlers.tools import ToolsHandler
from lanscape.ui.ws.protocol import WSError, WSRequest


def test_sends_and_reports() -> None:
    """The MAC reaches the sender and its result is returned as plain JSON."""
    with patch("lanscape.ui.ws.handlers.tools.send_wake_on_lan",
               return_value=WakeOnLanResult(mac="AA:BB:CC:DD:EE:FF",
                                            interfaces=["eth0"])) as send:
        result = ToolsHandler().invoke("wake_on_lan", {"mac": "aa-bb-cc-dd-ee-ff"})
    send.assert_called_once_with("aa-bb-cc-dd-ee-ff")
    assert result == {"mac": "AA:BB:CC:DD:EE:FF", "interfaces": ["eth0"]}


@pytest.mark.parametrize("params", [{}, {"mac": "nope"}])
def test_bad_mac_is_an_error(params: dict) -> None:
    """A missing or malformed MAC is an error response, not a silent success."""
    response = asyncio.run(ToolsHandler().handle(
        WSRequest(id="1", action="tools.wake_on_lan", params=params)))
    assert isinstance(response, WSError)
    assert "mac" in response.error.lower()
