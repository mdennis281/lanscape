"""
Tests for scripts.ci.dispatch_client

Runs the client against a local HTTP stub that plays scripted chat states.
"""

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from scripts.ci.dispatch_client import (
    DispatchClient, DispatchConfig, DispatchError, extract_answer
)

Reply = tuple[int, Any]


def _said(text: str) -> dict[str, str]:
    """An assistant row."""
    return {"kind": "assistant", "text": text}


def _state(status: str, *rows: dict[str, str]) -> Reply:
    """A messages response for a chat in ``status``."""
    return 200, {"chat": {"status": status}, "rows": list(rows)}


ANSWERED = _state("running", _said("<release-notes>\nNOTES\n</release-notes>"))


class StubDispatch(HTTPServer):
    """Serves scripted poll replies (the last one repeats) and records POSTs."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.create: Reply = (201, {"chatId": "c1"})
        self.polls: list[Reply] = []
        self.cleanup: Reply = (200, {})
        self.posts: list[tuple[str, dict[str, Any]]] = []
        self.auth: set[str] = set()

    def posted(self, suffix: str) -> bool:
        """Whether any POST path ended with ``suffix``."""
        return any(path.endswith(suffix) for path, _ in self.posts)


def _send(handler: BaseHTTPRequestHandler, reply: Reply) -> None:
    """Write a scripted reply."""
    handler.server.auth.add(handler.headers["Authorization"])
    body = json.dumps(reply[1]).encode()
    handler.send_response(reply[0])
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _on_get(handler: BaseHTTPRequestHandler) -> None:
    """Next scripted poll."""
    polls = handler.server.polls
    _send(handler, polls.pop(0) if len(polls) > 1 else polls[0])


def _on_post(handler: BaseHTTPRequestHandler) -> None:
    """Create, stop or archive."""
    body = json.loads(handler.rfile.read(int(handler.headers["Content-Length"])))
    handler.server.posts.append((handler.path, body))
    is_create = handler.path.endswith("/chats")
    _send(handler, handler.server.create if is_create else handler.server.cleanup)


# http.server looks handlers up by these exact names.
_Handler = type("_Handler", (BaseHTTPRequestHandler,), {
    "do_GET": _on_get,
    "do_POST": _on_post,
    "log_message": lambda *_args: None,
})


@pytest.fixture(name="stub")
def fixture_stub() -> Iterator[StubDispatch]:
    """A running stub server."""
    server = StubDispatch()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


def _ask(stub: StubDispatch, timeout: float = 10) -> str:
    """Ask the stub something."""
    return DispatchClient(DispatchConfig(
        url=f"http://127.0.0.1:{stub.server_port}", token="dsp_test",
        project_id="p1", timeout_seconds=timeout, poll_seconds=0.01,
    )).ask("PROMPT", "TITLE")


def test_returns_answer_and_archives(stub: StubDispatch) -> None:
    """The chat starts restricted, is polled to its answer, then put away."""
    stub.polls = [_state("idle"), _state("running", _said("Reading...")), ANSWERED]
    assert _ask(stub) == "NOTES"
    _, created = stub.posts[0]
    assert created["projectId"] == "p1"
    assert created["text"] == "PROMPT"
    # Without a mode the chat would get the app default, which may skip prompts.
    assert created["modeId"]
    assert stub.auth == {"Bearer dsp_test"}
    assert stub.posted("/c1/archive")


def test_survives_a_failed_poll(stub: StubDispatch) -> None:
    """A blip while waiting doesn't throw the chat away."""
    stub.polls = [(502, {"error": "restarting"}), ANSWERED]
    assert _ask(stub) == "NOTES"


def test_cleanup_failure_keeps_answer(stub: StubDispatch) -> None:
    """Notes already in hand survive a failed archive."""
    stub.polls = [ANSWERED]
    stub.cleanup = (500, {})
    assert _ask(stub) == "NOTES"


@pytest.mark.parametrize("final", [
    _state("failed"),
    _state("idle", _said("I could not find those commits."), {"kind": "result"}),
])
def test_chat_ending_without_answer_raises(stub: StubDispatch, final: Reply) -> None:
    """A dead or finished chat with no tagged answer fails right away."""
    stub.polls = [final]
    with pytest.raises(DispatchError, match="without an answer"):
        _ask(stub)
    assert stub.posted("/c1/stop")
    assert not stub.posted("/c1/archive")


def test_timeout_stops_the_chat(stub: StubDispatch) -> None:
    """A chat stuck on a prompt is stopped rather than holding up the release."""
    stub.polls = [_state("awaiting-input")]
    with pytest.raises(DispatchError, match="awaiting-input"):
        _ask(stub, timeout=0.2)
    assert stub.posted("/c1/stop")


def test_refused_create_raises(stub: StubDispatch) -> None:
    """A bad token surfaces as a DispatchError."""
    stub.create = (401, {"error": "bad token"})
    with pytest.raises(DispatchError, match="401"):
        _ask(stub)


def test_unreachable_raises() -> None:
    """A Dispatch that is off is a DispatchError, not a requests exception."""
    config = DispatchConfig(url="http://127.0.0.1:1", token="t", project_id="p")
    with pytest.raises(DispatchError):
        DispatchClient(config).ask("PROMPT", "TITLE")


def test_extract_answer_takes_last_complete_block() -> None:
    """Drafts, half-written blocks and non-assistant rows are ignored."""
    assert extract_answer([
        _said("<release-notes>draft</release-notes>"),
        _said("<release-notes>final</release-notes>"),
        _said("<release-notes>unfinished"),
        {"kind": "result", "text": "<release-notes>no</release-notes>"},
    ]) == "final"
    assert extract_answer([_said("<release-notes>\n</release-notes>")]) is None


def test_config_needs_every_variable(monkeypatch) -> None:
    """Partial settings count as not configured."""
    monkeypatch.setenv("DISPATCH_URL", "https://dispatch.invalid/")
    monkeypatch.setenv("DISPATCH_TOKEN", "dsp_test")
    monkeypatch.setenv("DISPATCH_PROJECT_ID", "")
    assert DispatchConfig.from_env() is None
    monkeypatch.setenv("DISPATCH_PROJECT_ID", "p1")
    config = DispatchConfig.from_env()
    assert config is not None
    assert config.url == "https://dispatch.invalid"
