"""
Minimal client for Dispatch's integration API: start a chat, wait for its answer.

Dispatch is the agent host that writes the release notes. A chat there can read
the repositories itself, so the caller sends commit hashes instead of diffs.
"""

import os
import re
import sys
import time
from typing import Any, Optional

import requests
from pydantic import BaseModel

# The answer is wrapped in these tags so progress chatter ("Let me look at the
# diff...") is never mistaken for the finished text.
ANSWER_TAG = "release-notes"
_ANSWER_RE = re.compile(rf"<{ANSWER_TAG}>(.*?)</{ANSWER_TAG}>", re.DOTALL)

_FAILED_STATUSES = {"failed", "error"}
_RESTING_STATUSES = {"idle", "done"}


class DispatchError(Exception):
    """Dispatch could not be reached, refused the request, or gave no answer."""


class DispatchConfig(BaseModel):
    """How to reach Dispatch, and how long to wait for it."""
    url: str
    token: str
    project_id: str
    mode_id: str = "release-notes"
    timeout_seconds: float = 600
    poll_seconds: float = 5
    request_timeout_seconds: float = 30

    @classmethod
    def from_env(cls) -> Optional["DispatchConfig"]:
        """Config from DISPATCH_* variables, or None when any is missing."""
        url = os.getenv("DISPATCH_URL", "").strip().rstrip("/")
        token = os.getenv("DISPATCH_TOKEN", "").strip()
        project_id = os.getenv("DISPATCH_PROJECT_ID", "").strip()
        if not (url and token and project_id):
            return None
        return cls(url=url, token=token, project_id=project_id)


def extract_answer(rows: list[dict[str, Any]]) -> Optional[str]:
    """The last complete tagged answer in the assistant rows, if there is one."""
    for row in reversed(rows):
        if row.get("kind") != "assistant":
            continue
        answers = _ANSWER_RE.findall(row.get("text") or "")
        if answers and answers[-1].strip():
            return answers[-1].strip()
    return None


class DispatchClient:
    """Runs one prompt in a new Dispatch chat and returns the tagged answer."""

    def __init__(self, config: DispatchConfig) -> None:
        self._config = config
        self._session = requests.Session()
        self._session.headers["Authorization"] = f"Bearer {config.token}"

    def ask(self, prompt: str, title: str) -> str:
        """Start a chat with ``prompt`` and wait for its answer.

        Raises DispatchError on any failure. An answered chat is archived; one
        that failed is stopped but left visible so it can be looked at.
        """
        chat_id = self._request("POST", "/chats", {
            "projectId": self._config.project_id,
            "modeId": self._config.mode_id,
            "title": title,
            "text": prompt,
        }).get("chatId")
        if not chat_id:
            raise DispatchError("Dispatch created a chat without returning its id")
        print(f"Dispatch chat {chat_id} started", file=sys.stderr)

        try:
            answer = self._wait_for_answer(chat_id)
        except DispatchError:
            self._best_effort(f"/chats/{chat_id}/stop", {})
            raise
        self._best_effort(f"/chats/{chat_id}/archive", {"archived": True})
        return answer

    def _wait_for_answer(self, chat_id: str) -> str:
        """Poll the chat until it answers, fails, or runs out of time."""
        deadline = time.monotonic() + self._config.timeout_seconds
        last_problem = "no answer yet"
        while time.monotonic() < deadline:
            try:
                data = self._request(
                    "GET", f"/chats/{chat_id}/messages"
                           "?kinds=assistant,result&fullText=true")
            except DispatchError as e:
                # One bad poll (a restart, a rate limit) doesn't mean the chat died.
                last_problem = str(e)
            else:
                rows = data.get("rows") or []
                answer = extract_answer(rows)
                if answer:
                    return answer
                status = (data.get("chat") or {}).get("status")
                last_problem = f"chat status is {status!r}"
                # A new chat is briefly idle before it starts, so being at rest
                # only counts once a turn has produced its result row.
                finished = (status in _RESTING_STATUSES
                            and any(r.get("kind") == "result" for r in rows))
                if status in _FAILED_STATUSES or finished:
                    raise DispatchError(
                        f"Dispatch chat {chat_id} ended without an answer ({last_problem})")
            time.sleep(self._config.poll_seconds)
        raise DispatchError(f"Timed out waiting for Dispatch chat {chat_id}: {last_problem}")

    def _request(self, method: str, path: str,
                 body: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """One API call, with every failure turned into a DispatchError."""
        what = f"{method} {path.split('?')[0]}"
        try:
            response = self._session.request(
                method, f"{self._config.url}/api/integration{path}", json=body,
                timeout=self._config.request_timeout_seconds)
        except requests.RequestException as e:
            raise DispatchError(f"{what}: {type(e).__name__}") from e
        if not response.ok:
            raise DispatchError(
                f"{what}: HTTP {response.status_code} {response.text[:200]}")
        try:
            data = response.json()
        except ValueError as e:
            raise DispatchError(f"{what}: response was not JSON") from e
        if not isinstance(data, dict):
            raise DispatchError(f"{what}: unexpected response shape")
        return data

    def _best_effort(self, path: str, body: dict[str, Any]) -> None:
        """Tidy-up call whose failure must not cost us the notes."""
        try:
            self._request("POST", path, body)
        except DispatchError as e:
            print(f"Dispatch cleanup failed: {e}", file=sys.stderr)
