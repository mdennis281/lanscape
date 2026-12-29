"""
Tests for scripts.ci.generate_release_notes

Covers what the notes claim about each repository (known / unchanged / unknown
UI ranges), the brief handed to Dispatch, and that every Dispatch failure falls
back to a commit list. Git runs against throwaway repos; Dispatch is mocked.
"""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.ci.dispatch_client import DispatchError
from scripts.ci.generate_release_notes import (
    MAX_RELEASE_BODY_LENGTH,
    UI_REPO,
    CommitRange,
    HistoryError,
    assemble_notes,
    build_disclaimer,
    build_prompt,
    list_commits,
    main,
)

OLD = "a" * 40
NEW = "b" * 40
ASK = "scripts.ci.generate_release_notes.DispatchClient.ask"


def _git(repo: Path, *args: str) -> str:
    """Run git in ``repo`` and return stripped stdout."""
    result = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
         "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        cwd=repo, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def _make_repo(repo: Path, old_message: str, new_message: str) -> tuple[Path, str, str]:
    """A repo with two commits, the first tagged as the previous release."""
    repo.mkdir()
    _git(repo, "init", "-q")
    shas = []
    for message in (old_message, new_message):
        _git(repo, "commit", "-q", "--allow-empty", "-m", message)
        shas.append(_git(repo, "rev-parse", "HEAD"))
    # Annotated, so the tag's own SHA differs from its commit's.
    _git(repo, "tag", "-a", "releases/4.2.0", "-m", "old release", shas[0])
    return repo, shas[0], shas[1]


@pytest.fixture(name="ui_repo")
def fixture_ui_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A lanscape-ui checkout."""
    return _make_repo(tmp_path / "ui", "feat: initial UI", "build(deps): bump react")


@pytest.fixture(name="backend_repo")
def fixture_backend_repo(tmp_path: Path, monkeypatch) -> tuple[Path, str, str]:
    """A lanscape checkout, made the current directory as it is in CI."""
    repo = _make_repo(tmp_path / "backend", "feat: old scan", "fix: new scan")
    monkeypatch.chdir(repo[0])
    return repo


@pytest.fixture(name="dispatch_env")
def fixture_dispatch_env(monkeypatch) -> None:
    """Dispatch configured."""
    monkeypatch.setenv("DISPATCH_URL", "https://dispatch.invalid")
    monkeypatch.setenv("DISPATCH_TOKEN", "dsp_test")
    monkeypatch.setenv("DISPATCH_PROJECT_ID", "project")


@pytest.fixture(name="no_dispatch_env")
def fixture_no_dispatch_env(monkeypatch) -> None:
    """Dispatch not configured."""
    for name in ("DISPATCH_URL", "DISPATCH_TOKEN", "DISPATCH_PROJECT_ID"):
        monkeypatch.delenv(name, raising=False)


def _ui_args(repo: Path, old: str, new: str) -> list[str]:
    """CLI arguments naming a UI range."""
    return ["--ui-repo-dir", str(repo), "--ui-from", old, "--ui-to", new]


class TestListCommits:
    """Reading a range from a checkout."""

    def test_only_commits_in_range(self, ui_repo) -> None:
        """Commits already in the previous release are left out."""
        repo, old, new = ui_repo
        bullets = list_commits(CommitRange(
            repo=UI_REPO, repo_dir=str(repo), from_sha=old, to_sha=new))
        assert len(bullets) == 1
        assert "bump react" in bullets[0]
        assert f"{UI_REPO}/commit/{new}" in bullets[0]

    def test_first_release_lists_everything(self, ui_repo) -> None:
        """No previous release means the whole history."""
        repo, _, new = ui_repo
        assert len(list_commits(CommitRange(
            repo=UI_REPO, repo_dir=str(repo), to_sha=new))) == 2

    def test_same_sha_is_empty(self, ui_repo) -> None:
        """Both releases on one commit is an empty range, not an error."""
        repo, _, new = ui_repo
        assert not list_commits(CommitRange(
            repo=UI_REPO, repo_dir=str(repo), from_sha=new, to_sha=new))

    def test_unreadable_ranges_raise(self, ui_repo) -> None:
        """Missing SHAs and backwards ranges must not look unchanged."""
        repo, old, new = ui_repo
        for from_sha, to_sha in ((old, OLD), (OLD, OLD), (new, old)):
            with pytest.raises(HistoryError):
                list_commits(CommitRange(repo=UI_REPO, repo_dir=str(repo),
                                         from_sha=from_sha, to_sha=to_sha))


class TestPromptAndDisclaimer:
    """What the chat is told, and what readers are told about it."""

    BACKEND = CommitRange(repo="o/backend", from_sha="c" * 40, to_sha="d" * 40)

    def test_known_ui_range(self) -> None:
        """All four hashes reach the chat, and readers get the compare link."""
        ui = CommitRange(repo=UI_REPO, from_sha=OLD, to_sha=NEW)
        prompt = build_prompt("4.3.0", self.BACKEND, ui)
        for sha in ("c" * 40, "d" * 40, OLD, NEW):
            assert sha in prompt
        assert f"compare/{OLD}...{NEW}" in build_disclaimer(ui)

    def test_unchanged_ui(self) -> None:
        """The same UI commit on both releases is stated as unchanged."""
        ui = CommitRange(repo=UI_REPO, from_sha=NEW, to_sha=NEW)
        assert "unchanged since" in build_prompt("4.3.0", self.BACKEND, ui)
        assert "unchanged" in build_disclaimer(ui)

    def test_unknown_ui(self) -> None:
        """An unknown range is never presented as unchanged."""
        prompt = build_prompt("4.3.0", self.BACKEND, None)
        assert "unknown for this release" in prompt
        assert "unchanged since" not in prompt
        assert "does not have context on frontend changes" in build_disclaimer(None)


class TestMain:
    """End to end, from arguments to printed notes."""

    @pytest.mark.usefixtures("dispatch_env")
    def test_uses_dispatch_summary(self, backend_repo, ui_repo, capsys) -> None:
        """The chat gets commit SHAs (not tag names) and its answer is printed."""
        _, old, new = backend_repo
        with patch(ASK, return_value="SUMMARY") as ask:
            main(["releases/4.3.0", "releases/4.2.0", *_ui_args(*ui_repo)])
        prompt = ask.call_args.args[0]
        for sha in (old, new, ui_repo[1], ui_repo[2]):
            assert sha in prompt
        assert ask.call_args.args[1].startswith("**GH Release**")
        out = capsys.readouterr().out
        assert "SUMMARY" in out
        assert "generated by AI" in out
        assert "lanscape==4.3.0" in out

    @pytest.mark.usefixtures("dispatch_env", "backend_repo")
    def test_dispatch_failure_lists_commits(self, ui_repo, capsys) -> None:
        """A failed chat yields both commit lists and no AI disclaimer."""
        with patch(ASK, side_effect=DispatchError("offline")):
            main(["4.3.0", "releases/4.2.0", *_ui_args(*ui_repo)])
        out = capsys.readouterr().out
        assert "fix: new scan" in out
        assert "feat: old scan" not in out
        assert "bump react" in out
        assert "generated by AI" not in out

    @pytest.mark.usefixtures("no_dispatch_env", "backend_repo")
    def test_unconfigured_lists_commits(self, capsys) -> None:
        """Missing settings (a fork, say) never call Dispatch or fail."""
        with patch(ASK) as ask:
            main(["4.3.0", "releases/4.2.0"])
        ask.assert_not_called()
        assert "fix: new scan" in capsys.readouterr().out

    @pytest.mark.usefixtures("dispatch_env", "backend_repo")
    @pytest.mark.parametrize("break_args", [
        lambda args: args[:4],                   # --ui-to missing
        lambda args: args[:-1] + ["0" * 40],     # commit not in the checkout
    ])
    def test_bad_ui_range_becomes_unknown(self, break_args, ui_repo, capsys) -> None:
        """An unusable UI range degrades to "unknown" and still releases."""
        with patch(ASK, return_value="SUMMARY") as ask:
            main(["4.3.0", "releases/4.2.0", *break_args(_ui_args(*ui_repo))])
        assert "unknown for this release" in ask.call_args.args[0]
        assert "does not have context on frontend" in capsys.readouterr().out

    @pytest.mark.usefixtures("no_dispatch_env", "backend_repo")
    def test_missing_previous_tag_exits(self) -> None:
        """Unreadable backend history is an error, not empty notes."""
        with pytest.raises(SystemExit):
            main(["4.3.0", "releases/9.9.9"])


def test_long_notes_keep_install_section() -> None:
    """Oversized notes are cut to fit GitHub without losing the install steps."""
    notes = assemble_notes("x" * (MAX_RELEASE_BODY_LENGTH * 2), "4.3.0")
    assert len(notes) <= MAX_RELEASE_BODY_LENGTH
    assert "truncated" in notes
    assert "pip install lanscape" in notes
