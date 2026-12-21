"""
Tests for scripts.ci.generate_release_notes

Covers the frontend (lanscape-ui) range handling: reading UI history from a
separate checkout, the disclaimer shown for known / unchanged / unknown UI
ranges, and that bad UI input degrades to "unknown" rather than "unchanged".
The OpenAI call is always mocked; git runs against throwaway repos.
"""

import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from scripts.ci.generate_release_notes import (
    UIRange,
    UIHistoryError,
    build_disclaimer,
    get_git_log,
    get_ui_log,
    main,
    _frontend_prompt_section,
    _parse_args,
    _ui_range_from_args,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    """Run git in ``repo`` and return stripped stdout."""
    result = subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com",
         "-c", "commit.gpgsign=false", *args],
        cwd=repo, capture_output=True, text=True, check=True)
    return result.stdout.strip()


def _commit(repo: Path, filename: str, content: str, message: str) -> str:
    """Write a file, commit it, and return the new commit SHA."""
    (repo / filename).write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


@pytest.fixture(name="ui_repo")
def fixture_ui_repo(tmp_path: Path) -> tuple[Path, str, str]:
    """A UI repo with an old release commit and a dependency bump on top."""
    repo = tmp_path / "lanscape-ui"
    repo.mkdir()
    _git(repo, "init", "-q")
    old = _commit(repo, "package.json", '{"dependencies": {"react": "18.0.0"}}',
                  "feat: initial UI")
    new = _commit(repo, "package.json", '{"dependencies": {"react": "19.0.0"}}',
                  "build(deps): bump react to 19")
    return repo, old, new


# ---------------------------------------------------------------------------
# get_ui_log
# ---------------------------------------------------------------------------


class TestGetUiLog:
    """Reading frontend history from the lanscape-ui checkout."""

    def test_unknown_range_returns_none(self) -> None:
        """No UI range means nothing is known about the frontend."""
        assert get_ui_log(None) is None

    def test_changed_range_includes_commits_and_diff(self, ui_repo) -> None:
        """A real range yields the UI commit messages and diffs."""
        repo, old, new = ui_repo
        log = get_ui_log(UIRange(repo_dir=str(repo), from_sha=old, to_sha=new))
        assert "bump react to 19" in log
        assert "initial UI" not in log  # before the range
        assert "package.json" in log
        assert '+{"dependencies": {"react": "19.0.0"}}' in log

    def test_same_sha_is_unchanged(self, ui_repo) -> None:
        """Both releases on one UI commit reads as an empty (unchanged) log."""
        repo, _, new = ui_repo
        assert get_ui_log(UIRange(repo_dir=str(repo), from_sha=new, to_sha=new)) == ""

    def test_missing_sha_raises_not_unchanged(self, ui_repo) -> None:
        """A SHA absent from the checkout must not be reported as unchanged."""
        repo, old, _ = ui_repo
        bogus = "0" * 40
        with pytest.raises(UIHistoryError):
            get_ui_log(UIRange(repo_dir=str(repo), from_sha=old, to_sha=bogus))
        with pytest.raises(UIHistoryError):
            get_ui_log(UIRange(repo_dir=str(repo), from_sha=bogus, to_sha=bogus))

    def test_backwards_range_raises(self, ui_repo) -> None:
        """A new UI that is behind the old one has no commits to describe."""
        repo, old, new = ui_repo
        with pytest.raises(UIHistoryError):
            get_ui_log(UIRange(repo_dir=str(repo), from_sha=new, to_sha=old))


# ---------------------------------------------------------------------------
# Disclaimer and prompt text
# ---------------------------------------------------------------------------


class TestDisclaimerAndPrompt:
    """What the release notes claim about the frontend."""

    OLD = "a" * 40
    NEW = "b" * 40

    def test_unknown_keeps_no_frontend_context_note(self) -> None:
        """Without a UI range the note still warns about missing frontend context."""
        assert "does not have context on frontend changes" in build_disclaimer(None)
        assert "dont have access to the frontend" in _frontend_prompt_section(None)

    def test_changed_links_the_compare_range(self) -> None:
        """A known range links the lanscape-ui compare view."""
        note = build_disclaimer(UIRange(repo_dir=".", from_sha=self.OLD, to_sha=self.NEW))
        assert f"compare/{self.OLD}...{self.NEW}" in note
        assert "does not have context" not in note

    def test_unchanged_says_so(self) -> None:
        """Same UI commit on both releases is stated as unchanged."""
        note = build_disclaimer(UIRange(repo_dir=".", from_sha=self.NEW, to_sha=self.NEW))
        assert "unchanged" in note
        assert f"commit/{self.NEW}" in note
        assert "did not change" in _frontend_prompt_section("")

    def test_ui_log_is_put_in_prompt(self) -> None:
        """Known UI history is handed to the model."""
        assert "bump react" in _frontend_prompt_section("### bump react")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class TestCli:
    """Argument parsing and the end-to-end main() path."""

    def test_legacy_positional_args_still_work(self) -> None:
        """The pre-existing `<version> [from_tag]` call shape is unchanged."""
        args = _parse_args(["4.3.0", "releases/4.2.0"])
        assert (args.version, args.from_tag) == ("4.3.0", "releases/4.2.0")
        assert _ui_range_from_args(args) is None

    def test_partial_ui_args_are_ignored(self) -> None:
        """Half a UI range is treated as no UI range."""
        args = _parse_args(["4.3.0", "releases/4.2.0", "--ui-from", "a" * 40])
        assert _ui_range_from_args(args) is None

    @patch("scripts.ci.generate_release_notes.generate_release_description",
           return_value="SUMMARY")
    def test_main_passes_ui_history_to_model(
            self, describe, ui_repo, monkeypatch, capsys) -> None:
        """main() feeds the real UI history to the model and prints the range note."""
        repo, old, new = ui_repo
        monkeypatch.setenv("OPENAI_API_KEY", "test")
        real_get_git_log = get_git_log

        def fake_get_git_log(*args, **kwargs) -> str:
            # Backend history is stubbed; UI history (repo_dir set) is real git.
            if kwargs.get("repo_dir"):
                return real_get_git_log(*args, **kwargs)
            return "backend log"

        with patch("scripts.ci.generate_release_notes.get_git_log",
                   side_effect=fake_get_git_log):
            main(["4.3.0", "releases/4.2.0", "--ui-repo-dir", str(repo),
                  "--ui-from", old, "--ui-to", new])
        assert describe.call_args.args[0] == "backend log"
        assert "bump react to 19" in describe.call_args.args[3]
        out = capsys.readouterr().out
        assert f"compare/{old}...{new}" in out
        assert "SUMMARY" in out

    @patch("scripts.ci.generate_release_notes.generate_release_description",
           return_value="SUMMARY")
    @patch("scripts.ci.generate_release_notes.get_git_log", return_value="backend log")
    def test_main_bad_ui_sha_falls_back_to_unknown(
            self, _log, describe, ui_repo, monkeypatch, capsys) -> None:
        """An unreadable UI range never fails the release; it reverts to the old note."""
        repo, old, _ = ui_repo
        monkeypatch.setenv("OPENAI_API_KEY", "test")
        main(["4.3.0", "releases/4.2.0", "--ui-repo-dir", str(repo),
              "--ui-from", old, "--ui-to", "0" * 40])
        assert describe.call_args.args[3] is None
        assert "does not have context on frontend changes" in capsys.readouterr().out
