"""updater.sh: an update must never lose the admin's own changes to files. Real git, no Docker."""
import pathlib
import shutil
import subprocess

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "updater.sh"
if not shutil.which("git") or not shutil.which("bash"):
    pytest.skip("needs git and bash", allow_module_level=True)


def git(folder, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=folder,
                          check=True, capture_output=True, text=True).stdout.strip()


def bash(folder, code):
    return subprocess.run(["bash", "-c", f". ./updater.sh; {code}"], cwd=folder, capture_output=True, text=True).stdout


@pytest.fixture
def copies(tmp_path):
    """(the published repository, an installation of its first version)"""
    up, here = tmp_path / "up", tmp_path / "here"
    up.mkdir()
    git(up, "init", "-q", "-b", "main")
    shutil.copy(SCRIPT, up / "updater.sh")
    (up / "a.txt").write_text("".join(f"line {n}\n" for n in range(20)))
    git(up, "add", "-A")
    git(up, "commit", "-qm", "one")
    git(tmp_path, "clone", "-q", str(up), str(here))
    return up, here


def release(up, old, new):
    f = up / "a.txt"
    f.write_text(f.read_text().replace(old, new))
    git(up, "commit", "-qam", "two")


def test_own_changes_survive_an_update_and_its_undo(copies):
    up, here = copies
    release(up, "line 1\n", "line one\n")
    mine = (here / "a.txt").read_text().replace("line 18\n", "my line\n")
    (here / "a.txt").write_text(mine)
    out = bash(here, 'new_files && grep -c "line one" a.txt && grep -c "my line" a.txt; files_back; cat a.txt')
    assert out == "1\n1\n" + mine
    assert git(here, "stash", "list") == ""
    bash(here, "new_files; forget_stash")
    text = (here / "a.txt").read_text()
    assert "line one\n" in text and "my line\n" in text and git(here, "stash", "list") == ""


def test_conflicting_change_leaves_everything_as_it_was(copies):
    up, here = copies
    release(up, "line 5\n", "line five\n")
    mine = (here / "a.txt").read_text().replace("line 5\n", "my five\n")
    (here / "a.txt").write_text(mine)
    before = git(here, "rev-parse", "HEAD")
    out = bash(here, 'new_files || echo "$WHY"')
    assert "also changes: a.txt." in out
    assert (here / "a.txt").read_text() == mine and git(here, "rev-parse", "HEAD") == before


def test_own_commits_are_refused(copies):
    up, here = copies
    release(up, "line 5\n", "line five\n")
    (here / "b.txt").write_text("x")
    git(here, "add", "-A")
    git(here, "commit", "-qm", "mine")
    assert "its own commits" in bash(here, 'new_files || echo "$WHY"')
