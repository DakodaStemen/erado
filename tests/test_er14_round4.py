"""ER14-04 (round 4): --strict preflight must catch a pre-existing unlink/rename
denial (read-only or sticky parent) before any byte is written."""
import hashlib
import os
import stat

import pytest

from erado import cli
from erado.shredder import Shredder

pytestmark = [
    pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc"),
    pytest.mark.skipif(os.geteuid() == 0, reason="root bypasses directory permissions; test is meaningless"),
]

DATA = b"fixture only: preserve these bytes"


@pytest.fixture(autouse=True)
def hdd(monkeypatch):
    monkeypatch.setattr(cli, "analyze_pinned", lambda pin: [])


def _digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_size


@pytest.fixture
def ro_tree(tmp_path):
    d = tmp_path / "tree"
    d.mkdir()
    f = d / "victim"
    f.write_bytes(DATA)
    d.chmod(0o555)
    yield d, f
    d.chmod(0o755)


@pytest.mark.parametrize("scrub", [[], ["--no-scrub-names"]])
def test_strict_recursive_readonly_parent_exit2_file_unchanged(ro_tree, scrub, capsys):
    d, f = ro_tree
    before = _digest(f)
    rc = cli.main(["--strict", *scrub, "-q", "-r", str(d)])
    assert rc == 2, capsys.readouterr()
    assert f.exists() and _digest(f) == before


def test_preflight_reports_readonly_parent_as_error(ro_tree):
    d, f = ro_tree
    warnings, errors = Shredder(strict=True).preflight(str(d), recursive=True)
    assert any("victim" in e for e in errors)


def test_strict_single_file_readonly_parent_exit2(tmp_path, capsys):
    d = tmp_path / "ro"
    d.mkdir()
    f = d / "victim"
    f.write_bytes(DATA)
    d.chmod(0o555)
    try:
        before = _digest(f)
        rc = cli.main(["--strict", "--no-scrub-names", "-q", str(f)])
        assert rc == 2, capsys.readouterr()
        assert f.exists() and _digest(f) == before
    finally:
        d.chmod(0o755)


def test_strict_recursive_root_parent_readonly_exit2(tmp_path, capsys):
    outer = tmp_path / "outer"
    root = outer / "root"
    root.mkdir(parents=True)
    f = root / "victim"
    f.write_bytes(DATA)
    outer.chmod(0o555)
    try:
        before = _digest(f)
        rc = cli.main(["--strict", "--no-scrub-names", "-q", "-r", str(root)])
        assert rc == 2, capsys.readouterr()
        assert f.exists() and _digest(f) == before
    finally:
        outer.chmod(0o755)


def test_sticky_dir_file_owned_by_someone_else(tmp_path, monkeypatch):
    d = tmp_path / "sticky"
    d.mkdir()
    d.chmod(0o1777)
    f = d / "victim"
    f.write_bytes(DATA)
    # Own file in own sticky dir: allowed.
    assert Shredder(strict=True).preflight(str(d), recursive=True)[1] == []
    # Pretend to be another user: not owner of file or dir, so unlink is denied.
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    _, errors = Shredder(strict=True).preflight(str(d), recursive=True)
    assert any("sticky" in e for e in errors), errors
    assert stat.S_ISVTX & d.stat().st_mode
    assert f.read_bytes() == DATA


def test_non_strict_readonly_parent_reports_failure(ro_tree, capsys):
    """Without --strict behaviour is unchanged: the failure is reported and the
    exit status is non-zero (not 0)."""
    d, f = ro_tree
    rc = cli.main(["--no-scrub-names", "-q", "-r", str(d)])
    assert rc != 0
    assert capsys.readouterr().err
