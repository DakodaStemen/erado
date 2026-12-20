"""Round-3 regressions: ER14-01 (single pinned target), ER14-04 (strict scan
must be complete, nlink re-check), ER14-07 (renameat2 NOREPLACE), ER14-08
(no I/O open of a directory entry by name). Everything lives in pytest tmp dirs."""
import errno
import json
import os
import signal
import stat

import pytest

from erado import cli, detect, shredder
from erado.patterns import dod_passes
from erado.shredder import (RenameUnavailable, Shredder, StrictRefusal, Target,
                            TargetChanged)

pytestmark = pytest.mark.skipif(not os.path.isdir("/proc/self/fd"), reason="needs /proc")


@pytest.fixture
def hdd(monkeypatch):
    monkeypatch.setattr(cli, "analyze_pinned", lambda pin: [])


def _noreplace_works(tmp_path):
    a = tmp_path / "probe-a"
    a.write_bytes(b"")
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        shredder._rename_noreplace(dfd, "probe-a", "probe-b")
    except RenameUnavailable:
        return False
    finally:
        os.close(dfd)
    (tmp_path / "probe-b").unlink()
    return True


def _alarm(seconds=10):
    def boom(*_):
        raise AssertionError("blocked: a FIFO was opened for I/O")
    signal.signal(signal.SIGALRM, boom)
    signal.alarm(seconds)


# ------------------------------------------------------------- ER14-01
@pytest.mark.parametrize("recursive", [False, True])
def test_target_swapped_between_policy_and_mutation_is_refused(tmp_path, monkeypatch, hdd, capsys, recursive):
    victim = tmp_path / "victim"
    decoy = tmp_path / "decoy"
    moved = tmp_path / "moved"
    if recursive:
        victim.mkdir()
        (victim / "f").write_bytes(b"approved")
        decoy.mkdir()
        (decoy / "f").write_bytes(b"decoy")
    else:
        victim.write_bytes(b"approved")
        decoy.write_bytes(b"decoy")

    class Racy(Shredder):
        def _hook(self, where, display):   # after storage policy + preflight, before mutation
            if where == "start":
                os.rename(victim, moved)
                os.rename(decoy, victim)

    monkeypatch.setattr(cli, "Shredder", Racy)
    argv = ["--strict", "-q"] + (["-r"] if recursive else []) + [str(victim)]
    assert cli.main(argv) == cli.EXIT_REFUSED
    assert "replaced after it was checked" in capsys.readouterr().err
    if recursive:
        assert (victim / "f").read_bytes() == b"decoy"
        assert (moved / "f").read_bytes() == b"approved"
    else:
        assert victim.read_bytes() == b"decoy"
        assert moved.read_bytes() == b"approved"


def test_policy_is_evaluated_on_the_pinned_object(tmp_path, monkeypatch):
    seen = {}

    def spy(pin):
        seen["pin"] = pin
        return []

    monkeypatch.setattr(cli, "analyze_pinned", spy)
    f = tmp_path / "f"
    f.write_bytes(b"x")
    assert cli.main(["-q", "-n", str(f)]) == cli.EXIT_OK
    assert isinstance(seen["pin"], Target)
    assert seen["pin"].ident[:2] == (os.stat(f).st_dev, os.stat(f).st_ino)


def test_analyze_pinned_uses_mount_id_not_the_name(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x")
    t = Target(str(f))
    try:
        assert t.storage_mnt is not None
        text = f"{t.storage_mnt} 1 0:1 / / rw - btrfs /dev/x rw\n99999 1 0:2 / /mnt rw - ext4 /dev/y rw\n"
        assert "cow" in {x.code for x in detect.analyze_pinned(t, mountinfo=text)}
        other = "99999 1 0:2 / / rw - ext4 /dev/y rw\n"      # no entry for this mount id: fail closed
        assert {x.code for x in detect.analyze_pinned(t, mountinfo=other)} == {"unknown-fs"}
    finally:
        t.close()


def test_target_verify_detects_replacement(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"1")
    t = Target(str(f))
    try:
        t.verify()
        os.rename(f, tmp_path / "old")
        f.write_bytes(b"2")
        with pytest.raises(TargetChanged):
            t.verify()
    finally:
        t.close()


# ------------------------------------------------------------- ER14-04
@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory modes")
def test_strict_preflight_error_refuses_before_any_mutation(tmp_path, hdd, capsys):
    tree = tmp_path / "tree"
    (tree / "locked").mkdir(parents=True)
    (tree / "a").write_bytes(b"keep-a")
    (tree / "locked" / "b").write_bytes(b"keep-b")
    os.chmod(tree / "locked", 0)
    try:
        assert cli.main(["--strict", "-q", "-r", str(tree)]) == cli.EXIT_REFUSED
        err = capsys.readouterr().err
        assert "scan incomplete" in err and "locked" in err
    finally:
        os.chmod(tree / "locked", 0o700)
    assert (tree / "a").read_bytes() == b"keep-a"
    assert (tree / "locked" / "b").read_bytes() == b"keep-b"


def _sha_tree(root):
    import hashlib
    return {str(q.relative_to(root)): hashlib.sha256(q.read_bytes()).hexdigest()
            for q in sorted(root.rglob("*")) if q.is_file()}


def test_strict_unreadable_regular_file_refuses_before_any_mutation(tmp_path, monkeypatch, hdd, capsys):
    """ER14-04: a file we can neither reopen read-write nor chmod is found by preflight."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a").write_bytes(b"keep-a")
    (tree / "z-locked").write_bytes(b"keep-z")
    before = _sha_tree(tree)
    real_open = os.open

    def deny(p, flags=0, *a, **k):
        p = os.fspath(p)
        if p.startswith("/proc/self/fd/") and flags & os.O_ACCMODE == os.O_RDWR \
                and os.readlink(p).endswith("z-locked"):
            raise PermissionError(errno.EACCES, "injected")
        return real_open(p, flags, *a, **k)

    monkeypatch.setattr(os, "open", deny)
    monkeypatch.setattr(os, "geteuid", lambda: os.stat(tree / "z-locked").st_uid + 1)  # not owner, not root
    assert cli.main(["--strict", "-q", "-r", str(tree)]) == cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "scan incomplete" in err and "z-locked" in err
    assert _sha_tree(tree) == before


def test_strict_regular_file_on_other_mount_refuses_before_any_mutation(tmp_path, monkeypatch, hdd, capsys):
    """ER14-04: a regular file (not a directory) on a different mount id (faked)."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "a").write_bytes(b"keep-a")
    (tree / "foreign").write_bytes(b"keep-f")
    (tree / "z").write_bytes(b"keep-z")
    before = _sha_tree(tree)
    real_mount_id = shredder.mount_id

    def fake(fd, name=None):
        mid = real_mount_id(fd, name)
        return mid + 1 if name == "foreign" else mid

    monkeypatch.setattr(shredder, "mount_id", fake)
    if real_mount_id(os.open(tree, os.O_RDONLY)) is None:
        pytest.skip("mount id unavailable")
    assert cli.main(["--strict", "-q", "-r", str(tree)]) == cli.EXIT_REFUSED
    err = capsys.readouterr().err
    assert "scan incomplete" in err and "foreign" in err and "different mount" in err
    assert _sha_tree(tree) == before


def test_strict_preflight_oserror_from_engine_refuses(tmp_path, monkeypatch, hdd):
    f = tmp_path / "f"
    f.write_bytes(b"keep")

    def boom(self, target, recursive=False):
        raise OSError(errno.EIO, "injected")

    monkeypatch.setattr(Shredder, "preflight", boom)
    assert cli.main(["--strict", "-q", str(f)]) == cli.EXIT_REFUSED
    assert f.read_bytes() == b"keep"


def test_nlink_increase_after_preflight_is_refused_under_strict(tmp_path, monkeypatch, hdd, capsys):
    f = tmp_path / "f"
    f.write_bytes(b"keep-me")
    extra = tmp_path / "extra-link"

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "premutate":     # preflight already said "no hard links"
                os.link(f, extra)

    monkeypatch.setattr(cli, "Shredder", Racy)
    assert cli.main(["--strict", "-q", str(f)]) == cli.EXIT_REFUSED
    assert "hard links" in capsys.readouterr().err
    assert f.read_bytes() == b"keep-me" and extra.read_bytes() == b"keep-me"   # nothing written


def test_nlink_increase_without_strict_warns_and_proceeds(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 10)
    extra = tmp_path / "extra-link"

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "premutate":
                os.link(f, extra)

    sh = Racy()
    sh.shred(str(f), dod_passes())
    assert sh.records[0]["hard_links"] == 2 and not f.exists()


def test_restore_failure_is_in_exit_status_and_report(tmp_path, monkeypatch, hdd, capsys):
    f = tmp_path / "ro"
    f.write_bytes(b"s" * 50)
    os.chmod(f, 0o400)
    real = Shredder._fchmod
    calls = []

    def flaky(fd, mode):
        calls.append(mode)
        if len(calls) > 1:
            raise OSError(errno.EPERM, "injected")
        return real(fd, mode)

    monkeypatch.setattr(Shredder, "_fchmod", staticmethod(flaky))
    out = tmp_path / "out"
    out.mkdir()
    rpt = out / "r.json"
    assert cli.main(["-q", "--report", str(rpt), str(f)]) == cli.EXIT_FAIL
    rep = json.loads(rpt.read_text())
    assert rep["summary"]["permission_restore_failures"] == 1
    assert rep["results"][0]["files"][0]["permissions_restored"] is False
    assert "could not restore permissions" in capsys.readouterr().err


def test_strict_scrub_failure_is_exit_2_after_mutation_with_partial_outcome(tmp_path, monkeypatch, hdd):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 20)

    def unavailable(dfd, a, b):
        raise RenameUnavailable(errno.EINVAL, "injected")

    monkeypatch.setattr(shredder, "_rename_noreplace", unavailable)
    out = tmp_path / "out"
    out.mkdir()
    rpt = out / "r.json"
    assert cli.main(["--strict", "-q", "--report", str(rpt), str(f)]) == cli.EXIT_REFUSED
    rep = json.loads(rpt.read_text())
    assert not f.exists()                                  # already shredded: partial outcome
    assert rep["summary"]["strict_failed_after_mutation"] is True
    assert rep["results"][0]["files"][0]["status"] == "shredded"
    assert rep["results"][0]["files"][0]["name_scrub_failed"] is True


# ------------------------------------------------------------- ER14-07
def test_scrub_destination_created_between_check_and_rename_is_left_intact(tmp_path, monkeypatch):
    if not _noreplace_works(tmp_path):
        pytest.skip("renameat2(RENAME_NOREPLACE) unsupported here")
    f = tmp_path / "victim.txt"
    f.write_bytes(b"x" * 30)
    real = shredder._rename_noreplace
    planted = {}

    def racing(dfd, old, new):
        if not planted:   # the destination appears right before the rename
            planted["name"] = new
            with open(tmp_path / new, "wb") as fh:
                fh.write(b"someone else's file")
        return real(dfd, old, new)

    monkeypatch.setattr(shredder, "_rename_noreplace", racing)
    sh = Shredder()
    sh.shred(str(f), dod_passes())
    assert (tmp_path / planted["name"]).read_bytes() == b"someone else's file"
    assert os.listdir(tmp_path) == [planted["name"]]       # victim gone, bystander untouched
    assert sh.warnings == 0                                 # EEXIST is retried, not a failure


def test_scrub_retries_new_random_name_on_eexist(tmp_path, monkeypatch):
    if not _noreplace_works(tmp_path):
        pytest.skip("renameat2(RENAME_NOREPLACE) unsupported here")
    f = tmp_path / "victim.txt"
    f.write_bytes(b"x" * 30)
    taken = "0" * 10
    (tmp_path / taken).write_bytes(b"bystander")
    names = iter(["00" * 10, "00" * 10] + [os.urandom(10).hex() for _ in range(20)])
    monkeypatch.setattr(shredder.secrets, "token_hex", lambda n: next(names))
    tried = []
    real = shredder._rename_noreplace
    monkeypatch.setattr(shredder, "_rename_noreplace",
                        lambda d, a, b: (tried.append(b), real(d, a, b))[1])
    Shredder().shred(str(f), dod_passes())
    assert tried[0] == taken and len(set(tried)) > 1 and tried.count(taken) == 2
    assert os.listdir(tmp_path) == [taken]
    assert (tmp_path / taken).read_bytes() == b"bystander"


@pytest.mark.parametrize("err", [errno.ENOSYS, errno.EINVAL])
def test_noreplace_unavailable_skips_scrub_and_never_uses_plain_rename(tmp_path, monkeypatch, err, capsys):
    f = tmp_path / "victim.txt"
    f.write_bytes(b"x" * 30)

    def unavailable(dfd, a, b):
        raise RenameUnavailable(err, os.strerror(err))

    def no_plain_rename(*a, **k):
        pytest.fail("plain rename() used as a fallback")

    monkeypatch.setattr(shredder, "_rename_noreplace", unavailable)
    monkeypatch.setattr(os, "rename", no_plain_rename)
    monkeypatch.setattr(os, "replace", no_plain_rename)
    sh = Shredder()
    sh.shred(str(f), dod_passes())
    assert sh.warnings == 1 and "not scrubbed" in capsys.readouterr().err
    assert sh.records[0]["renamed"] is False and sh.records[0]["status"] == "shredded"
    assert not f.exists()


def test_missing_libc_renameat2_is_unavailable_not_a_fallback(monkeypatch):
    class NoSym:
        def __getattr__(self, name):
            raise AttributeError(name)

    monkeypatch.setattr(shredder.ctypes, "CDLL", lambda *a, **k: NoSym())
    with pytest.raises(RenameUnavailable):
        shredder._rename_noreplace(0, "a", "b")


def test_real_renameat2_refuses_to_replace(tmp_path):
    if not _noreplace_works(tmp_path):
        pytest.skip("renameat2(RENAME_NOREPLACE) unsupported here")
    (tmp_path / "a").write_bytes(b"A")
    (tmp_path / "b").write_bytes(b"B")
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileExistsError):
            shredder._rename_noreplace(dfd, "a", "b")
    finally:
        os.close(dfd)
    assert (tmp_path / "b").read_bytes() == b"B" and (tmp_path / "a").read_bytes() == b"A"


# ------------------------------------------------------------- ER14-08
def _spy_opens(monkeypatch, entry_name):
    """Fail on any non-O_PATH open of the entry called `entry_name` (by name)."""
    real = os.open

    def spy(p, flags=0, *a, **k):
        if os.fspath(p) == entry_name and not flags & os.O_PATH:
            pytest.fail(f"I/O open of directory entry {p!r} by name")
        return real(p, flags, *a, **k)

    monkeypatch.setattr(os, "open", spy)


def test_fifo_substituted_after_pin_is_refused_without_blocking_open(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    f = tree / "victim"
    f.write_bytes(b"s" * 40)
    moved = tmp_path / "moved"

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "premutate":    # pinned and validated as a regular file; now swap
                os.rename(f, moved)
                os.mkfifo(f)

    _spy_opens(monkeypatch, "victim")
    _alarm()
    try:
        failures = Racy().shred_directory(str(tree), dod_passes())
    finally:
        signal.alarm(0)
    assert failures >= 1
    assert stat.S_ISFIFO(os.lstat(f).st_mode)              # never removed, never opened
    assert moved.exists()


def test_fifo_substituted_before_pin_is_refused_without_blocking_open(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    f = tree / "victim"
    f.write_bytes(b"s")

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "entry":
                os.unlink(f)
                os.mkfifo(f)

    _spy_opens(monkeypatch, "victim")
    _alarm()
    try:
        assert Racy().shred_directory(str(tree), dod_passes()) >= 1
    finally:
        signal.alarm(0)
    assert stat.S_ISFIFO(os.lstat(f).st_mode)


def test_io_open_goes_only_through_proc_self_fd(tmp_path, monkeypatch):
    f = tmp_path / "victim"
    f.write_bytes(b"s" * 40)
    seen = []
    real = os.open

    def spy(p, flags=0, *a, **k):
        seen.append((os.fspath(p), flags))
        return real(p, flags, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    Shredder().shred(str(f), dod_passes())
    rw = [p for p, fl in seen if fl & (os.O_RDWR | os.O_WRONLY)]
    assert rw and all(p.startswith("/proc/self/fd/") for p in rw)
    assert all(fl & os.O_PATH for p, fl in seen if p == "victim")


def test_without_proc_the_engine_refuses_and_touches_nothing(tmp_path, monkeypatch):
    f = tmp_path / "victim"
    f.write_bytes(b"keep")

    def no_proc():
        raise OSError(errno.ENOTSUP, "no /proc")

    monkeypatch.setattr(shredder, "_require_proc", no_proc)
    with pytest.raises(OSError, match="no /proc"):
        Shredder().shred(str(f), dod_passes())
    assert f.read_bytes() == b"keep"


def test_strict_refusal_type_still_exported():
    assert issubclass(StrictRefusal, Exception)
