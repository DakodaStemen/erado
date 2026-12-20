"""Safety checks added in the 2026-12 sweep. Temp files only, never devices."""
import errno
import os
import stat
import types

import pytest

from erado import detect, shredder
from erado.patterns import dod_passes
from erado.shredder import Shredder


def test_fifo_is_refused_not_opened(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError) as ei:
        Shredder().shred(str(fifo), dod_passes())
    assert ei.value.errno == errno.EINVAL and "not a regular file" in str(ei.value)
    assert stat.S_ISFIFO(os.lstat(fifo).st_mode)  # still there


def test_character_device_is_refused_without_open(tmp_path, monkeypatch):
    """ER11-05: synthetic device stat; no real device is ever touched."""
    fake = tmp_path / "synthetic-chardev"
    fake.write_bytes(b"stand-in")
    real_stat, real_fstat, real_open = os.stat, os.fstat, os.open
    ino = fake.stat().st_ino
    chr_stat = os.stat_result((stat.S_IFCHR | 0o666, ino, fake.stat().st_dev, 1, 0, 0, 0, 0, 0, 0))

    def fake_stat(p, *a, **k):
        if os.fspath(p) == "synthetic-chardev":
            return chr_stat
        return real_stat(p, *a, **k)

    def fake_fstat(fd):
        st = real_fstat(fd)
        return chr_stat if st.st_ino == ino else st

    def no_open(p, flags=0, *a, **k):
        if os.fspath(p) == "synthetic-chardev" and not flags & os.O_PATH:
            pytest.fail("I/O open() attempted on a device node")
        return real_open(p, flags, *a, **k)

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "open", no_open)
    with pytest.raises(OSError, match="not a regular file"):
        Shredder().shred(str(fake), dod_passes())


def test_direct_io_never_reopens_by_pathname(tmp_path, monkeypatch):
    """ER11-01: the O_DIRECT fd comes from /proc/self/fd/N, not from the path."""
    f = tmp_path / "f"
    f.write_bytes(b"x" * 8192)
    opened = []
    real_open = os.open

    def spy(p, *a, **k):
        opened.append(os.fspath(p))
        return real_open(p, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    Shredder(io_mode="direct").shred(str(f), dod_passes())
    assert str(f) not in opened  # no full-path open of the file at all (ER14-01)
    assert all(p in ("f", str(tmp_path)) or p.startswith("/proc/self/fd/") for p in opened)


def test_direct_io_fd_for_other_inode_is_refused(tmp_path, monkeypatch):
    """ER11-01: if the second descriptor is not the validated file, nothing is written."""
    victim = tmp_path / "victim"
    victim.write_bytes(b"precious" * 1024)
    decoy = tmp_path / "decoy"
    decoy.write_bytes(b"other" * 1024)
    real_open = os.open

    def swapped(p, flags, *a, **k):
        if os.fspath(p).startswith("/proc/self/fd/"):
            return real_open(decoy, flags & ~getattr(os, "O_DIRECT", 0), *a, **k)
        return real_open(p, flags, *a, **k)

    monkeypatch.setattr(os, "open", swapped)
    with pytest.raises(OSError, match="not the validated file"):
        Shredder(io_mode="direct").shred(str(victim), dod_passes())
    assert victim.read_bytes() == b"precious" * 1024
    assert decoy.read_bytes() == b"other" * 1024


def test_walk_does_not_scan_foreign_directory(tmp_path, monkeypatch):
    """ER11-02: a foreign directory is pruned before descent; nothing in it is scanned."""
    d = tmp_path / "tree"
    (d / "mnt").mkdir(parents=True)
    foreign = d / "mnt" / "foreign.txt"
    foreign.write_bytes(b"other filesystem")
    root_dev = os.lstat(d).st_dev
    real_stat, real_listdir = os.stat, os.listdir
    mnt_ino = os.lstat(d / "mnt").st_ino
    scanned = []

    def fake_stat(p, *a, **k):
        st = real_stat(p, *a, **k)
        if os.fspath(p) == "mnt":
            return os.stat_result((st.st_mode, st.st_ino, root_dev + 1, *tuple(st)[3:]))
        return st

    def spy_listdir(p="."):
        scanned.append(os.fstat(p).st_ino if isinstance(p, int) else p)
        return real_listdir(p)

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "listdir", spy_listdir)
    assert Shredder().shred_directory(str(d), dod_passes()) >= 1
    assert mnt_ino not in scanned
    assert foreign.read_bytes() == b"other filesystem"


def test_file_on_other_device_is_never_written(tmp_path, monkeypatch):
    """ER11-02: a bind-mounted file (foreign st_dev) in a same-device dir is not opened."""
    d = tmp_path / "tree"
    d.mkdir()
    f = d / "bindmounted"
    f.write_bytes(b"other filesystem")
    root_dev = os.lstat(d).st_dev
    real_stat, real_open = os.stat, os.open

    def fake_stat(p, *a, **k):
        st = real_stat(p, *a, **k)
        if os.fspath(p) == "bindmounted":
            fields = {n: getattr(st, n) for n in dir(st) if n.startswith("st_")}
            fields["st_dev"] = root_dev + 1
            return types.SimpleNamespace(**fields)  # keeps st_blocks etc.
        return st

    def guard(p, *a, **k):
        if os.fspath(p) == "bindmounted":
            pytest.fail("foreign-device file was opened")
        return real_open(p, *a, **k)

    monkeypatch.setattr(os, "stat", fake_stat)
    monkeypatch.setattr(os, "open", guard)
    assert Shredder().shred_directory(str(d), dod_passes()) >= 1
    assert f.read_bytes() == b"other filesystem"


def test_fstat_device_mismatch_blocks_write(tmp_path, monkeypatch):
    """ER11-02: lstat said same device, the opened fd says otherwise (race): no write."""
    f = tmp_path / "f"
    f.write_bytes(b"x" * 100)
    ino, dev = os.lstat(f).st_ino, os.lstat(f).st_dev
    real_fstat = os.fstat

    def fake_fstat(fd):
        st = real_fstat(fd)
        if st.st_ino == ino:
            return os.stat_result((st.st_mode, st.st_ino, dev + 1, *tuple(st)[3:]))
        return st

    monkeypatch.setattr(os, "fstat", fake_fstat)
    monkeypatch.setattr(os, "pwrite", lambda *a: pytest.fail("write attempted"))
    with pytest.raises(OSError, match="different filesystem|changed while opening"):
        Shredder().shred(str(f), dod_passes(), dev=dev)
    assert f.read_bytes() == b"x" * 100


def test_empty_at_lstat_but_data_at_open_is_overwritten(tmp_path, monkeypatch):
    """ER11-03: size is decided on the opened fd, not the earlier lstat."""
    f = tmp_path / "grows"
    f.write_bytes(b"")
    real_open = Shredder._open

    def grow_then_open(self, pin, rec, display=None):
        wfd = os.open(f, os.O_WRONLY | os.O_TRUNC)  # same inode gains data after the stat
        os.write(wfd, b"secret" * 100)
        os.close(wfd)
        return real_open(self, pin, rec, display)

    writes = []
    real_pwrite = os.pwrite
    monkeypatch.setattr(os, "pwrite", lambda fd, b, off: (writes.append(len(b)), real_pwrite(fd, b, off))[1])
    monkeypatch.setattr(Shredder, "_open", grow_then_open)
    sh = Shredder()
    sh.shred(str(f), dod_passes())
    assert sum(writes) >= 600 * len(dod_passes())
    assert sh.records[0]["size"] == 600 and sh.records[0]["bytes_written"] > 0
    assert not f.exists()


def test_truly_empty_file_is_removed_without_writes(tmp_path, monkeypatch):
    f = tmp_path / "empty"
    f.write_bytes(b"")
    monkeypatch.setattr(os, "pwrite", lambda *a: pytest.fail("write attempted"))
    sh = Shredder()
    sh.shred(str(f), dod_passes())
    assert not f.exists() and sh.records[0]["status"] == "shredded"


def test_permission_restored_on_scrubbed_name_when_unlink_fails(tmp_path, monkeypatch):
    """ER11-04: unlink fails after the name was scrubbed; mode returns on the current name."""
    f = tmp_path / "ro-secret"
    f.write_bytes(b"s" * 100)
    os.chmod(f, 0o400)

    def boom(p, **kw):
        raise OSError(errno.EIO, "injected")

    monkeypatch.setattr(os, "unlink", boom)
    with pytest.raises(OSError, match="renamed to"):
        Shredder().shred(str(f), dod_passes())
    (left,) = os.listdir(tmp_path)
    assert left != "ro-secret"
    assert stat.S_IMODE(os.lstat(tmp_path / left).st_mode) == 0o400


def test_file_swapped_after_lstat_is_not_written(tmp_path, monkeypatch):
    """ER14-01: a different inode under the name after the pin is refused BEFORE any write."""
    victim = tmp_path / "victim"
    victim.write_bytes(b"original")
    other = tmp_path / "other"
    other.write_bytes(b"swapped-in")
    kept = tmp_path / "kept"

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "premutate":     # after the pin: a different inode now has the name
                os.rename(victim, kept)  # keep the original inode alive and inspectable
                os.rename(other, victim)

    monkeypatch.setattr(os, "pwrite", lambda *a: pytest.fail("write attempted"))
    with pytest.raises(shredder.TargetChanged, match="replaced before the first write"):
        Racy().shred(str(victim), dod_passes())
    assert kept.read_bytes() == b"original"      # the approved inode was never written
    assert victim.read_bytes() == b"swapped-in"  # the swapped-in file is neither written nor removed


def test_same_inode_mount_id_change_is_refused_before_write(tmp_path, monkeypatch):
    """ER14-01: same dev/ino but the named entry now sits on another mount."""
    f = tmp_path / "f"
    f.write_bytes(b"original")
    real_mount_id = shredder.mount_id
    state = {"moved": False}

    class Racy(Shredder):
        def _hook(self, where, display):
            if where == "premutate":
                state["moved"] = True    # a mount appears over the entry's directory

    def fake_mount_id(fd, name=None):
        mid = real_mount_id(fd, name)
        return mid + 1 if state["moved"] and name is not None else mid

    monkeypatch.setattr(shredder, "mount_id", fake_mount_id)
    monkeypatch.setattr(os, "pwrite", lambda *a: pytest.fail("write attempted"))
    pin = shredder.Target(str(f))
    try:
        if pin.mnt is None:
            pytest.skip("mount id unavailable here")
        with pytest.raises(shredder.TargetChanged, match="different mount"):
            Racy().shred(str(f), dod_passes(), target=pin)
    finally:
        pin.close()
    assert f.read_bytes() == b"original"


def test_single_file_mutation_reuses_the_approved_pin(tmp_path, monkeypatch):
    """ER14-01: no second O_PATH pin is taken for the I/O reopen."""
    f = tmp_path / "f"
    f.write_bytes(b"x" * 100)
    pin = shredder.Target(str(f))
    pins = []
    real_pin = Shredder._pin
    monkeypatch.setattr(Shredder, "_pin", staticmethod(lambda *a: (pins.append(a), real_pin(*a))[1]))
    try:
        Shredder().shred(str(f), dod_passes(), target=pin)
    finally:
        pin.close()
    assert pins == [] and not f.exists()


def test_file_replaced_before_unlink_is_left_alone(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 10)
    sh = Shredder(scrub_names=False)
    st = os.lstat(f)
    os.rename(f, tmp_path / "old")  # keep the old inode alive so its number is not reused
    f.write_bytes(b"new owner")
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(OSError, match="replaced after shredding"):
            sh._remove_at(dfd, "f", st, {})
    finally:
        os.close(dfd)
    assert f.read_bytes() == b"new owner"


def test_failed_shred_restores_readonly_mode_and_keeps_file(tmp_path, monkeypatch):
    f = tmp_path / "ro"
    f.write_bytes(b"s" * 100)
    os.chmod(f, 0o400)
    sh = Shredder(verify=True)
    monkeypatch.setattr(Shredder, "_verify_pass",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        sh.shred(str(f), dod_passes())
    assert f.exists() and stat.S_IMODE(os.lstat(f).st_mode) == 0o400
    assert sh.records[0]["status"] == "failed"


def test_scrub_rename_failure_still_unlinks_current_name(tmp_path, monkeypatch):
    f = tmp_path / "name"
    f.write_bytes(b"x" * 10)
    real = shredder._rename_noreplace
    calls = []

    def flaky(d, a, b):
        calls.append(a)
        if len(calls) == 2:
            raise OSError(errno.EIO, "injected")
        return real(d, a, b)

    monkeypatch.setattr(shredder, "_rename_noreplace", flaky)
    sh = Shredder()
    sh.shred(str(f), dod_passes())
    assert os.listdir(tmp_path) == []  # no orphan under an intermediate random name
    assert sh.warnings == 1


def test_directory_walk_skips_other_filesystem(tmp_path, monkeypatch, capsys):
    d = tmp_path / "tree"
    (d / "sub").mkdir(parents=True)
    keep = d / "sub" / "kept"
    keep.write_bytes(b"data")
    root_dev = os.lstat(d).st_dev
    real_stat = os.stat

    def fake(p, *a, **k):
        st = real_stat(p, *a, **k)
        if str(p) == "sub":
            return os.stat_result((st.st_mode, st.st_ino, root_dev + 1, *tuple(st)[3:]))
        return st

    monkeypatch.setattr(os, "stat", fake)
    assert Shredder().shred_directory(str(d), dod_passes()) >= 1
    assert keep.read_bytes() == b"data"
    assert "different filesystem" in capsys.readouterr().err


def test_directory_walk_skips_parent_swapped_for_symlink(tmp_path, capsys):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"outside")
    d = tmp_path / "tree"
    d.mkdir()
    (d / "sub").symlink_to(outside)  # a symlink is only unlinked
    assert Shredder().shred_directory(str(d), dod_passes()) == 0
    assert (outside / "keep").read_bytes() == b"outside"


@pytest.mark.parametrize("fstype,code,blocking", [
    ("overlay", "layered", True), ("aufs", "layered", True),
    ("nfs4", "network", True), ("fuse.sshfs", "network", True), ("virtiofs", "network", True),
    ("tmpfs", "volatile", False), ("ramfs", "volatile", False),
])
def test_fs_codes_and_blocking(fstype, code, blocking):
    fs = detect.analyze_fs(fstype, "rw")
    assert code in {f.code for f in fs}
    assert bool(detect.blocking(fs)) is blocking


def test_mountinfo_octal_escapes():
    line = "40 25 0:30 / /mnt/my\\040disk\\011x\\134y rw - ext4 /dev/sdb1 rw\n"
    (m,) = detect.parse_mountinfo(line)
    assert m.mountpoint == "/mnt/my disk\tx\\y"


@pytest.mark.skipif(not hasattr(os, "O_DIRECT") or not hasattr(os, "O_NOFOLLOW"),
                    reason="needs O_DIRECT and O_NOFOLLOW")
def test_direct_reopen_drops_nofollow_only_on_procfs_link(tmp_path, monkeypatch):
    """ER11-06: O_NOFOLLOW on /proc/self/fd/N always gives ELOOP; keep it on the path open only."""
    f = tmp_path / "f"
    f.write_bytes(b"x" * 8192)
    seen = {}
    procs = []
    real_open = os.open

    def spy(p, flags, *a, **k):
        seen[os.fspath(p)] = flags
        if os.fspath(p).startswith("/proc/self/fd/"):
            procs.append(flags)
        return real_open(p, flags, *a, **k)

    monkeypatch.setattr(os, "open", spy)
    s = Shredder(io_mode="direct")
    rec = {}
    pin = os.open(str(f), os.O_PATH | os.O_NOFOLLOW)
    try:
        fd = s._open(pin, rec)
    except OSError:
        os.close(pin)
        pytest.skip("filesystem refused open")
    try:
        assert len(procs) == 2 and all(not fl & os.O_NOFOLLOW for fl in procs)
        assert procs[1] & os.O_DIRECT
        assert str(f) in seen and seen[str(f)] & os.O_PATH   # the name is only ever O_PATH-opened
    finally:
        if s._dfd is not None:
            os.close(s._dfd)
        os.close(fd)
        os.close(pin)


@pytest.mark.skipif(not hasattr(os, "O_DIRECT"), reason="needs O_DIRECT")
def test_direct_io_actually_selected_when_filesystem_supports_it(tmp_path):
    """ER11-06 positive case: on a filesystem that accepts O_DIRECT, direct I/O is used, not O_SYNC."""
    f = tmp_path / "f"
    f.write_bytes(b"x" * 8192)
    try:
        os.close(os.open(str(f), os.O_RDWR | os.O_DIRECT))
    except OSError:
        pytest.skip("tmp filesystem does not support O_DIRECT")
    s = Shredder(io_mode="direct")
    rec = {}
    pin = os.open(str(f), os.O_PATH | os.O_NOFOLLOW)
    fd = s._open(pin, rec)
    try:
        assert s._dfd is not None
        assert rec["io"].startswith("O_DIRECT")
    finally:
        os.close(s._dfd)
        os.close(fd)
        os.close(pin)
