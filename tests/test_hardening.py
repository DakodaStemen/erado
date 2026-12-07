"""Safety checks added in the 2026-12 sweep. Temp files only, never devices."""
import errno
import os
import stat

import pytest

from guttman import detect
from guttman.patterns import dod_passes
from guttman.shredder import Shredder


def test_fifo_is_refused_not_opened(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(OSError) as ei:
        Shredder().shred(str(fifo), dod_passes())
    assert ei.value.errno == errno.EINVAL and "not a regular file" in str(ei.value)
    assert stat.S_ISFIFO(os.lstat(fifo).st_mode)  # still there


def test_dev_null_is_refused():
    with pytest.raises(OSError, match="not a regular file"):
        Shredder().shred("/dev/null", dod_passes())
    assert os.path.exists("/dev/null")


def test_file_swapped_after_lstat_is_not_written(tmp_path, monkeypatch):
    victim = tmp_path / "victim"
    victim.write_bytes(b"precious")
    other = tmp_path / "other"
    other.write_bytes(b"precious")
    real_open = Shredder._open

    def swap_then_open(self, path, rec):
        os.unlink(path)
        os.rename(other, path)  # a different inode now has the name
        return real_open(self, path, rec)

    monkeypatch.setattr(Shredder, "_open", swap_then_open)
    with pytest.raises(OSError, match="changed while opening"):
        Shredder().shred(str(victim), dod_passes())
    assert victim.read_bytes() == b"precious"


def test_file_replaced_before_unlink_is_left_alone(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 10)
    sh = Shredder(scrub_names=False)
    st = os.lstat(f)
    os.rename(f, tmp_path / "old")  # keep the old inode alive so its number is not reused
    f.write_bytes(b"new owner")
    with pytest.raises(OSError, match="replaced after shredding"):
        sh._remove_checked(str(f), {}, st)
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
    real = os.rename
    calls = []

    def flaky(a, b):
        calls.append(a)
        if len(calls) == 2:
            raise OSError(errno.EIO, "injected")
        return real(a, b)

    monkeypatch.setattr(os, "rename", flaky)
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
    real_lstat = os.lstat

    def fake(p, *a, **k):
        st = real_lstat(p, *a, **k)
        if str(p).endswith("sub"):
            return os.stat_result((st.st_mode, st.st_ino, root_dev + 1, *tuple(st)[3:]))
        return st

    monkeypatch.setattr(os, "lstat", fake)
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
