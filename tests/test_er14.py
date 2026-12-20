"""PR #14 review round: fd-anchored walk, mount identity, descriptor-bound
mutation, --strict before mutation. Everything runs inside pytest tmp dirs."""
import errno
import os
import shutil
import stat
import subprocess
import sys

import pytest

from erado import cli, shredder
from erado.patterns import dod_passes
from erado.shredder import Scope, Shredder, StrictRefusal, crosses_boundary


@pytest.fixture
def hdd_storage(monkeypatch):
    monkeypatch.setattr(cli, "analyze_path", lambda path: [])


# ---------------------------------------------------------------- ER14-01
def _tree_with_dirlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"outside data")
    link = tmp_path / "link"
    link.symlink_to(outside, target_is_directory=True)
    return outside, link


@pytest.mark.parametrize("extra", [[], ["-r"]])
def test_cli_trailing_slash_symlink_is_refused(tmp_path, hdd_storage, capsys, extra):
    outside, link = _tree_with_dirlink(tmp_path)
    rc = cli.main(["-q", *extra, str(link) + "/"])
    assert rc == cli.EXIT_FAIL
    assert "symlink" in capsys.readouterr().err
    assert (outside / "keep").read_bytes() == b"outside data"
    assert link.is_symlink()  # not even the link was touched


def test_engine_refuses_symlink_root_with_or_without_slash(tmp_path):
    outside, link = _tree_with_dirlink(tmp_path)
    for spelling in (str(link), str(link) + "/", str(link) + "//"):
        with pytest.raises(OSError) as ei:
            Shredder().shred_directory(spelling, dod_passes())
        assert ei.value.errno == errno.ELOOP
    assert (outside / "keep").read_bytes() == b"outside data"


def test_cli_trailing_slash_on_file_is_refused(tmp_path, hdd_storage):
    f = tmp_path / "f"
    f.write_bytes(b"x")
    assert cli.main(["-q", str(f) + "/"]) == cli.EXIT_FAIL
    assert f.exists()


def test_ancestor_swapped_for_symlink_mid_walk_stays_inside(tmp_path, capsys):
    """After the walk opened tree/a, tree/a is renamed away and replaced by a
    symlink to `outside`. Nothing outside may be touched or removed."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_bytes(b"outside data")
    tree = tmp_path / "tree"
    (tree / "a").mkdir(parents=True)
    (tree / "a" / "victim").write_bytes(b"inside data")
    moved = tmp_path / "moved"
    swapped = []

    class Racy(Shredder):
        def _hook(self, where, display):
            if display.endswith(os.path.join("a", "victim")) and not swapped:
                swapped.append(True)
                os.rename(tree / "a", moved)
                os.symlink(outside, tree / "a")

    sh = Racy()
    failures = sh.shred_directory(str(tree), dod_passes())
    assert swapped
    assert (outside / "keep").read_bytes() == b"outside data"
    assert os.listdir(outside) == ["keep"]
    assert not (moved / "victim").exists()      # the walk kept working on the inode it had open
    assert failures >= 1                         # but refused to remove the swapped-in name
    assert (tree / "a").is_symlink()             # the attacker's link was not followed or removed
    capsys.readouterr()


def test_walk_never_resolves_a_child_by_full_path(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "sub" / "f").write_bytes(b"x" * 10)
    (tree / "g").write_bytes(b"y")
    (tree / "l").symlink_to(tmp_path)
    calls = []
    for fn in ("stat", "open", "unlink", "rmdir", "rename"):
        real = getattr(os, fn)

        def spy(*a, _real=real, _fn=fn, **k):
            calls.append((_fn, os.fspath(a[0]), k.get("dir_fd", k.get("src_dir_fd"))))
            return _real(*a, **k)

        monkeypatch.setattr(os, fn, spy)
    assert Shredder().shred_directory(str(tree), dod_passes()) == 0
    full = [c for c in calls if os.sep in c[1] and not c[1].startswith("/proc/self/fd/")]
    assert all(c[2] is None for c in full)
    assert len(full) == 1 and full[0][1] == str(tmp_path)   # only the user-named root's parent
    assert all("/" not in c[1] for c in calls if c[2] is not None)


# ---------------------------------------------------------------- ER14-02
@pytest.mark.parametrize("scope,dev,mnt,why", [
    (None, 1, 1, None),
    (Scope(7, 3), 7, 3, None),
    (Scope(7, 3), 8, 3, "different filesystem"),
    (Scope(7, 3), 7, 4, "different mount"),       # bind mount: same device, other mount id
    (Scope(7, None), 7, 4, None),                  # no mount id known (explicit dev-only scope)
])
def test_crosses_boundary_logic(scope, dev, mnt, why):
    got = crosses_boundary(scope, dev, mnt)
    assert (got is None) if why is None else (why in got)


def test_same_device_other_mount_id_is_not_scanned(tmp_path, monkeypatch, capsys):
    """Fake mount ids: tree/mnt has the same st_dev but another mount id."""
    tree = tmp_path / "tree"
    (tree / "mnt").mkdir(parents=True)
    (tree / "mnt" / "bound.txt").write_bytes(b"other mount")
    (tree / "own.txt").write_bytes(b"mine")
    mnt_ino = os.lstat(tree / "mnt").st_ino
    real = shredder.mount_id

    def fake(fd, name=None):
        if name == "mnt" or (name is None and os.fstat(fd).st_ino == mnt_ino):
            return real(fd, name) + 1000
        return real(fd, name)

    monkeypatch.setattr(shredder, "mount_id", fake)
    assert Shredder().shred_directory(str(tree), dod_passes()) >= 1
    assert (tree / "mnt" / "bound.txt").read_bytes() == b"other mount"
    assert not (tree / "own.txt").exists()
    assert "different mount" in capsys.readouterr().err

    # explicit opt-in crosses it
    assert Shredder(cross_mounts=True).shred_directory(str(tree), dod_passes()) == 0
    assert not tree.exists()


def test_file_on_other_mount_is_not_opened(tmp_path, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    f = tree / "bind-mounted-file"
    f.write_bytes(b"other mount")
    real, real_open = shredder.mount_id, os.open
    monkeypatch.setattr(shredder, "mount_id",
                        lambda fd, name=None: real(fd, name) + (1 if name == f.name or name is None and
                                                                 os.fstat(fd).st_ino == os.lstat(f).st_ino else 0))

    def guard(p, *a, **k):
        if os.fspath(p) == f.name:
            pytest.fail("file on another mount was opened")
        return real_open(p, *a, **k)

    monkeypatch.setattr(os, "open", guard)
    assert Shredder().shred_directory(str(tree), dod_passes()) >= 1
    assert f.read_bytes() == b"other mount"


def test_mount_id_statx_and_fdinfo_agree(tmp_path):
    (tmp_path / "f").write_bytes(b"x")
    dfd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        a = shredder._statx_mnt_id(dfd, None)
        b = shredder._fdinfo_mnt_id(dfd)
        if a is None or b is None:
            pytest.skip("kernel lacks STATX_MNT_ID or procfs fdinfo")
        assert a == b == shredder.mount_id(dfd) == shredder.mount_id(dfd, "f")
    finally:
        os.close(dfd)


def test_mount_id_unknown_fails_closed(monkeypatch):
    monkeypatch.setattr(shredder, "_statx_mnt_id", lambda *a: None)
    monkeypatch.setattr(shredder, "_fdinfo_mnt_id", lambda *a: None)
    with pytest.raises(OSError) as ei:
        shredder.mount_id(0)
    assert ei.value.errno == errno.ENOTSUP


@pytest.mark.skipif(shutil.which("unshare") is None, reason="needs unshare(1)")
def test_real_bind_mount_same_device_is_not_crossed(tmp_path):
    """Privileged: a real same-device bind mount inside the tree. Skipped when
    mount namespaces are not available to this user."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "bound.txt").write_bytes(b"other mount")
    tree = tmp_path / "tree"
    (tree / "mnt").mkdir(parents=True)
    (tree / "own.txt").write_bytes(b"mine")
    prefix = ["unshare", "--mount"] if os.geteuid() == 0 else ["unshare", "--user", "--map-root-user", "--mount"]
    script = (f"mount --bind {src} {tree / 'mnt'} && "
              f"{sys.executable} -c \"from erado.shredder import Shredder; from erado.patterns import dod_passes; "
              f"import sys; sys.exit(min(Shredder().shred_directory('{tree}', dod_passes()), 99))\"")
    probe = subprocess.run([*prefix, "sh", "-c", "mount --bind /tmp /tmp 2>/dev/null; true"],
                           capture_output=True)
    if probe.returncode != 0:
        pytest.skip("cannot create a mount namespace here")
    r = subprocess.run([*prefix, "sh", "-c", script], capture_output=True, text=True)
    if "Operation not permitted" in r.stderr or "permission denied" in r.stderr.lower():
        pytest.skip("mount(2) not permitted here")
    assert r.returncode >= 1, r.stderr          # the boundary was reported as a failure
    assert (src / "bound.txt").read_bytes() == b"other mount"


# ---------------------------------------------------------------- ER14-03 / 05
def _decoy(tmp_path):
    d = tmp_path / "decoy"
    d.write_bytes(b"decoy data")
    os.chmod(d, 0o644)
    return d


def test_chmod_goes_through_descriptor_never_a_path(tmp_path, monkeypatch):
    f = tmp_path / "ro"
    f.write_bytes(b"s" * 50)
    os.chmod(f, 0o400)
    real_chmod, real_fchmod, modes = os.chmod, os.fchmod, []

    def chmod(p, *a, **k):
        if not os.fspath(p).startswith("/proc/self/fd/"):
            pytest.fail(f"chmod by path: {p}")
        return real_chmod(p, *a, **k)

    monkeypatch.setattr(os, "chmod", chmod)
    monkeypatch.setattr(os, "fchmod", lambda fd, m: (modes.append(m), real_fchmod(fd, m))[1])
    Shredder().shred(str(f), dod_passes())
    assert modes[0] & stat.S_IWUSR and modes[-1] == 0o400   # widened, then restored
    assert os.listdir(tmp_path) == []


def test_path_swapped_before_chmod_leaves_decoy_alone(tmp_path):
    victim = tmp_path / "victim"
    victim.write_bytes(b"v" * 50)
    os.chmod(victim, 0o400)
    decoy = _decoy(tmp_path)
    moved = tmp_path / "moved"
    real_open = Shredder._open
    n = []

    def swap_first(self, name, rec, dir_fd=None, display=None):
        if not n:  # the first open is the one that fails with EACCES and leads to the chmod
            n.append(1)
            os.rename(tmp_path / "victim", moved)
            os.rename(decoy, tmp_path / "victim")
            os.chmod(tmp_path / "victim", 0o400)  # decoy is now read-only too
        return real_open(self, name, rec, dir_fd, display)

    Shredder._open, saved = swap_first, Shredder._open
    try:
        with pytest.raises(OSError):
            Shredder().shred(str(victim), dod_passes())
    finally:
        Shredder._open = saved
    assert (tmp_path / "victim").read_bytes() == b"decoy data"
    assert stat.S_IMODE(os.lstat(tmp_path / "victim").st_mode) == 0o400  # never chmod'ed via the name
    assert moved.read_bytes() == b"v" * 50  # the real file was never written


def test_path_swapped_before_rename_is_refused(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 20)
    decoy = _decoy(tmp_path)
    moved = tmp_path / "moved"
    n = []

    class Racy(Shredder):
        def _exists_at(self, dir_fd, name):   # runs between the identity check and the rename
            if not n:
                n.append(1)
                os.rename(f, moved)
                os.rename(decoy, f)
            return super()._exists_at(dir_fd, name)

    with pytest.raises(OSError) as ei:
        Racy().shred(str(f), dod_passes())
    assert ei.value.errno == errno.ESTALE
    assert f.read_bytes() == b"decoy data"            # decoy neither renamed nor unlinked
    assert sorted(os.listdir(tmp_path)) == ["f", "moved"]


def test_path_swapped_before_unlink_is_refused(tmp_path):
    f = tmp_path / "f"
    f.write_bytes(b"x" * 20)
    decoy = _decoy(tmp_path)
    calls = []

    class Racy(Shredder):
        @staticmethod
        def _same(dir_fd, name, st, display):
            calls.append(name)
            if len(calls) == 2:   # second check = the one right before unlink (scrub_names=False)
                os.rename(f, tmp_path / "moved")
                os.rename(decoy, f)
            return Shredder._same(dir_fd, name, st, display)

    with pytest.raises(OSError) as ei:
        Racy(scrub_names=False).shred(str(f), dod_passes())
    assert ei.value.errno == errno.ESTALE
    assert f.read_bytes() == b"decoy data"


def test_unlink_and_rename_are_dir_fd_relative(tmp_path, monkeypatch):
    f = tmp_path / "name"
    f.write_bytes(b"x")
    seen = []
    ru, rr = os.unlink, os.rename
    monkeypatch.setattr(os, "unlink", lambda p, **k: (seen.append(("unlink", p, k)), ru(p, **k))[1])
    monkeypatch.setattr(os, "rename", lambda a, b, **k: (seen.append(("rename", a, k)), rr(a, b, **k))[1])
    Shredder().shred(str(f), dod_passes())
    assert len(seen) == 4
    assert all(isinstance(k.get("dir_fd", k.get("src_dir_fd")), int) and os.sep not in p for _, p, k in seen)


def test_interrupt_after_scrub_rename_restores_mode_on_random_name(tmp_path, monkeypatch):
    """ER14-05: KeyboardInterrupt lands after the rename; the read-only file
    must not stay writable under its random name."""
    f = tmp_path / "ro-secret"
    f.write_bytes(b"s" * 100)
    os.chmod(f, 0o400)

    def interrupt(p, **k):
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "unlink", interrupt)
    with pytest.raises(KeyboardInterrupt):
        Shredder().shred(str(f), dod_passes())
    (left,) = os.listdir(tmp_path)
    assert left != "ro-secret"
    assert stat.S_IMODE(os.lstat(tmp_path / left).st_mode) == 0o400


def test_hardlinked_survivor_regains_mode_after_unlink(tmp_path):
    a = tmp_path / "a"
    a.write_bytes(b"s" * 10)
    b = tmp_path / "b"
    os.link(a, b)
    os.chmod(a, 0o400)
    Shredder().shred(str(a), dod_passes())
    assert not a.exists() and stat.S_IMODE(os.lstat(b).st_mode) == 0o400


# ---------------------------------------------------------------- ER14-04
def test_strict_hardlink_refused_before_any_mutation(tmp_path, hdd_storage, capsys):
    a = tmp_path / "a"
    a.write_bytes(b"precious")
    b = tmp_path / "b"
    os.link(a, b)
    rc = cli.main(["-q", "--strict", str(a)])
    assert rc == cli.EXIT_REFUSED
    assert a.read_bytes() == b"precious" and b.read_bytes() == b"precious"
    assert sorted(os.listdir(tmp_path)) == ["a", "b"]   # not even renamed
    assert "hard links" in capsys.readouterr().err


def test_strict_recursive_shreds_nothing_when_any_file_has_a_warning(tmp_path, hdd_storage):
    d = tmp_path / "d"
    (d / "sub").mkdir(parents=True)
    (d / "plain").write_bytes(b"plain")
    (d / "sub" / "x").write_bytes(b"linked")
    os.link(d / "sub" / "x", tmp_path / "elsewhere")
    assert cli.main(["-q", "--strict", "-r", str(d)]) == cli.EXIT_REFUSED
    assert (d / "plain").read_bytes() == b"plain"
    assert (d / "sub" / "x").read_bytes() == b"linked"


def test_strict_engine_backstop_refuses_without_touching(tmp_path):
    a = tmp_path / "a"
    a.write_bytes(b"precious")
    os.link(a, tmp_path / "b")
    sh = Shredder(strict=True)
    with pytest.raises(StrictRefusal):
        sh.shred(str(a), dod_passes())
    assert a.read_bytes() == b"precious" and sh.strict_refusals == 1


def test_non_strict_hardlink_still_shreds_with_warning(tmp_path, hdd_storage, capsys):
    a = tmp_path / "a"
    a.write_bytes(b"x" * 10)
    os.link(a, tmp_path / "b")
    assert cli.main([str(tmp_path / "a")]) == 0   # without --strict: warn and proceed
    assert "hard links" in capsys.readouterr().err
    assert not (tmp_path / "a").exists() and (tmp_path / "b").exists()
