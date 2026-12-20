"""Core overwrite engine.

Every filesystem operation below the user-named target is anchored to a
directory file descriptor (openat/fstatat/unlinkat/renameat style): no child is
ever resolved from a full pathname, so swapping an ancestor for a symlink or
another directory mid-run cannot redirect an operation outside the tree.
Residual races are listed in THREAT_MODEL.md and the README.
"""
import ctypes
import errno
import hashlib
import mmap
import os
import secrets
import stat
import struct
import sys
from dataclasses import dataclass

from erado.patterns import RANDOM, _tile

# 768 KiB. Must be a multiple of 3 so the 3-byte Gutmann patterns stay in
# phase from one block to the next (a power-of-two block would restart the
# pattern mid-cycle at every block boundary). Also a multiple of 4096, so
# full blocks are valid O_DIRECT transfers.
BLOCK = 3 * 2**18
ALIGN = 4096

# buffered: plain writes + fsync per pass
# sync:     O_SYNC (each write returns only when the device acknowledged it)
# direct:   O_DIRECT + O_SYNC where the filesystem allows it (bypasses the
#           page cache for aligned I/O; falls back to sync, and says so)
IO_MODES = ("buffered", "sync", "direct")

NAME_ROUNDS = 3

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

_STATX_MNT_ID = 0x1000
_AT_SYMLINK_NOFOLLOW = 0x100
_AT_NO_AUTOMOUNT = 0x800
_AT_EMPTY_PATH = 0x1000
_MNT_ID_OFFSET = 144  # stx_mnt_id in struct statx (kernel >= 5.8)


class ReadbackError(Exception):
    """Read-back did not match what was written."""


class StrictRefusal(Exception):
    """--strict: a warning-level condition was found; nothing was modified."""


class TargetChanged(OSError):
    """The pinned target is no longer what was approved; nothing was modified."""

    def __init__(self, msg):
        super().__init__(errno.ESTALE, msg)


# Backwards-compatible name.
VerifyError = ReadbackError

_RENAME_NOREPLACE = 1


class RenameUnavailable(OSError):
    """renameat2(RENAME_NOREPLACE) cannot be used here (libc, kernel or filesystem)."""


def _rename_noreplace(dir_fd, old, new):
    """renameat2(dir_fd, old, dir_fd, new, RENAME_NOREPLACE). Never replaces an
    existing `new` (EEXIST instead). Raises RenameUnavailable when the call is
    not supported: the caller must skip the rename, never fall back to one
    that can replace."""
    try:
        fn = ctypes.CDLL(None, use_errno=True).renameat2
    except (OSError, AttributeError):
        raise RenameUnavailable(errno.ENOSYS, "renameat2 is not available in libc") from None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    ctypes.set_errno(0)
    if fn(dir_fd, os.fsencode(old), dir_fd, os.fsencode(new), _RENAME_NOREPLACE) != 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP):
            raise RenameUnavailable(err, os.strerror(err))
        raise OSError(err, os.strerror(err), new)


def _require_proc():
    if not os.path.isdir("/proc/self/fd"):
        raise OSError(errno.ENOTSUP, "/proc is not available; erado reopens files only "
                                     "through /proc/self/fd and refuses without it")


def _statx_mnt_id(dir_fd, name):
    """Mount id via statx(2); None when the kernel/libc cannot say."""
    try:
        fn = ctypes.CDLL(None, use_errno=True).statx
    except (OSError, AttributeError):
        return None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    fn.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(256)
    if name is None:
        path, flags = b"", _AT_EMPTY_PATH
    else:
        path, flags = os.fsencode(name), _AT_SYMLINK_NOFOLLOW | _AT_NO_AUTOMOUNT
    if fn(dir_fd, path, flags, _STATX_MNT_ID, buf) != 0:
        err = ctypes.get_errno()
        if err in (errno.ENOSYS, errno.EPERM, errno.EINVAL):
            return None
        raise OSError(err, os.strerror(err))
    if not struct.unpack_from("I", buf, 0)[0] & _STATX_MNT_ID:
        return None
    return struct.unpack_from("Q", buf, _MNT_ID_OFFSET)[0]


def _fdinfo_mnt_id(fd):
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("mnt_id:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def mount_id(dir_fd, name=None):
    """Identity of the mount that holds an entry. Same device is NOT the same
    mount: a bind mount shares st_dev with its source. `name` None means the
    descriptor itself, otherwise the entry `name` under `dir_fd` (not followed).
    statx(STATX_MNT_ID) first, /proc/self/fdinfo as the fallback; if neither
    works the answer is an error, never a guess."""
    mid = _statx_mnt_id(dir_fd, name)
    if mid is not None:
        return mid
    if name is None:
        mid = _fdinfo_mnt_id(dir_fd)
    else:
        try:
            pfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except OSError:
            pfd = None
        if pfd is not None:
            try:
                mid = _fdinfo_mnt_id(pfd)
            finally:
                os.close(pfd)
    if mid is None:
        raise OSError(errno.ENOTSUP, "cannot determine the mount id; refusing "
                                     "(--cross-mounts skips the boundary check)")
    return mid


@dataclass(frozen=True)
class Scope:
    """Boundary of a recursive run: the root's device and mount id."""
    dev: int
    mnt: "int | None" = None


def crosses_boundary(scope, st_dev, mnt):
    """Pure comparison (unit-testable with fakes). True = refuse."""
    if scope is None:
        return None
    if st_dev != scope.dev:
        return "different filesystem"
    if scope.mnt is not None and mnt != scope.mnt:
        return "different mount (bind mounts count, even on the same device)"
    return None


def _open_parent(path):
    """(parent_fd, name) for the user-named `path`. Only this one step resolves
    a pathname (the user's own); everything below is fd-anchored."""
    stripped = path.rstrip(os.sep)
    if not stripped:
        raise OSError(errno.EINVAL, "refusing to shred the filesystem root")
    parent, name = os.path.split(stripped)
    if name in (".", ".."):
        raise OSError(errno.EINVAL, f"refusing '{path}': name the directory by its real name, not '.' or '..'")
    return os.open(parent or ".", DIR_FLAGS & ~os.O_NOFOLLOW), name


def _ident(st):
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


class Target:
    """The user-named target, resolved ONCE. Opened with O_PATH|O_NOFOLLOW
    (plus O_DIRECTORY for a directory) under its parent descriptor, after an
    lstat; identity (dev, ino, type) and mount id are recorded. Storage
    policy, preflight and mutation all work from this pin and call verify()
    before changing anything: if the name now leads anywhere else, erado
    refuses (TargetChanged). O_PATH never invokes a driver's open(), so even a
    FIFO or device swapped in is never opened by this step."""

    def __init__(self, path):
        self.path = path
        self.fd = None
        self.pfd, self.name = _open_parent(path)
        try:
            lst = os.stat(self.name, dir_fd=self.pfd, follow_symlinks=False)
            flags = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
            if stat.S_ISDIR(lst.st_mode):
                flags |= os.O_DIRECTORY
            self.fd = os.open(self.name, flags, dir_fd=self.pfd)
            self.st = os.fstat(self.fd)
            if _ident(self.st) != _ident(lst):
                raise TargetChanged(f"{path} changed while opening; refusing")
            self.ident = _ident(self.st)
            self.mnt = self._mount(self.fd)
            if stat.S_ISLNK(self.st.st_mode):
                # A symlink is removed, not followed: its storage is its directory's.
                self.storage_fd, self.storage_mnt = self.pfd, self._mount(self.pfd)
            else:
                self.storage_fd, self.storage_mnt = self.fd, self.mnt
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _mount(fd):
        try:
            return mount_id(fd)
        except OSError:
            return None   # unknown at pin time; the recursive scope check fails closed

    def verify(self):
        """Refuse unless the name still leads to the pinned object."""
        try:
            now = os.stat(self.name, dir_fd=self.pfd, follow_symlinks=False)
            fst = os.fstat(self.fd)
        except OSError as exc:
            raise TargetChanged(f"{self.path} vanished or changed since it was checked: "
                                f"{exc.strerror}; refusing") from exc
        if _ident(now) != self.ident or _ident(fst) != self.ident:
            raise TargetChanged(f"{self.path} was replaced after it was checked; refusing")
        if self.mnt is not None and self._mount(self.fd) != self.mnt:
            raise TargetChanged(f"{self.path} is on a different mount than when it was checked; refusing")

    def close(self):
        for attr in ("fd", "pfd"):
            fd = getattr(self, attr, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, None)


def _reopen_dir(target):
    """Directory descriptor for listing, taken from the pinned O_PATH fd (never
    by name) and checked to be the same directory."""
    _require_proc()
    rfd = os.open(f"/proc/self/fd/{target.fd}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if _ident(os.fstat(rfd)) != target.ident:
            raise TargetChanged(f"{target.path} changed while opening; refusing")
    except BaseException:
        os.close(rfd)
        raise
    return rfd


def _nlink_msg(path, n):
    return f"{path} has {n} hard links; all of them see the overwritten data"


@dataclass
class Plan:
    path: str
    size: int
    passes: int
    verify: bool
    is_symlink: bool = False

    @property
    def bytes_written(self) -> int:
        return 0 if self.is_symlink else self.size * self.passes

    @property
    def bytes_read(self) -> int:
        return self.bytes_written if self.verify else 0


class Shredder:
    """`verify` is the internal name of the read-back check (CLI: --readback)."""

    def __init__(self, verbose=False, verify=False, dry_run=False, progress=None,
                 scrub_names=True, io_mode="sync", strict=False, cross_mounts=False):
        if io_mode not in IO_MODES:
            raise ValueError(f"io_mode must be one of {IO_MODES}")
        self.verbose = verbose
        self.verify = verify
        self.dry_run = dry_run
        self.progress = progress
        self.scrub_names = scrub_names
        self.io_mode = io_mode
        self.strict = strict
        self.cross_mounts = cross_mounts
        self.records = []      # one dict per path processed (for --report)
        self.warnings = 0      # warnings raised by the engine itself
        self.strict_refusals = 0
        self.restore_failures = 0  # permission restores that failed (exit status + report)
        self._dfd = None       # O_DIRECT descriptor, when active
        self._abuf = None      # page-aligned buffer for O_DIRECT

    # ------------------------------------------------------------------
    def plan(self, path: str, passes: list) -> Plan:
        if os.path.islink(path):
            return Plan(path, 0, len(passes), self.verify, is_symlink=True)
        return Plan(path, os.stat(path).st_size, len(passes), self.verify)

    def _warn(self, msg):
        self.warnings += 1
        print(f"erado: warning: {msg}", file=sys.stderr)

    def _hook(self, where, display):
        """No-op seam between steps (tests swap entries here): "entry" (walk),
        "start" (target pinned, before the identity re-check), "premutate"
        (child pinned, before chmod/overwrite), "rename" (before a scrub rename)."""

    def _check_boundary(self, scope, st, display, dir_fd=None, name=None, fd=None):
        if scope is None:
            return
        mnt = None
        if scope.mnt is not None and st.st_dev == scope.dev:
            mnt = mount_id(fd, None) if fd is not None else mount_id(dir_fd, name)
        why = crosses_boundary(scope, st.st_dev, mnt)
        if why:
            raise OSError(errno.EXDEV, f"{display} is on a {why}; refusing")

    # ------------------------------------------------------------------
    def shred(self, path: str, passes: list, dev=None, mnt=None, target=None) -> None:
        """Shred one named entry. `dev`/`mnt`: if given, only an entry on this
        st_dev / mount id is written (checked on the stat and again on the
        opened descriptor). `target`: the Target the caller already approved
        (storage policy, preflight); the entry is refused unless it is still
        that object. Without one, the path is pinned here."""
        scope = Scope(dev, mnt) if dev is not None else None
        own = None
        rec = {"path": path, "status": "failed", "passes": len(passes),
               "readback_checked": False, "renamed": False}
        self.records.append(rec)
        try:
            if target is None:
                target = own = Target(path)
            self._hook("start", path)
            target.verify()
            self._shred(target.pfd, target.name, path, passes, rec, scope, expect=target.ident,
                        target=target)
        except BaseException as exc:
            rec["status"] = "failed"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if own is not None:
                own.close()

    def _shred_in(self, dir_fd, name, path, passes, scope):
        rec = {"path": path, "status": "failed", "passes": len(passes),
               "readback_checked": False, "renamed": False}
        self.records.append(rec)
        try:
            self._shred(dir_fd, name, path, passes, rec, scope)
        except BaseException as exc:
            rec["status"] = "failed"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            raise

    def _shred(self, dir_fd, name, path, passes, rec, scope, expect=None, target=None):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if expect is not None and _ident(st) != expect:
            raise TargetChanged(f"{path} was replaced after it was checked; refusing")
        # A symlink is removed, never followed: overwriting the target would
        # destroy data the user did not name.
        if stat.S_ISLNK(st.st_mode):
            rec.update(size=0, bytes_written=0)
            if self.dry_run:
                rec["status"] = "dry-run"
                print(f"[dry-run] would unlink symlink {path} (target untouched)")
                return
            self._remove_at(dir_fd, name, st, rec, display=path)
            rec["status"] = "symlink-removed"
            if self.verbose:
                print(f"  {path}: symlink removed (target untouched)")
            return

        # Only a regular file may be overwritten. Device nodes, FIFOs and
        # sockets are refused (writing to a block device would destroy the
        # whole device, not one file).
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file (mode {stat.filemode(st.st_mode)}); refusing")
        self._check_boundary(scope, st, path, dir_fd=dir_fd, name=name)
        size = st.st_size
        rec["size"] = size
        rec["sparse"] = (st.st_blocks * 512) < size

        if st.st_nlink > 1:
            msg = _nlink_msg(path, st.st_nlink)
            if self.strict:
                # Decided before any byte is written or name changed.
                self.strict_refusals += 1
                raise StrictRefusal(f"--strict: {msg}")
            self._warn(msg)
            rec["hard_links"] = st.st_nlink

        if self.dry_run:
            p = Plan(path, size, len(passes), self.verify)
            rec.update(status="dry-run", bytes_written=0)
            print(
                f"[dry-run] would shred {path}: {size} bytes x {p.passes} passes"
                f"{' + read-back check' if self.verify else ''} "
                f"= {p.bytes_written} bytes written, {p.bytes_read} read"
                f"{' (sparse: holes are skipped)' if rec['sparse'] else ''}"
            )
            return
        self._shred_regular(dir_fd, name, path, passes, rec, st, scope, target=target)

    # --- descriptor-bound helpers ---------------------------------------
    @staticmethod
    def _pin(dir_fd, name):
        """O_PATH|O_NOFOLLOW descriptor on the entry itself. No I/O open is ever
        done on a directory entry by name: O_PATH does not invoke the driver's
        open(), so a FIFO or device swapped in cannot block or have side
        effects. Identity, chmod and the later reopen all go through it."""
        _require_proc()
        return os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)

    @staticmethod
    def _fchmod(fd, mode):
        try:
            os.fchmod(fd, mode)
        except OSError as exc:
            if exc.errno != errno.EBADF:  # O_PATH descriptor: go through its procfs link
                raise
            os.chmod(f"/proc/self/fd/{fd}", mode)

    @staticmethod
    def _same(dir_fd, name, st, display):
        """The entry `name` under `dir_fd` must still be the inode `st`."""
        try:
            now = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise OSError(exc.errno, f"{display} vanished before removal: {exc.strerror}") from exc
        if ((now.st_dev, now.st_ino) != (st.st_dev, st.st_ino)
                or stat.S_IFMT(now.st_mode) != stat.S_IFMT(st.st_mode)):
            raise OSError(errno.ESTALE, f"{display} was replaced after shredding; left in place")

    @staticmethod
    def _verify_entry(dir_fd, name, ident, mnt, display):
        """Refuse unless the CURRENT named entry (fstatat, no follow) still has
        the pinned dev/ino/type and, when known, the pinned mount id (statx on
        the entry relative to dir_fd, not on a held descriptor)."""
        try:
            now = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as exc:
            raise TargetChanged(f"{display} vanished or changed before the first write: "
                                f"{exc.strerror}; refusing") from exc
        if _ident(now) != ident:
            raise TargetChanged(f"{display} was replaced before the first write; refusing")
        if mnt is not None:
            try:
                cur = mount_id(dir_fd, name)
            except OSError as exc:
                raise TargetChanged(f"{display}: cannot confirm its mount before the first "
                                    f"write: {exc.strerror}; refusing") from exc
            if cur != mnt:
                raise TargetChanged(f"{display} is on a different mount than when it was "
                                    "approved; refusing before any write")

    def _shred_regular(self, dir_fd, name, path, passes, rec, st, scope=None, target=None):
        """`target`: the policy-approved Target pin. Its descriptor is used for
        every I/O reopen (no second pin; the caller owns and closes it). Without
        one (directory walk) the entry is pinned here, once."""
        if self.progress:
            self.progress.start_file(path)
        ok = False
        pin = None
        own_pin = target is None
        want_mnt = target.mnt if target is not None else None
        restore_mode = None
        fd = None
        try:
            if target is not None:
                pin = target.fd
            else:
                pin = self._pin(dir_fd, name)
                want_mnt = Target._mount(pin)
            pst = os.fstat(pin)
            if not stat.S_ISREG(pst.st_mode) or (pst.st_dev, pst.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
            self._check_boundary(scope, pst, path, fd=pin)
            self._hook("premutate", path)
            self._verify_entry(dir_fd, name, _ident(st), want_mnt, path)
            # Re-read on the pinned inode right before chmod/overwrite: links
            # added since the preflight are seen here. (Preflight is a scan,
            # not a snapshot; this is the last look before the first change.)
            pst = os.fstat(pin)
            if _ident(pst) != _ident(st):
                raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
            if pst.st_nlink > 1:
                msg = _nlink_msg(path, pst.st_nlink)
                if self.strict:
                    self.strict_refusals += 1
                    raise StrictRefusal(f"--strict: {msg}")
                rec.setdefault("hard_links", pst.st_nlink)
            try:
                fd = self._open(pin, rec, path)
            except PermissionError:
                # Read-only file: widen the mode through the validated
                # descriptor (never by name) and put it back through the same
                # descriptor, whatever the file is called by then.
                restore_mode = stat.S_IMODE(pst.st_mode)
                self._fchmod(pin, restore_mode | stat.S_IWUSR)
                fd = self._open(pin, rec, path)
        except OSError as exc:
            print(f"erado: cannot open {path}: {exc}", file=sys.stderr)
            self._restore(pin, restore_mode, rec)
            if pin is not None and own_pin:
                os.close(pin)
            if self.progress:
                self.progress.finish_file(path, False)
            raise
        except BaseException:
            self._restore(pin, restore_mode, rec)
            if pin is not None and own_pin:
                os.close(pin)
            raise

        try:
            try:
                # Identity check on the descriptor we will actually write to: the
                # entry may have been swapped for another file after the stat.
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                    raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
                self._check_boundary(scope, fst, path, fd=fd)
                # Last look before the first byte is written (chmod/open happened
                # since the previous check): same name -> same inode, same mount.
                self._verify_entry(dir_fd, name, _ident(st), want_mnt, path)
                size = fst.st_size  # the size now, not the size at stat time
                rec["size"] = size
                if size == 0:
                    # Decided on the descriptor: an inode that gained data
                    # since the stat is never skipped.
                    if self.verbose:
                        print(f"  {path}: empty, skipping passes")
                    passes = []
                extents = self._extents(fd, size)
                data_bytes = sum(e - s for s, e in extents)
                rec["data_bytes"] = data_bytes
                rec["bytes_written"] = data_bytes * len(passes)
                for i, pat in enumerate(passes):
                    label = "random" if pat is RANDOM else pat.hex()
                    if self.verbose:
                        print(f"  {path}: pass {i + 1}/{len(passes)} [{label}]")
                    digest = self._write_pass(fd, size, pat, i + 1, len(passes), path)
                    if self.verify:
                        self._verify_pass(fd, size, digest, i + 1, len(passes), path)
                        rec["readback_checked"] = True
                        if self.verbose:
                            print(f"  {path}: pass {i + 1} read-back OK")
                os.ftruncate(fd, 0)
                os.fsync(fd)
                ok = True
            finally:
                os.close(fd)
                if self._dfd is not None:
                    os.close(self._dfd)
                    self._dfd = None
                self._abuf = None
                if self.progress:
                    self.progress.finish_file(path, ok)
            self._remove_at(dir_fd, name, st, rec, display=path)
            rec["status"] = "shredded"
            if self.verbose:
                print(f"  {path}: deleted")
        finally:
            # Always through the pinned descriptor: it names the inode, not a
            # path, so an interrupt after the scrub rename cannot leave a
            # read-only file writable under its random name. After a
            # successful unlink this also fixes any surviving hard links.
            self._restore(pin, restore_mode, rec)
            if own_pin:
                os.close(pin)

    def _restore(self, pin, mode, rec=None):
        """Attempted, not guaranteed. A failure is counted (exit status 1) and
        recorded in the report, not only printed."""
        if mode is None or pin is None:
            return
        try:
            self._fchmod(pin, mode)
        except OSError as exc:
            self.restore_failures += 1
            if rec is not None:
                rec["permissions_restored"] = False
                rec["restore_error"] = str(exc)
            print(f"erado: error: could not restore permissions "
                  f"(original mode {stat.S_IMODE(mode):04o}): {exc}", file=sys.stderr)

    # ------------------------------------------------------------------
    def _open(self, pin, rec, display=None):
        """Real I/O open of the file behind the O_PATH descriptor `pin`, only
        through /proc/self/fd/<pin>: the directory entry is never opened by
        name, so a FIFO or device substituted there is never touched. The
        result is fstat-checked against the pin (regular file, same dev+ino)."""
        path = display or f"fd {pin}"
        _require_proc()
        link = f"/proc/self/fd/{pin}"
        # No O_NOFOLLOW: on the procfs magic link it would always fail with ELOOP.
        flags = os.O_RDWR | os.O_CLOEXEC
        if self.io_mode in ("sync", "direct") and hasattr(os, "O_SYNC"):
            flags |= os.O_SYNC
            rec["io"] = "O_SYNC"
        else:
            rec["io"] = "buffered"
        pst = os.fstat(pin)

        def checked(d):
            b = os.fstat(d)
            if not stat.S_ISREG(b.st_mode) or (pst.st_dev, pst.st_ino) != (b.st_dev, b.st_ino):
                raise OSError(errno.ESTALE,
                              f"{path}: reopened descriptor is not the validated file; refusing")

        fd = os.open(link, flags)
        try:
            checked(fd)
        except BaseException:
            os.close(fd)
            raise
        self._dfd = None
        if self.io_mode == "direct":
            if hasattr(os, "O_DIRECT"):
                try:
                    dfd = os.open(link, flags | os.O_DIRECT)
                except OSError as exc:
                    rec["io"] = f"O_SYNC (O_DIRECT unavailable: {errno.errorcode.get(exc.errno, exc.errno)})"
                else:
                    try:
                        checked(dfd)
                        self._abuf = mmap.mmap(-1, BLOCK)  # page-aligned
                    except BaseException:
                        os.close(dfd)
                        os.close(fd)
                        raise
                    self._dfd = dfd
                    rec["io"] = "O_DIRECT+O_SYNC (aligned I/O)"
            else:
                rec["io"] = "O_SYNC (O_DIRECT unsupported on this platform)"
            if self._dfd is None:
                print(f"erado: note: {path}: {rec['io']}", file=sys.stderr)
        return fd

    def _extents(self, fd, size):
        """Allocated (start, end) byte ranges. Holes in sparse files are skipped:
        they hold no data, and writing them would only allocate space."""
        if not hasattr(os, "SEEK_DATA"):
            return [(0, size)]
        out, pos = [], 0
        try:
            while pos < size:
                try:
                    start = os.lseek(fd, pos, os.SEEK_DATA)
                except OSError as exc:
                    if exc.errno == errno.ENXIO:  # no more data
                        break
                    raise
                end = min(os.lseek(fd, start, os.SEEK_HOLE), size)
                if end <= start:
                    break
                out.append((start, end))
                pos = end
        except OSError:
            return [(0, size)]  # filesystem can't tell: treat everything as data
        return out

    def _pwrite(self, fd, buf, off):
        n = len(buf)
        done = 0
        if self._dfd is not None and off % ALIGN == 0 and n % ALIGN == 0:
            self._abuf[:n] = buf
            view = memoryview(self._abuf)[:n]
            while done < n:
                done += os.pwrite(self._dfd, view[done:], off + done)
                if done < n and (off + done) % ALIGN:
                    break  # short write broke alignment; finish buffered
            view.release()
        view = memoryview(buf)
        while done < n:  # os.pwrite may be short
            done += os.pwrite(fd, view[done:], off + done)

    def _pread(self, fd, n, off):
        if self._dfd is not None and off % ALIGN == 0 and n % ALIGN == 0:
            view = memoryview(self._abuf)[:n]
            got = os.preadv(self._dfd, [view], off)
            view.release()
            return bytes(self._abuf[:got])
        return os.pread(fd, n, off)

    def _write_pass(self, fd, size, pat, pass_no=1, n_passes=1, path=""):
        h = hashlib.blake2b(digest_size=16)
        extents = self._extents(fd, size)
        total = sum(e - s for s, e in extents)
        written = 0
        for start, end in extents:
            fixed = None
            if pat is not RANDOM:
                ph = start % len(pat)  # keep multi-byte patterns phase-aligned to file offset
                fixed = _tile(pat[ph:] + pat[:ph], BLOCK)
            off = start
            while off < end:
                n = min(BLOCK, end - off)
                buf = os.urandom(n) if pat is RANDOM else (fixed if n == BLOCK else fixed[:n])
                self._pwrite(fd, buf, off)
                h.update(buf)
                off += n
                written += n
                if self.progress:
                    self.progress.update(path, pass_no, n_passes, "write", written, total, n)
        os.fsync(fd)
        return h.digest()

    def _verify_pass(self, fd, size, expected, pass_no=1, n_passes=1, path=""):
        # Drop cached pages so the read-back hits the device, not RAM.
        # Best effort: some filesystems ignore the hint.
        if hasattr(os, "posix_fadvise"):
            try:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
        h = hashlib.blake2b(digest_size=16)
        extents = self._extents(fd, size)
        total = sum(e - s for s, e in extents)
        done = 0
        for start, end in extents:
            off = start
            while off < end:
                got = self._pread(fd, min(BLOCK, end - off), off)
                if not got:
                    raise ReadbackError(f"pass {pass_no}: short read at byte {off}")
                h.update(got)
                off += len(got)
                done += len(got)
                if self.progress:
                    self.progress.update(path, pass_no, n_passes, "verify", done, total, len(got))
        if h.digest() != expected:
            raise ReadbackError(f"pass {pass_no}: read-back mismatch ({path})")


    # ------------------------------------------------------------------
    def _fsync_dir(self, dir_fd):
        try:
            os.fsync(dir_fd)
        except OSError:
            pass

    def _remove_at(self, dir_fd, name, st, rec, rmdir=False, child_fd=None, display=None):
        """unlinkat/renameat-style removal of `name` under `dir_fd`. Before each
        mutating call the entry is re-checked with fstatat against `st`
        (dev, ino, type) and refused on mismatch. Names are scrubbed first so
        the original is not left in the directory entry (old names may persist
        in journals).

        Remaining race: there is no kernel call for "unlink if this inode", so
        an attacker with write access to the parent directory can still swap
        the entry in the instant between that re-check and the call. The
        swapped-in entry is then removed (never written); nothing is
        followed, since every call is relative to the directory descriptor."""
        display = display or name
        if rmdir and child_fd is not None and os.listdir(child_fd):
            # Do not rename a directory we are not going to remove.
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY))
        self._same(dir_fd, name, st, display)
        cur = name
        if self.scrub_names:
            cur = self._scrub_name(dir_fd, name, st, display, rec)
            rec["renamed"] = cur != name
        try:
            self._same(dir_fd, cur, st, display)
            (os.rmdir if rmdir else os.unlink)(cur, dir_fd=dir_fd)
        except OSError as exc:
            if cur != name:
                raise OSError(exc.errno, f"{exc.strerror} (renamed to {cur})") from exc
            raise
        self._fsync_dir(dir_fd)

    def _scrub_name(self, dir_fd, name, st, display, rec=None):
        """Rename to random names; returns the name the entry has now, even
        when a rename fails part-way (so the caller unlinks the right name).

        Every rename is renameat2(RENAME_NOREPLACE): the kernel refuses to
        replace an existing entry (EEXIST: try another random name). There is
        no check-then-rename window and no fallback to a plain rename; where
        renameat2 is unavailable the name is simply not scrubbed (warning)."""
        cur = name
        length = min(max(len(os.fsencode(name)), 8), 200)
        for _ in range(NAME_ROUNDS):
            for _attempt in range(50):
                new = secrets.token_hex(length)[:length]
                try:
                    self._hook("rename", display)
                    self._same(dir_fd, cur, st, display)
                    _rename_noreplace(dir_fd, cur, new)
                except FileExistsError:
                    continue
                except RenameUnavailable as exc:
                    self._scrub_failed(rec, f"{display}: file name not scrubbed: renameat2"
                                            f"(RENAME_NOREPLACE) unavailable ({exc.strerror})")
                    return cur
                except OSError as exc:
                    self._scrub_failed(rec, f"{display}: could not scrub file name: {exc}")
                    return cur
                break
            else:
                self._scrub_failed(rec, f"{display}: could not scrub file name: no free random name")
                return cur
            cur = new
            self._fsync_dir(dir_fd)
        return cur

    def _scrub_failed(self, rec, msg):
        if rec is not None:
            rec["name_scrub_failed"] = True
        self._warn(msg)

    # ------------------------------------------------------------------
    def _scope_for(self, rfd, rst):
        if self.cross_mounts:
            return None
        return Scope(rst.st_dev, mount_id(rfd))

    def preflight(self, target, recursive=False):
        """Read-only scan of the pinned `target` (a Target, or a path that is
        pinned here). Returns (warnings, errors): warning-level conditions that
        shredding would raise (currently multi-link files) and everything that
        kept the scan from being complete (unreadable or unscannable entries,
        mount boundaries, a changed target). --strict refuses on either list
        before any mutation.

        This is a scan, not a snapshot: nothing is locked, so the tree can
        change afterwards. The engine re-checks st_nlink on each pinned inode
        right before it chmods or overwrites it."""
        own = None
        warnings, errors = [], []
        if isinstance(target, str):
            target = own = Target(target)
        try:
            try:
                target.verify()
                if recursive:
                    if not stat.S_ISDIR(target.st.st_mode):
                        raise OSError(errno.ENOTDIR, f"{target.path} is not a directory")
                    rfd = _reopen_dir(target)
                    try:
                        scope = self._scope_for(rfd, target.st)
                        self._preflight_dir(rfd, target.path, scope, warnings, errors)
                    finally:
                        os.close(rfd)
                else:
                    st = os.fstat(target.fd)
                    if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                        warnings.append(_nlink_msg(target.path, st.st_nlink))
                # The target's own parent loses an entry (rename + unlink, or
                # rmdir of a recursive root): the same permission rules apply.
                self._check_dir_removal(target.pfd, target.st, target.path)
            except (OSError, RecursionError) as exc:
                errors.append(f"{target.path}: {exc}")
        finally:
            if own is not None:
                own.close()
        return warnings, errors

    @staticmethod
    def _check_dir_removal(dir_fd, entry_st, display):
        """Can the caller remove (and rename) an entry of this directory?
        Needs write+search on the directory with the effective IDs (a read-only
        mount fails the W_OK probe too), and in a sticky directory the caller
        must own the entry or the directory, or be root. Raises OSError
        (EACCES/EPERM). A scan of the permission bits only: it does not hold
        anything, and CAP_FOWNER/ACL oddities are not modelled beyond what
        faccessat reports."""
        if not os.access(".", os.W_OK | os.X_OK, dir_fd=dir_fd, effective_ids=True):
            raise OSError(errno.EACCES, f"cannot remove or rename {display}: "
                                        "its directory is not writable/searchable")
        dst = os.fstat(dir_fd)
        euid = os.geteuid()
        if dst.st_mode & stat.S_ISVTX and euid not in (0, dst.st_uid, entry_st.st_uid):
            raise OSError(errno.EPERM, f"cannot remove or rename {display}: sticky directory "
                                       "and it is owned by neither you nor the directory")

    def _preflight_dir(self, dfd, display, scope, warnings, errors):
        try:
            names = sorted(os.listdir(dfd))
        except OSError as exc:
            errors.append(f"{display}: cannot list: {exc}")
            return
        for name in names:
            child = os.path.join(display, name)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                self._check_dir_removal(dfd, st, child)
                if stat.S_ISDIR(st.st_mode):
                    self._check_boundary(scope, st, child, dir_fd=dfd, name=name)
                    # Read-only scan: the child is opened by name with
                    # O_DIRECTORY|O_NOFOLLOW and its identity re-checked. A
                    # swap here can only misdirect this scan. Preflight does
                    # NOT repeat mutation's post-open identity check against a
                    # per-entry pin; mutation does that itself (residual).
                    sub = os.open(name, DIR_FLAGS, dir_fd=dfd)
                    try:
                        self._preflight_dir(sub, child, scope, warnings, errors)
                    finally:
                        os.close(sub)
                elif stat.S_ISREG(st.st_mode):
                    self._preflight_file(dfd, name, st, child, scope)
                    if st.st_nlink > 1:
                        warnings.append(_nlink_msg(child, st.st_nlink))
            except (OSError, RecursionError) as exc:
                errors.append(f"{child}: {exc}")

    def _preflight_file(self, dfd, name, st, child, scope):
        """Everything mutation needs from a regular file, proven without
        writing: its mount id is inside the root's scope, it can be pinned
        (O_PATH) and reopened read-write through /proc. A read-only file is
        fine when we may chmod it (owner or root), as mutation does. Raises
        OSError on any failure (the caller records it as a scan error)."""
        self._check_boundary(scope, st, child, dir_fd=dfd, name=name)
        pin = self._pin(dfd, name)
        try:
            pst = os.fstat(pin)
            if not stat.S_ISREG(pst.st_mode) or _ident(pst) != _ident(st):
                raise OSError(errno.ESTALE, "changed while scanning")
            self._check_boundary(scope, pst, child, fd=pin)
            try:
                probe = os.open(f"/proc/self/fd/{pin}", os.O_RDWR | os.O_CLOEXEC)
            except PermissionError:
                if os.geteuid() not in (0, pst.st_uid):
                    raise
                return   # mutation widens the mode through the pin (we may chmod it)
            os.close(probe)
        finally:
            os.close(pin)

    def shred_directory(self, path: str, passes: list, target=None) -> int:
        """Shred everything under path. Returns the number of failures.

        fd-anchored walk (child directories are opened by name relative to
        the parent descriptor with O_DIRECTORY|O_NOFOLLOW, then fstat-checked
        against the entry's lstat; that is the one by-name open left, and it
        is safe: a directory entry cannot block, and a swap is caught by the
        identity check or by the per-file pin): the root is pinned once (O_PATH|O_NOFOLLOW|
        O_DIRECTORY; a symlink root is refused), listed through a descriptor
        reopened from that pin, each child directory is opened relative to its
        parent's descriptor with O_NOFOLLOW, and every stat, open, rename and
        unlink is relative to a directory descriptor. A directory swapped for
        a symlink or another tree mid-walk therefore cannot redirect anything:
        the walk keeps operating on the inode it opened.

        Mount boundaries are refused by mount id, so a bind mount on the same
        device is not crossed either (unless cross_mounts=True).
        """
        own = None
        rfd = None
        if target is None:
            target = own = Target(path)
        try:
            self._hook("start", path)
            if stat.S_ISLNK(target.st.st_mode):
                raise OSError(errno.ELOOP, f"{path} is a symlink; refusing to descend "
                                           "(name it without -r to remove only the link)")
            if not stat.S_ISDIR(target.st.st_mode):
                raise OSError(errno.ENOTDIR, f"{path} is not a directory")
            target.verify()
            rfd = _reopen_dir(target)
            scope = self._scope_for(rfd, target.st)
            failures = self._walk(rfd, path, passes, scope)
            if not self.dry_run:
                try:
                    self._remove_at(target.pfd, target.name, target.st, {}, rmdir=True,
                                    child_fd=rfd, display=path)
                    if self.verbose:
                        print(f"  {path}: removed")
                except OSError as exc:
                    failures += 1
                    print(f"erado: error: could not remove {path}: {exc}", file=sys.stderr)
            return failures
        finally:
            if rfd is not None:
                os.close(rfd)
            if own is not None:
                own.close()

    def _walk(self, dfd, display, passes, scope):
        failures = 0
        for name in sorted(os.listdir(dfd)):
            self._hook("entry", os.path.join(display, name))
            child = os.path.join(display, name)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except OSError as exc:
                failures += 1
                print(f"erado: error: {child}: {exc}", file=sys.stderr)
                continue
            if stat.S_ISDIR(st.st_mode):
                failures += self._walk_subdir(dfd, name, st, child, passes, scope)
                continue
            try:
                self._shred_in(dfd, name, child, passes, scope)
            except Exception as exc:
                failures += 1
                print(f"erado: error: {child}: {exc}", file=sys.stderr)
        return failures

    def _walk_subdir(self, dfd, name, st, child, passes, scope):
        try:
            self._check_boundary(scope, st, child, dir_fd=dfd, name=name)
            sub = os.open(name, DIR_FLAGS, dir_fd=dfd)
        except OSError as exc:
            print(f"erado: error: skipping {child}: {exc}; not scanned", file=sys.stderr)
            return 1
        try:
            fst = os.fstat(sub)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                print(f"erado: error: skipping {child}: changed while opening", file=sys.stderr)
                return 1
            try:
                self._check_boundary(scope, fst, child, fd=sub)
            except OSError as exc:
                print(f"erado: error: skipping {child}: {exc}; not scanned", file=sys.stderr)
                return 1
            failures = self._walk(sub, child, passes, scope)
            if self.dry_run:
                return failures
            try:
                self._remove_at(dfd, name, fst, {}, rmdir=True, child_fd=sub, display=child)
                if self.verbose:
                    print(f"  {child}: removed")
            except OSError as exc:
                failures += 1
                print(f"erado: error: could not remove {child}: {exc}", file=sys.stderr)
            return failures
        finally:
            os.close(sub)
