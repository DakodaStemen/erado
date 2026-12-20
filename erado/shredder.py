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


# Backwards-compatible name.
VerifyError = ReadbackError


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
        """No-op seam between walk steps (tests swap directories here)."""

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
    def shred(self, path: str, passes: list, dev=None, mnt=None) -> None:
        """Shred one named entry. `dev`/`mnt`: if given, only an entry on this
        st_dev / mount id is written (checked on the stat and again on the
        opened descriptor)."""
        scope = Scope(dev, mnt) if dev is not None else None
        pfd = None
        rec = {"path": path, "status": "failed", "passes": len(passes),
               "readback_checked": False, "renamed": False}
        self.records.append(rec)
        try:
            pfd, name = _open_parent(path)
            self._shred(pfd, name, path, passes, rec, scope)
        except BaseException as exc:
            rec["status"] = "failed"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if pfd is not None:
                os.close(pfd)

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

    def _shred(self, dir_fd, name, path, passes, rec, scope):
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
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
        self._shred_regular(dir_fd, name, path, passes, rec, st, scope)

    # --- descriptor-bound helpers ---------------------------------------
    @staticmethod
    def _pin(dir_fd, name):
        """A descriptor on the entry itself, used for fchmod and identity.
        O_PATH fallback when the file is not readable by us."""
        base = os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            return os.open(name, os.O_RDONLY | os.O_NONBLOCK | base, dir_fd=dir_fd)
        except PermissionError:
            return os.open(name, os.O_PATH | base, dir_fd=dir_fd)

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

    def _shred_regular(self, dir_fd, name, path, passes, rec, st, scope=None):
        if self.progress:
            self.progress.start_file(path)
        ok = False
        pin = None
        restore_mode = None
        fd = None
        try:
            pin = self._pin(dir_fd, name)
            pst = os.fstat(pin)
            if not stat.S_ISREG(pst.st_mode) or (pst.st_dev, pst.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
            self._check_boundary(scope, pst, path, fd=pin)
            try:
                fd = self._open(name, rec, dir_fd, path)
            except PermissionError:
                # Read-only file: widen the mode through the validated
                # descriptor (never by name) and put it back through the same
                # descriptor, whatever the file is called by then.
                restore_mode = stat.S_IMODE(pst.st_mode)
                self._fchmod(pin, restore_mode | stat.S_IWUSR)
                fd = self._open(name, rec, dir_fd, path)
        except OSError as exc:
            print(f"erado: cannot open {path}: {exc}", file=sys.stderr)
            self._restore(pin, restore_mode)
            if pin is not None:
                os.close(pin)
            if self.progress:
                self.progress.finish_file(path, False)
            raise
        except BaseException:
            self._restore(pin, restore_mode)
            if pin is not None:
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
            self._restore(pin, restore_mode)
            os.close(pin)

    def _restore(self, pin, mode):
        if mode is None or pin is None:
            return
        try:
            self._fchmod(pin, mode)
        except OSError as exc:
            print(f"erado: warning: could not restore permissions: {exc}", file=sys.stderr)

    # ------------------------------------------------------------------
    def _open(self, name, rec, dir_fd=None, display=None):
        path = display or name
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        if self.io_mode in ("sync", "direct") and hasattr(os, "O_SYNC"):
            flags |= os.O_SYNC
            rec["io"] = "O_SYNC"
        else:
            rec["io"] = "buffered"
        fd = os.open(name, flags, dir_fd=dir_fd) if dir_fd is not None else os.open(name, flags)
        self._dfd = None
        if self.io_mode == "direct":
            if hasattr(os, "O_DIRECT"):
                # Never reopen by pathname: the name may point elsewhere now.
                # /proc/self/fd/N reopens the inode `fd` refers to, and the
                # result is checked against `fd` (same dev+ino, regular file).
                try:
                    # O_NOFOLLOW stays on the name open above; on the procfs
                    # magic link it would always fail with ELOOP.
                    reopen = (flags & ~getattr(os, "O_NOFOLLOW", 0)) | os.O_DIRECT
                    dfd = os.open(f"/proc/self/fd/{fd}", reopen)
                except OSError as exc:
                    rec["io"] = f"O_SYNC (O_DIRECT unavailable: {errno.errorcode.get(exc.errno, exc.errno)})"
                else:
                    try:
                        a, b = os.fstat(fd), os.fstat(dfd)
                        if not stat.S_ISREG(b.st_mode) or (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
                            raise OSError(errno.ESTALE,
                                          f"{path}: O_DIRECT descriptor is not the validated file; refusing")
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
            cur = self._scrub_name(dir_fd, name, st, display)
            rec["renamed"] = cur != name
        try:
            self._same(dir_fd, cur, st, display)
            (os.rmdir if rmdir else os.unlink)(cur, dir_fd=dir_fd)
        except OSError as exc:
            if cur != name:
                raise OSError(exc.errno, f"{exc.strerror} (renamed to {cur})") from exc
            raise
        self._fsync_dir(dir_fd)

    def _exists_at(self, dir_fd, name):
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def _scrub_name(self, dir_fd, name, st, display):
        """Rename to random names; returns the name the entry has now, even
        when a rename fails part-way (so the caller unlinks the right name)."""
        cur = name
        length = min(max(len(os.fsencode(name)), 8), 200)
        for _ in range(NAME_ROUNDS):
            for _attempt in range(50):
                new = secrets.token_hex(length)[:length]
                if not self._exists_at(dir_fd, new):
                    break
            else:
                break
            try:
                self._same(dir_fd, cur, st, display)
                os.rename(cur, new, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except OSError as exc:
                self._warn(f"{display}: could not scrub file name: {exc}")
                break
            cur = new
            self._fsync_dir(dir_fd)
        return cur

    # ------------------------------------------------------------------
    def _open_root(self, path):
        """(parent_fd, name, root_fd, root_stat) for a directory target. A
        symlink is refused, however it is spelled (trailing slash included)."""
        pfd, name = _open_parent(path)
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, f"{path} is a symlink; refusing to descend "
                                           "(name it without -r to remove only the link)")
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, f"{path} is not a directory")
            rfd = os.open(name, DIR_FLAGS, dir_fd=pfd)
            fst = os.fstat(rfd)
            if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                os.close(rfd)
                raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
        except BaseException:
            os.close(pfd)
            raise
        return pfd, name, rfd, fst

    def _scope_for(self, rfd, rst):
        if self.cross_mounts:
            return None
        return Scope(rst.st_dev, mount_id(rfd))

    def preflight(self, path, recursive=False):
        """Read-only: warning-level conditions that shredding `path` would
        raise (currently multi-link files), found before anything is changed.
        Used by --strict so nothing is mutated for a target with a warning."""
        out = []
        if recursive:
            try:
                pfd, name, rfd, rst = self._open_root(path)
            except OSError:
                return out  # not a walkable directory; the real run reports it
            try:
                self._preflight_dir(rfd, path, self._scope_for(rfd, rst), out)
            finally:
                os.close(rfd)
                os.close(pfd)
            return out
        pfd, name = _open_parent(path)
        try:
            try:
                st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
            except OSError:
                return out
            if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                out.append(_nlink_msg(path, st.st_nlink))
        finally:
            os.close(pfd)
        return out

    def _preflight_dir(self, dfd, display, scope, out):
        for name in sorted(os.listdir(dfd)):
            child = os.path.join(display, name)
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    self._check_boundary(scope, st, child, dir_fd=dfd, name=name)
                    sub = os.open(name, DIR_FLAGS, dir_fd=dfd)
                    try:
                        self._preflight_dir(sub, child, scope, out)
                    finally:
                        os.close(sub)
                elif stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    out.append(_nlink_msg(child, st.st_nlink))
            except (OSError, RecursionError):
                continue  # the real run counts it as a failure

    def shred_directory(self, path: str, passes: list) -> int:
        """Shred everything under path. Returns the number of failures.

        fd-anchored walk: the root is opened O_DIRECTORY|O_NOFOLLOW (a
        symlink root is refused), each child directory is opened relative to
        its parent's descriptor with O_NOFOLLOW, and every stat, open, rename
        and unlink is relative to a directory descriptor. A directory swapped
        for a symlink or another tree mid-walk therefore cannot redirect
        anything: the walk keeps operating on the inode it opened.

        Mount boundaries are refused by mount id, so a bind mount on the same
        device is not crossed either (unless cross_mounts=True).
        """
        pfd, name, rfd, rst = self._open_root(path)
        try:
            scope = self._scope_for(rfd, rst)
            failures = self._walk(rfd, path, passes, scope)
            if not self.dry_run:
                try:
                    self._remove_at(pfd, name, rst, {}, rmdir=True, child_fd=rfd, display=path)
                    if self.verbose:
                        print(f"  {path}: removed")
                except OSError as exc:
                    failures += 1
                    print(f"erado: error: could not remove {path}: {exc}", file=sys.stderr)
            return failures
        finally:
            os.close(rfd)
            os.close(pfd)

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
