"""Core overwrite engine."""
import errno
import hashlib
import mmap
import os
import secrets
import stat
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


class ReadbackError(Exception):
    """Read-back did not match what was written."""


# Backwards-compatible name.
VerifyError = ReadbackError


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
                 scrub_names=True, io_mode="sync"):
        if io_mode not in IO_MODES:
            raise ValueError(f"io_mode must be one of {IO_MODES}")
        self.verbose = verbose
        self.verify = verify
        self.dry_run = dry_run
        self.progress = progress
        self.scrub_names = scrub_names
        self.io_mode = io_mode
        self.records = []      # one dict per path processed (for --report)
        self.warnings = 0      # warnings raised by the engine itself
        self._dfd = None       # O_DIRECT descriptor, when active
        self._abuf = None      # page-aligned buffer for O_DIRECT
        self._current_name = None  # name the entry being removed has right now

    # ------------------------------------------------------------------
    def plan(self, path: str, passes: list) -> Plan:
        if os.path.islink(path):
            return Plan(path, 0, len(passes), self.verify, is_symlink=True)
        return Plan(path, os.stat(path).st_size, len(passes), self.verify)

    def _warn(self, msg):
        self.warnings += 1
        print(f"erado: warning: {msg}", file=sys.stderr)

    def shred(self, path: str, passes: list, dev=None) -> None:
        """`dev`: if given, only a file on this st_dev is written (checked on
        the lstat and again on the opened descriptor)."""
        rec = {"path": path, "status": "failed", "passes": len(passes),
               "readback_checked": False, "renamed": False}
        self.records.append(rec)
        try:
            self._shred(path, passes, rec, dev)
        except BaseException as exc:
            rec["status"] = "failed"
            rec["error"] = f"{type(exc).__name__}: {exc}"
            raise

    def _shred(self, path, passes, rec, dev=None):
        # A symlink is removed, never followed: overwriting the target would
        # destroy data the user did not name.
        if os.path.islink(path):
            rec.update(size=0, bytes_written=0)
            if self.dry_run:
                rec["status"] = "dry-run"
                print(f"[dry-run] would unlink symlink {path} (target untouched)")
                return
            self._remove(path, rec)
            rec["status"] = "symlink-removed"
            if self.verbose:
                print(f"  {path}: symlink removed (target untouched)")
            return

        # lstat, not stat: only a regular file may be overwritten. Device nodes,
        # FIFOs and sockets are refused (writing to a block device would
        # destroy the whole device, not one file).
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, f"not a regular file (mode {stat.filemode(st.st_mode)}); refusing")
        if dev is not None and st.st_dev != dev:
            raise OSError(errno.EXDEV, f"{path} is on a different filesystem; refusing")
        size = st.st_size
        rec["size"] = size
        rec["sparse"] = (st.st_blocks * 512) < size

        if st.st_nlink > 1:
            self._warn(
                f"{path} has {st.st_nlink} hard links; "
                "all of them see the overwritten data"
            )
            rec["hard_links"] = st.st_nlink

        if self.dry_run:
            p = self.plan(path, passes)
            rec.update(status="dry-run", bytes_written=0)
            print(
                f"[dry-run] would shred {path}: {size} bytes x {p.passes} passes"
                f"{' + read-back check' if self.verify else ''} "
                f"= {p.bytes_written} bytes written, {p.bytes_read} read"
                f"{' (sparse: holes are skipped)' if rec['sparse'] else ''}"
            )
            return

        # read-only files are common in archived directories
        restore_mode = None
        self._current_name = path
        if not os.access(path, os.W_OK):
            restore_mode = stat.S_IMODE(st.st_mode)
            os.chmod(path, restore_mode | stat.S_IWUSR)

        try:
            self._shred_regular(path, passes, rec, st, dev)
        except BaseException:
            # The file is still there (nothing is unlinked on failure): put
            # its original permissions back. Name scrubbing may already have
            # renamed it, so use the name it has now, and only if that name
            # still is the inode we changed.
            if restore_mode is not None:
                try:
                    cur = self._current_name
                    now = os.lstat(cur)
                    if (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino):
                        os.chmod(cur, restore_mode)
                except OSError:
                    pass
            raise

    def _shred_regular(self, path, passes, rec, st, dev=None):
        if self.progress:
            self.progress.start_file(path)
        ok = False
        try:
            fd = self._open(path, rec)
        except OSError as exc:
            print(f"erado: cannot open {path}: {exc}", file=sys.stderr)
            if restore_mode is not None:
                os.chmod(path, restore_mode)
            if self.progress:
                self.progress.finish_file(path, False)
            raise

        try:
            # Identity check on the descriptor we will actually write to: the
            # path may have been swapped for another file after the lstat.
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(errno.ESTALE, f"{path} changed while opening; refusing")
            if dev is not None and fst.st_dev != dev:
                raise OSError(errno.EXDEV, f"{path} is on a different filesystem; refusing")
            size = fst.st_size  # the size now, not the size at lstat time
            rec["size"] = size
            if size == 0:
                # Decided on the descriptor, not the earlier lstat: an inode
                # that gained data since then is never skipped.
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

        self._remove_checked(path, rec, st)
        rec["status"] = "shredded"
        if self.verbose:
            print(f"  {path}: deleted")

    def _remove_checked(self, path, rec, st):
        """Unlink `path` only if it still names the inode we shredded."""
        try:
            now = os.lstat(path)
        except OSError as exc:
            raise OSError(exc.errno, f"{path} vanished before unlink: {exc.strerror}") from exc
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(now.st_mode):
            raise OSError(errno.ESTALE, f"{path} was replaced after shredding; left in place")
        self._remove(path, rec)

    # ------------------------------------------------------------------
    def _open(self, path, rec):
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        if self.io_mode in ("sync", "direct") and hasattr(os, "O_SYNC"):
            flags |= os.O_SYNC
            rec["io"] = "O_SYNC"
        else:
            rec["io"] = "buffered"
        fd = os.open(path, flags)
        self._dfd = None
        if self.io_mode == "direct":
            if hasattr(os, "O_DIRECT"):
                # Never reopen by pathname: the name may point elsewhere now.
                # /proc/self/fd/N reopens the inode `fd` refers to, and the
                # result is checked against `fd` (same dev+ino, regular file).
                try:
                    # O_NOFOLLOW stays on the pathname open above; on the procfs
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
    def _remove(self, path, rec, rmdir=False):
        """Rename to random names (so the original name is not left in the
        directory entry), then unlink. Old names may persist in journals."""
        cur = path
        self._current_name = path
        if rmdir and any(True for _ in os.scandir(path)):
            # Do not rename a directory we are not going to remove.
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY))
        if self.scrub_names:
            cur = self._scrub_name(path)
            rec["renamed"] = cur != path
        self._current_name = cur
        try:
            (os.rmdir if rmdir else os.unlink)(cur)
        except OSError as exc:
            if cur != path:
                raise OSError(exc.errno, f"{exc.strerror} (renamed to {cur})") from exc
            raise
        self._fsync_dir(os.path.dirname(cur) or ".")

    def _scrub_name(self, path):
        """Rename to random names; returns the name the entry has now, even
        when a rename fails part-way (so the caller unlinks the right name)."""
        d, base = os.path.split(path)
        cur = path
        length = min(max(len(os.fsencode(base)), 8), 200)
        for _ in range(NAME_ROUNDS):
            for _attempt in range(50):
                new = os.path.join(d, secrets.token_hex(length)[:length])
                if not os.path.lexists(new):
                    break
            else:
                break
            try:
                os.rename(cur, new)
            except OSError as exc:
                self._warn(f"{path}: could not scrub file name: {exc}")
                break
            cur = new
            self._fsync_dir(d or ".")
        return cur

    @staticmethod
    def _fsync_dir(d):
        try:
            dfd = os.open(d, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(dfd)
        except OSError:
            pass
        finally:
            os.close(dfd)

    # ------------------------------------------------------------------
    def shred_directory(self, path: str, passes: list) -> int:
        """Shred everything under path. Returns the number of failures.

        Top-down walk with pruning: a subdirectory on another filesystem is
        never scanned, and every file must be on the root's device (checked
        on the lstat and on the opened descriptor) before any byte is
        written. Directories whose real location is no longer under `path`
        (a parent swapped for a symlink mid-walk) are skipped. The path-based
        walk can still lose a race to a hostile local process; this narrows
        it, it does not close it.
        """
        failures = 0
        root_dev = os.lstat(path).st_dev
        root_real = os.path.realpath(path)
        visited = []  # directories to remove afterwards, parents first
        for dirpath, dirs, files in os.walk(path, topdown=True):
            expected = os.path.normpath(os.path.join(root_real, os.path.relpath(dirpath, path)))
            if os.path.realpath(dirpath) != expected:
                failures += 1
                dirs[:] = []
                print(f"erado: error: skipping {dirpath}: location changed during the walk",
                      file=sys.stderr)
                continue
            visited.append(dirpath)
            entries = list(files)
            keep = []
            for d in dirs:
                dp = os.path.join(dirpath, d)
                if os.path.islink(dp):
                    entries.append(d)  # symlinks to directories are links
                    continue
                try:
                    foreign = os.lstat(dp).st_dev != root_dev
                except OSError:
                    foreign = True
                if foreign:
                    failures += 1
                    print(f"guttman: error: skipping {dp}: different filesystem "
                          "(or unreadable); not scanned", file=sys.stderr)
                    continue
                keep.append(d)
            dirs[:] = keep  # prune before os.walk descends
            for fname in entries:
                fpath = os.path.join(dirpath, fname)
                try:
                    self.shred(fpath, passes, dev=root_dev)
                except Exception as exc:
                    failures += 1
                    print(f"erado: error: {fpath}: {exc}", file=sys.stderr)
        if self.dry_run:
            return failures
        for dirpath in reversed(visited):  # children before parents
            try:
                self._remove(dirpath, {}, rmdir=True)
                if self.verbose:
                    print(f"  {dirpath}: removed")
            except OSError as exc:
                failures += 1
                print(f"erado: error: could not remove {dirpath}: {exc}", file=sys.stderr)
        return failures
