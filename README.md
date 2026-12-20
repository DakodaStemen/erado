# Erado

Formerly named Guttman.

**Best-effort secure file shredder for Linux with read-back verification and storage-aware warnings: tells you when overwriting cannot work (SSD, btrfs, ZFS) and what to use instead.**

[![CI](https://github.com/DakodaStemen/erado/actions/workflows/ci.yml/badge.svg)](https://github.com/DakodaStemen/erado/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB.svg)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Overwrites a file in place, optionally reads each pass back, scrubs the file name, then unlinks it. Pure standard library. **It refuses to run where overwriting cannot work**, and `erado advise` prints the whole-device commands that do.

> [!CAUTION]
> **When NOT to use Erado**
> Per-file overwrite is **not a reliable way to destroy data** on:
>
> | Situation | Why | Use instead |
> |---|---|---|
> | **SSD, NVMe, SD/eMMC, USB flash** | The flash translation layer remaps writes; old cells survive ([Wei et al., FAST'11](https://www.usenix.org/legacy/event/fast11/tech/full_papers/Wei.pdf)) | `nvme sanitize`, `hdparm --security-erase`, `blkdiscard -s`, or encrypt-then-destroy-key |
> | **btrfs, ZFS, bcachefs, f2fs, nilfs2** | Copy-on-write: writes go to new blocks, old ones are freed, not erased (see the [loop-mount test](tests/test_cow_loop.py)) | Device-level methods; delete snapshots |
> | **Snapshots, backups, journals, swap, caches** | Other copies exist outside the file | Handle each copy; full-disk encryption + key destruction |
> | **overlayfs, aufs** | A write to a lower-layer file is copied up; the original stays in the lower layer | Shred inside the image/volume the layer comes from |
> | **NFS, CIFS, FUSE, 9p, virtiofs and other network/remote filesystems** | The remote side decides what happens to old bytes | Ask the storage owner |
> | **Storage erado cannot identify** | Unknown means unsafe | `erado advise` |
> | **Anything needing a compliance attestation** | Erado is best-effort and uncertified | A sanitization process per [NIST SP 800-88 Rev. 2](https://csrc.nist.gov/pubs/sp/800/88/r2/final) |
>
> Erado **exits with code 2** on every row except snapshots/backups/journals and attestation (it cannot see those) unless you pass `--force-unsafe`. tmpfs/ramfs only warn (the data is in RAM, but swap can hold copies).

## Install

```bash
pip install git+https://github.com/DakodaStemen/erado.git   # gives you the `erado` command
# or from a checkout
pip install -e ".[test]"
```

Python 3.10+, Linux. No runtime dependencies. (Not yet on PyPI; a Trusted Publishing workflow is prepared in `.github/workflows/publish.yml`.)

## Usage

```bash
erado secret.txt                      # 3 passes (zeros, ones, random), if storage is suitable
erado --readback secret.txt           # + read each pass back and compare
erado -n -r ./private/                # dry run: plan, warnings and refusals; changes nothing
erado --strict --report out.json f    # any warning => exit 2, JSON report
erado advise /path/or/dev/nvme0n1     # print (never run) the right sanitize commands
erado --force-unsafe secret.txt       # override the refusal (you accept it may not work)
```

What a refusal looks like (real output from a dry run on an NVMe-backed ext4 volume):

```text
$ erado -n ./scratch-dir
erado: would refuse: ./scratch-dir: backing device is flash (SSD/NVMe): wear-levelling remaps
writes, so old cells can survive an overwrite. TRIM/discard is supported - run `fstrim` after
deleting, but TRIM is not a secure erase.
erado: ./scratch-dir: overwriting is not reliable here. Run `erado advise ./scratch-dir` for
what to do instead, or pass --force-unsafe to shred anyway.
$ echo $?
2
```

| Option | Meaning |
|---|---|
| `-m {dod,random,gutmann}` | method (default `dod`); `gutmann` is **legacy**, see below |
| `-p N` | pass count for `random` |
| `--readback` | read-back check after every pass (alias: `--verify`, deprecated name) |
| `-n`, `--dry-run` | report plan, warnings, refusals; modify nothing (exit 2 if it would refuse) |
| `--force-unsafe` | proceed on SSD/NVMe/CoW/unidentified storage |
| `--strict` | any warning is a failure: exit 2. Storage findings and multi-link files are looked for before anything is modified; a target with one, or whose scan cannot be completed (any unreadable or unscannable entry), is not touched (wins over `--force-unsafe`). A warning that can only arise mid-run (a failed name-scrub rename) still yields exit 2, but **after** the files were modified; the report (`strict_failed_after_mutation`, per-file `name_scrub_failed`) carries that partial outcome. The pre-run scan is not a snapshot: link counts are re-checked on the pinned inode right before each chmod or overwrite |
| `--cross-mounts` | with `-r`, descend into other mounts. Default: any mount boundary, bind mounts on the same device included, is refused |
| `--report FILE` | JSON report (`-` = stdout) |
| `--io {buffered,sync,direct}` | `sync` = `O_SYNC` (default); `direct` = `O_DIRECT`+`O_SYNC` for aligned I/O, falls back with a note. The `O_DIRECT` descriptor is opened via `/proc/self/fd` from the already-validated descriptor and checked to be the same device+inode and a regular file; otherwise nothing is written |
| `--no-scrub-names` | keep the original name at unlink time |
| `-q` | silence warnings and notes (never refusals) |
| `-r` | recurse into directories |
| `-v` | per-pass logging |

Exit codes: `0` ok · `1` failure (including read-back mismatch and a failed permission restore) · `2` refused by storage policy or `--strict` (including a strict warning that only arose after files were modified) · `130` interrupted.

## Decision flow

```mermaid
flowchart TD
    A[erado PATH] --> B{symlink?}
    B -- yes --> L[scrub name + unlink link only<br/>target untouched]
    B -- no --> C[detect storage:<br/>mountinfo + /sys]
    C --> D{SSD/NVMe, CoW or<br/>unknown storage?}
    D -- yes, no --force-unsafe --> R[REFUSE, exit 2<br/>suggest erado advise]
    D -- no / forced --> S{--strict and<br/>any warning?}
    S -- yes --> R2[REFUSE, exit 2]
    S -- no --> E{--dry-run?}
    E -- yes --> P[print plan, exit]
    E -- no --> G[write pass N over allocated extents<br/>O_SYNC / O_DIRECT, fsync]
    G --> I{--readback?}
    I -- yes --> J[drop page cache, read back,<br/>compare BLAKE2b]
    J -- mismatch --> X[error: file kept, exit 1]
    J -- ok --> K
    I -- no --> K{more passes?}
    K -- yes --> G
    K -- no --> M[truncate to 0, fsync]
    M --> N[rename to random name x3,<br/>fsync dir, unlink]
```

## Methods

| Method | Passes | Sequence | Status |
|---|---|---|---|
| `dod` (default) | 3 | `0x00`, `0xFF`, random | DoD 5220.22-M as commonly implemented; superseded for media sanitization by NIST SP 800-88 |
| `random` | N | N random passes (`os.urandom`) | |
| `gutmann` | 35 | 4 random, 27 fixed patterns, 4 random | **Legacy.** Designed for 1990s MFM/RLL drive encodings. Adds time, not security, on modern media. Kept for compatibility only. |

Gutmann's own epilogue to the 1996 paper says SSDs "are a totally different technology than magnetic media, and require totally different deletion techniques" and that overwriting through the flash translation layer cannot be relied on ([source](https://www.cs.auckland.ac.nz/~pgut001/pubs/secure_del.html)).

## `erado advise`

Prints, **never executes**, the commands that fit the detected device, with a mapping to SP 800-88 *Clear* / *Purge* / *Destroy*:

```text
$ erado advise /dev/nvme0n1          (excerpt)
NVMe (/dev/nvme0n1) - Purge:
  nvme id-ctrl /dev/nvme0 -H | grep -i sanicap     # which sanitize actions exist
  nvme sanitize /dev/nvme0 --sanact=4              # crypto erase (if supported)
  nvme sanitize /dev/nvme0 --sanact=2              # block erase (if supported)
  nvme sanitize-log /dev/nvme0                     # poll until finished
Any block device with discard support (/dev/nvme0n1):
  blkdiscard -s /dev/nvme0n1                  # secure discard; fails if unsupported
```

SATA gets `hdparm --user-master u --security-erase`; LUKS volumes get `cryptsetup luksErase`. All of these destroy the **whole device**; check the name, and verify the exact options against your device's documentation first.

## Read-back check

With `--readback`, after each pass the file is `fsync`ed, its page cache is dropped (`posix_fadvise(DONTNEED)`, a hint some filesystems ignore), and it is read back and compared to a BLAKE2b digest computed while writing (works for random passes without storing them). A mismatch keeps the file and exits 1.

> [!WARNING]
> The read-back check confirms what the OS/device **returns for that logical address**. It catches I/O errors and silent corruption. It does **not** prove physical erasure: a remapping layer (flash, CoW) can answer correctly while old copies remain.

## JSON report

`--report out.json` records, per target: status (`shredded`, `refused`, `dry-run`, `failed`, …), storage findings, and per file: size, bytes written, sparse flag, I/O mode, whether the read-back check ran, whether the name was scrubbed. Written with mode `0600`. It also carries the disclaimer above in a `note` field.

## Behaviour notes

- **Symlinks** are removed, never followed.
- **Only regular files** are overwritten. Device nodes, FIFOs and sockets are refused with an error. Every entry is first pinned with `O_PATH|O_NOFOLLOW` (no driver `open()` runs), validated as a regular file by `fstat` (device, inode, mount id), and only then reopened for I/O through `/proc/self/fd/<pinned fd>`, never by name; the reopened descriptor is `fstat`-checked against the pin. A FIFO or device swapped in later is therefore never opened, and the entry is re-checked (device + inode) before every rename and unlink, all relative to the parent directory descriptor. Without `/proc`, erado refuses. The named target itself is pinned once; storage policy, the `--strict` preflight and the mutation all run on that pin and refuse (exit 2, nothing modified) if the name now leads to a different object.
- **Hard links:** all names see the overwritten data; warns. Under `--strict` the target is refused before any change (exit 2).
- **Sparse files:** only allocated extents are overwritten, via `SEEK_DATA`/`SEEK_HOLE`.
- **File names** are renamed to random names (3 rounds) before unlink, with `renameat2(RENAME_NOREPLACE)`: an existing entry is never replaced (a new random name is tried). Where `renameat2` is unavailable (libc, kernel or filesystem), the name is not scrubbed and a warning is raised; there is no fallback to a rename that can replace. Old names can persist in journals.
- **Read-only files** are made owner-writable, then shredded. The original mode is restored on a best-effort basis: it is attempted, not guaranteed. A failed restore is counted, shown in the report (`permissions_restored: false`, `permission_restore_failures`) and makes the exit status 1.
- **Interrupted shreds** leave indeterminate content; do not treat as deleted.
- **Recursive mode** checks the storage of the top-level path only. The walk is anchored to directory file descriptors: the root is opened `O_DIRECTORY|O_NOFOLLOW` (a symlink root, with or without a trailing slash, is refused) and every child is stat'ed, opened, renamed and unlinked relative to its parent descriptor, never by full pathname. Swapping an ancestor for a symlink mid-run cannot redirect anything outside the tree. It refuses to cross any mount boundary, judged by mount id, so same-device bind mounts are not entered either (counted as failures; `--cross-mounts` opts in). Remaining races (source check to mutation): there is no kernel call for "rename only if this inode", "unlink only if this inode" or "rmdir only if this inode", so a hostile process with write access to a directory can still win the instant between the final re-check and the **rename**, the **unlink** or the **rmdir**. It can then cause the swapped-in entry to be renamed or removed, never to be written or followed (and a scrub rename never replaces an existing entry, see below). **Do not run erado in directories that untrusted processes can write to.** The user-named path is resolved once (pinned).
- **Failure keeps the file.** After any error the file is not unlinked and its original permissions are restored through the validated descriptor (so it holds even if the name was already scrubbed or an interrupt lands mid-way); its content may be partly overwritten.

Details and limits: [THREAT_MODEL.md](THREAT_MODEL.md) (adversary tiers, media matrix).

## Benchmarks

Measured with [`benchmarks/bench.py`](benchmarks/bench.py) on version 0.2.0 (one 64 MiB temp file per run, median of 3, `fsync` after every pass, includes the final unlink). **Not re-measured for 0.3.0**, which adds `O_SYNC` by default and name scrubbing; expect different numbers.

Environment: AMD Ryzen 7 5800H, Linux 7.0 x86_64, Python 3.14.7, ext4 on LVM over NVMe.

| Method | Passes | Median time | Effective MiB/s |
|---|---|---|---|
| dod | 3 | 1.77 s | 36 |
| dod + read-back | 3 | 2.27 s | 28 |
| random x3 | 3 | 3.11 s | 21 |
| gutmann (legacy) | 35 | 14.46 s | 4 |
| gutmann + read-back | 35 | 27.43 s | 2 |

## References

- NIST SP 800-88 Rev. 2, *Guidelines for Media Sanitization*, September 2025: <https://csrc.nist.gov/pubs/sp/800/88/r2/final>
- P. Gutmann, *Secure Deletion of Data from Magnetic and Solid-State Memory* (USENIX Security 1996), incl. epilogue: <https://www.cs.auckland.ac.nz/~pgut001/pubs/secure_del.html>
- M. Wei et al., *Reliably Erasing Data From Flash-Based Solid State Drives*, USENIX FAST '11: <https://www.usenix.org/legacy/event/fast11/tech/full_papers/Wei.pdf>

## Development

```bash
make setup   # .venv with the package, pytest, ruff, build, twine (needs uv)
make ci      # ruff check + pytest + build; loop-mount btrfs/ext4 tests need root or passwordless sudo, else they skip
```

```text
erado/
├── cli.py        arguments, policy (refuse / --strict), report
├── shredder.py   write/read-back loop, sparse, O_SYNC/O_DIRECT, name scrubbing
├── advise.py     `erado advise`: print-only sanitize commands
├── detect.py     SSD, CoW, journal, layered/network detection
├── patterns.py   DoD / Gutmann (legacy) / random
└── progress.py   progress bar
```

See also [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md) and [docs/adr](docs/adr/README.md).

## License

MIT, see [LICENSE](LICENSE). Copyright (c) 2021-2026 Dakoda Stemen.
