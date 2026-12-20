# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Security

- 2026-12-20: Recursive mode is fd-anchored: the root is opened `O_DIRECTORY|O_NOFOLLOW` (a symlink root, including `link/`, is refused) and every stat, open, rename and unlink is relative to a directory descriptor, so swapping an ancestor mid-walk cannot redirect an operation (ER14-01).
- 2026-12-20: Recursive mode refuses to cross any mount boundary by mount id (`statx` `STATX_MNT_ID`, `/proc/self/fdinfo` fallback), including same-device bind mounts; `--cross-mounts` opts in (ER14-02).
- 2026-12-20: chmod and its restore use the validated descriptor (`fchmod`); rename and unlink are `renameat`/`unlinkat`-style and re-check device+inode right before each call (ER14-03, ER14-05).
- 2026-12-20: `--strict` looks for multi-link files (and other detectable warnings) before touching anything and refuses the whole target; previously the file was overwritten and unlinked, then exit 2 (ER14-04).
- 2026-12-07: Only regular files are overwritten. Device nodes, FIFOs and sockets are refused; previously `erado /dev/sdX` would have written to the device.
- 2026-12-07: Re-check device+inode after open and before unlink; a file swapped for another (or a symlink) after the first stat is no longer written or removed. Size is taken from the opened descriptor.
- 2026-12-07: A failed rename during name scrubbing no longer leaves the file behind under an intermediate random name; the entry is unlinked under its current name.
- 2026-12-07: A directory that cannot be removed (not empty) is no longer renamed first. The directory fsync now also follows the final unlink.
- 2026-12-07: Recursive mode no longer descends into other filesystems and skips directories whose real path left the tree.
- 2026-12-07: `--io direct` no longer reopens by pathname (validated via `/proc/self/fd`); recursive mode prunes foreign filesystems before descent and checks each file's device; empty-file shortcut decided on `fstat`; permission restore follows the scrubbed name.
- 2026-12-07: Failure after chmod of a read-only file restores its original permissions.
- 2026-12-07: overlayfs/aufs and network/FUSE filesystems (now also 9p, virtiofs, vboxsf, lustre, afs) are blocking findings (exit 2 unless `--force-unsafe`). tmpfs/ramfs get their own `volatile` warning.
- 2026-12-07: mountinfo octal escapes (tab, backslash, any `\NNN`) are decoded, not just `\040`.

### Added

- 2026-11-03: Engineering baseline: `CONTRIBUTING.md`, PR and issue templates, `.editorconfig`, `.gitattributes`, markdownlint config, pre-commit config, `docs/adr/` with ADR-0001, and a `Makefile` with `setup`, `lint`, `test`, `build` and `ci`.
- 2026-11-03: CI runs a docs lint job.

### Changed

- 2026-12-20: Renamed the project, Python package and console script from `guttman` to `erado` to match the repository. Update scripts that call `guttman`.
- 2026-11-03: The CI workflow gets `concurrency`, job timeouts and no persisted checkout credentials; the publish workflow gets job timeouts only. Dependabot is now weekly (pip) and monthly (Actions), grouped, one open PR each, 7-day cooldown.
- 2026-12-07: CI tests Python 3.10 and 3.14 plus the versions in between; the 3.10 floor is kept (the hardening code uses no 3.11-only APIs).
- 2026-12-07: Every GitHub Action is pinned to a commit SHA; publish checkout no longer persists credentials.

## [0.3.0] - Unreleased

### Changed (behaviour)

- **Fail-closed by default:** erado now refuses (exit 2) on SSD/NVMe,
  copy-on-write filesystems (btrfs, ZFS, bcachefs, f2fs, nilfs2) and storage it
  cannot identify. Override with `--force-unsafe`. `-q` does not hide refusals.
- `--strict`: any warning becomes a failure (exit 2) and nothing is shredded for
  that target. Wins over `--force-unsafe`.
- Files are renamed to random names (3 rounds) before unlinking; directories likewise.
  Disable with `--no-scrub-names`.
- Writes use `O_SYNC` by default; `--io direct` adds `O_DIRECT` for aligned I/O
  with a noted fallback; `--io buffered` restores the old behaviour.
- Sparse files: only allocated extents are overwritten (`SEEK_DATA`/`SEEK_HOLE`).
- "Verify" is now "read-back check": `--readback` (`--verify` kept as a hidden alias).
  `VerifyError` is now `ReadbackError` (old name kept as an alias).
- `gutmann` method is labelled **legacy** and prints a note.
- Exit code 2 added for policy refusals / `--strict`.

### Added

- `erado advise PATH|DEVICE`: prints (never runs) `nvme sanitize`,
  `hdparm --security-erase`, `blkdiscard -s`, `cryptsetup luksErase` with an
  SP 800-88 Clear/Purge mapping.
- `--report FILE|-`: JSON report (per-file status, bytes, read-back flag, I/O mode, findings).
- `THREAT_MODEL.md`, `SECURITY.md`.
- Loop-mount tests demonstrating the btrfs copy-on-write limitation against an
  ext4 control (skip with a reason when root/loop/mkfs are unavailable).
- CI: ruff, pip-audit, build check. Trusted-publishing release workflow (not run).

### Removed

- `docs/demo.gif` / `docs/demo.sh` (replaced by Markdown-native examples).

## [0.2.0]

- Package layout, dry-run, progress, storage warnings, read-back per pass, CI fix, docs.

## [0.1.0]

- Initial release.
