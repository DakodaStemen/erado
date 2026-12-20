"""erado command line."""
import argparse
import datetime
import json
import os
import stat
import sys

from erado import __version__
from erado.detect import analyze_pinned, blocking
from erado.patterns import LEGACY_METHODS, METHODS, random_passes
from erado.progress import Progress
from erado.shredder import IO_MODES, Shredder, StrictRefusal, Target, TargetChanged

EXIT_OK, EXIT_FAIL, EXIT_REFUSED, EXIT_INTERRUPTED = 0, 1, 2, 130

EPILOG = """\
Best-effort tool. Overwriting cannot work on SSD/NVMe, copy-on-write
filesystems (btrfs, ZFS) or storage erado cannot identify: it REFUSES those
by default (override: --force-unsafe). `erado advise PATH|DEVICE` prints the
whole-device commands that do work (nvme sanitize, hdparm --security-erase,
blkdiscard -s, cryptsetup luksErase). Nothing is executed.

exit codes: 0 ok | 1 failure (incl. read-back mismatch, failed permission
restore) | 2 refused by storage policy or --strict (also: a strict warning
that only arose after files were modified) | 130 interrupted
"""

NOTE = ("A read-back check confirms what the OS/device returned. It is not evidence "
        "of physical erasure on flash, copy-on-write or remapped storage.")


def build_parser():
    p = argparse.ArgumentParser(
        prog="erado",
        description="Best-effort secure file shredder for Linux with read-back "
                    "verification and storage-aware warnings. (Also: `erado advise "
                    "PATH|DEVICE` for whole-device sanitization commands.)",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-m", "--method", choices=["dod", "random", "gutmann"],
                   default="dod",
                   help="overwrite method (default: dod). 'gutmann' is LEGACY: 35 passes "
                        "aimed at 1990s MFM/RLL drives; no benefit on modern media")
    p.add_argument("-p", "--passes", type=int, default=3, metavar="N",
                   help="pass count for --method=random (default: 3)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--readback", "--readback-check", dest="readback", action="store_true",
                   help="read-back check: after every pass (random included) read the file "
                        "back and compare with what was written")
    p.add_argument("--verify", dest="readback", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("-n", "--dry-run", action="store_true",
                   help="show what would happen and any storage warnings/refusals; change nothing")
    p.add_argument("--progress", action=argparse.BooleanOptionalAction, default=None,
                   help="progress bar on stderr (default: on when stderr is a terminal)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="suppress warnings and notes (refusals are never suppressed)")
    p.add_argument("-r", "--recursive", action="store_true",
                   help="recursively shred a directory")
    p.add_argument("--force-unsafe", action="store_true",
                   help="shred even on SSD/NVMe, copy-on-write or unidentified storage "
                        "(overwrite is NOT reliable there)")
    p.add_argument("--strict", action="store_true",
                   help="treat any warning as failure: every warning-level condition "
                        "(storage findings, multi-link files) is looked for BEFORE anything "
                        "is modified; a target with one, or whose scan cannot be completed, "
                        "is not shredded and the exit code is 2 (wins over --force-unsafe). "
                        "A warning that can only arise mid-run (a failed name-scrub rename) "
                        "still gives exit 2, AFTER the files were modified; the report lists "
                        "the partial outcome")
    p.add_argument("--cross-mounts", action="store_true",
                   help="with -r, also descend into other mounts (default: any mount "
                        "boundary, bind mounts on the same device included, is refused)")
    p.add_argument("--report", metavar="FILE",
                   help="write a JSON report of what was done ('-' for stdout)")
    p.add_argument("--io", choices=IO_MODES, default="sync",
                   help="write mode: buffered | sync (O_SYNC, default) | direct "
                        "(O_DIRECT+O_SYNC, falls back to sync if unsupported)")
    p.add_argument("--no-scrub-names", action="store_true",
                   help="do not rename files to random names before unlinking")
    p.add_argument("--version", action="version", version=f"erado {__version__}")
    p.add_argument("files", nargs="+", metavar="FILE")
    return p


def _finding_dict(f):
    return {"level": f.level, "code": f.code, "message": f.message}


def _write_report(path, report):
    text = json.dumps(report, indent=2, sort_keys=False) + "\n"
    if path == "-":
        sys.stdout.write(text)
        return
    # By name on purpose: the report is the user's own output file, not a
    # shred target, so the pin/TOCTOU rules for targets do not apply to it.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "advise":   # to shred a file literally named "advise": ./advise
        from erado import advise
        return advise.main(argv[1:])

    args = build_parser().parse_args(argv)

    if args.method == "random":
        if args.passes < 1:
            print("erado: --passes must be >= 1", file=sys.stderr)
            return EXIT_FAIL
        passes = random_passes(args.passes)
    else:
        passes = METHODS[args.method]()
    if args.method in LEGACY_METHODS and not args.quiet:
        print(f"erado: note: method '{args.method}' is legacy (aimed at 1990s MFM/RLL "
              "drives); it adds time, not security, on modern media.", file=sys.stderr)

    show = args.progress if args.progress is not None else sys.stderr.isatty()
    shredder = Shredder(
        verbose=args.verbose, verify=args.readback, dry_run=args.dry_run,
        progress=Progress() if show and not args.dry_run else None,
        scrub_names=not args.no_scrub_names, io_mode=args.io,
        strict=args.strict, cross_mounts=args.cross_mounts,
    )
    errors = refused = 0
    results = []
    rc = None
    pin = None

    try:
        for target in args.files:
            res = {"target": target, "status": "failed", "findings": []}
            results.append(res)
            if pin is not None:
                pin.close()
                pin = None
            # Resolve the target ONCE. Storage policy, preflight and mutation
            # all work from this pin (O_PATH|O_NOFOLLOW, identity, mount id).
            try:
                pin = Target(target)
            except OSError as exc:
                why = ("no such file or directory" if isinstance(exc, FileNotFoundError)
                       else exc.strerror or str(exc))
                print(f"erado: {target}: {why}", file=sys.stderr)
                res["error"] = why
                errors += 1
                continue
            is_dir = stat.S_ISDIR(pin.st.st_mode)
            # A trailing slash must never turn a symlink into the directory it
            # points at, nor a file into something shreddable.
            if target.rstrip("/") != target and not is_dir:
                why = ("is a symlink; refusing to follow it through a trailing slash"
                       if stat.S_ISLNK(pin.st.st_mode) else "is not a directory")
                print(f"erado: {target}: {why}", file=sys.stderr)
                res["error"] = why
                errors += 1
                continue

            findings = analyze_pinned(pin)
            res["findings"] = [_finding_dict(f) for f in findings]
            blockers = blocking(findings)
            warns = [f for f in findings if f.level == "warn"]

            if blockers and not args.force_unsafe:
                res["status"] = "refused"
                refused += 1
                verb = "would refuse" if args.dry_run else "refusing"
                for f in blockers:
                    print(f"erado: {verb}: {target}: {f.message}", file=sys.stderr)
                print(f"erado: {target}: overwriting is not reliable here. Run "
                      f"`erado advise {target}` for what to do instead, or pass "
                      "--force-unsafe to shred anyway.", file=sys.stderr)
                continue
            if args.strict and warns:
                res["status"] = "refused"
                refused += 1
                for f in warns:
                    print(f"erado: --strict: {target}: {f.message}", file=sys.stderr)
                continue
            if args.strict:
                # Everything the engine would warn about, found before any
                # mutation (a recursive run would otherwise shred the files
                # before the one with a warning).
                try:
                    pre, scan_errors = shredder.preflight(pin, recursive=args.recursive and is_dir)
                except OSError as exc:
                    pre, scan_errors = [], [f"{target}: {exc}"]
                if pre or scan_errors:
                    res["status"] = "refused"
                    res["scan_errors"] = scan_errors
                    refused += 1
                    for msg in pre:
                        print(f"erado: --strict: {msg}", file=sys.stderr)
                    for msg in scan_errors:
                        print(f"erado: --strict: scan incomplete, refusing before any change: {msg}",
                              file=sys.stderr)
                    continue
            if not args.quiet:
                for f in findings:
                    if f.level == "warn":
                        extra = " (proceeding: --force-unsafe)" if f in blockers else ""
                        print(f"erado: warning: {target}: {f.message}{extra}", file=sys.stderr)
                    elif f.code == "journal":
                        print(f"erado: note: {target}: {f.message}", file=sys.stderr)

            first = len(shredder.records)
            try:
                if is_dir:
                    if not args.recursive:
                        print(f"erado: {target}: is a directory (use -r)", file=sys.stderr)
                        res["error"] = "is a directory (use -r)"
                        errors += 1
                        continue
                    if args.verbose:
                        print(f"shredding directory: {target}")
                    n = shredder.shred_directory(target, passes, target=pin)
                    errors += n
                    res["status"] = "dry-run" if args.dry_run else ("shredded" if n == 0 else "failed")
                else:
                    if args.verbose:
                        print(f"shredding: {target}")
                    shredder.shred(target, passes, target=pin)
                    res["status"] = shredder.records[-1]["status"]
            except TargetChanged as exc:
                res["status"] = "refused"
                res["error"] = str(exc)
                refused += 1
                print(f"erado: {target}: {exc}", file=sys.stderr)
            except StrictRefusal as exc:
                res["status"] = "refused"
                refused += 1
                print(f"erado: {target}: {exc}", file=sys.stderr)
            except KeyboardInterrupt:
                res["status"] = "interrupted"
                print(
                    f"\ninterrupted mid-shred on {target} - "
                    "file state is indeterminate, do not treat as securely deleted.",
                    file=sys.stderr,
                )
                rc = EXIT_INTERRUPTED
                break
            except Exception as exc:
                print(f"erado: {target}: {exc}", file=sys.stderr)
                res["error"] = str(exc)
                errors += 1
            finally:
                res["files"] = shredder.records[first:]
    finally:
        if pin is not None:
            pin.close()
        if args.report:
            report = {
                "tool": "erado",
                "version": __version__,
                "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "method": args.method,
                "legacy_method": args.method in LEGACY_METHODS,
                "passes": len(passes),
                "options": {"dry_run": args.dry_run, "readback_check": args.readback,
                            "io": args.io, "scrub_names": not args.no_scrub_names,
                            "cross_mounts": args.cross_mounts,
                            "force_unsafe": args.force_unsafe, "strict": args.strict},
                "results": results,
                "summary": {"targets": len(results), "refused": refused, "errors": errors,
                            "engine_warnings": shredder.warnings,
                            "permission_restore_failures": shredder.restore_failures,
                            "strict_failed_after_mutation": bool(args.strict and shredder.warnings)},
                "note": NOTE,
            }
            try:
                _write_report(args.report, report)
            except OSError as exc:
                print(f"erado: cannot write report: {exc}", file=sys.stderr)
                errors += 1

    if rc is not None:
        return rc
    if args.strict and (shredder.warnings or shredder.strict_refusals):
        print("erado: --strict: warnings were raised during shredding; files may "
              "already have been modified (see the report for the partial outcome)",
              file=sys.stderr)
        return EXIT_REFUSED
    if refused:
        return EXIT_REFUSED
    if shredder.restore_failures:
        print(f"erado: error: {shredder.restore_failures} permission restore(s) failed; "
              "mode is not guaranteed to be back as it was", file=sys.stderr)
        return EXIT_FAIL
    return EXIT_OK if errors == 0 else EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
