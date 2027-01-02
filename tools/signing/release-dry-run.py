#!/usr/bin/env python3
"""Offline end-to-end dry run of the release publish path.

The individual pieces are unit/fixture tested (the three
package-zip scripts, generate-sha256sums.py, verify-release.sh),
but nothing tied them together: a renamed asset in the draft
notes, a zip script writing a different filename, or a sums
format drift would only surface at publish time, in front of
users. This harness proves the whole chain with stub binaries
before Chief publishes:

  stub binaries
    -> packaging/{linux,macos,windows}/package-zip.sh, one step
       per zip asset promised in the draft notes (the steps are
       derived from that asset list, so promising another arch
       of a known platform -- e.g. macOS x86_64 beside arm64 --
       packages it without editing this harness; every captured
       asset-table row must match a known asset shape (canonical
       platform zip, the versioned setup.exe, SHA256SUMS.txt)
       or it refuses by name, a table-shaped row naming an
       asset but failing capture refuses instead of staying
       invisible, and a known platform with no promised zip at
       all refuses by name, so a dropped or mistyped table row
       cannot pass green)
    -> dist/ contains exactly the zip asset names promised in
       docs/releases/v0.2.0-draft-notes.md (setup.exe is
       conditional there; --with-setup adds a stub installer)
    -> generate-sha256sums.py --dir dist
    -> verify-release.sh dist  +  generate-sha256sums.py --check
    -> tamper one asset byte in a copy: verification must fail

Everything runs in a temp fixture tree copied from --root; the
checkout is never written. No network, no signing, no publish:
stub bytes only, so a green run proves names/contents/hashes
line up, never that real binaries work on real hardware.

Usage:
  release-dry-run.py [--root DIR] [--with-setup] [--keep]
"""

import argparse
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unicodedata
import zipfile
from pathlib import Path

MAX_TEXT_BYTES = 1024 * 1024
NOTES_REL = "docs/releases/v0.2.0-draft-notes.md"
# Fixture copy bounds: the copied trees are packaging scripts,
# icons, and brand assets -- far below these caps. Anything past
# them (or a symlink/non-regular entry) is not the tree the dry
# run claims to exercise.
MAX_FIXTURE_FILES = 10000
MAX_FIXTURE_BYTES = 256 * 1024 * 1024
MAX_FIXTURE_DEPTH = 64
MAX_ZIP_ENTRIES = 10000
MAX_ZIP_UNCOMPRESSED = 2 * 1024 * 1024 * 1024
MAX_STEP_OUTPUT = 256 * 1024


class _Once(argparse.Action):
    """Refuse a repeated flag instead of silently last-winning."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest + "_seen", False):
            parser.error(f"{option_string} given more than once")
        setattr(namespace, self.dest + "_seen", True)
        setattr(namespace, self.dest, values)


class _OnceTrue(_Once):
    def __init__(self, option_strings, dest, default=False, **kw):
        super().__init__(option_strings, dest, nargs=0, const=True,
                         default=default, **kw)

    def __call__(self, parser, namespace, values, option_string=None):
        super().__call__(parser, namespace, True, option_string)


class DryRunError(Exception):
    """A dry-run step failed; reported as FAIL, never a traceback."""


def fail(message):
    print(f"release-dry-run: FAIL: {message}", file=sys.stderr)
    return 1


def read_bounded(path):
    """Regular-file-only bounded text read; None when unusable."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks, total = [], 0
        while total < MAX_TEXT_BYTES + 1:
            chunk = os.read(fd, min(65536, MAX_TEXT_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > MAX_TEXT_BYTES:
            return None
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(fd)


# Canonical asset-name arch spellings per platform: exactly the
# names the package-zip scripts write. Alias spellings the
# scripts accept as input (linux amd64/arm64) are not asset
# names -- a notes row promising one would never match dist/,
# so it refuses here instead of failing as an asset mismatch.
_ZIP_STEP_PATTERNS = (
    ("linux", re.compile(r"^crabbyfiles-linux-(x86_64|aarch64)\.zip$")),
    ("macos", re.compile(r"^crabbyfiles-macos-(arm64|x86_64)\.zip$")),
)

# Every platform a release must ship: deriving packaging steps
# from the notes must not let a dropped table row shrink the
# release, so at least one canonical zip per known platform is
# a floor under the promised set, however many extra arches of
# a platform the notes also promise.
KNOWN_PLATFORMS = ("linux", "macos", "windows")


def _zip_platform(name, version):
    """Platform of a canonical zip asset name, else None."""
    if name == f"crabbyfiles-{version}-windows-x64.zip":
        return "windows"
    for platform, pattern in _ZIP_STEP_PATTERNS:
        if pattern.match(name):
            return platform
    return None


def _completeness_error(names, version):
    """Refusal when a known platform has no promised zip."""
    promised = {_zip_platform(name, version) for name in names}
    missing = [p for p in KNOWN_PLATFORMS if p not in promised]
    if not missing:
        return None
    return ("draft notes asset table promises no zip asset for "
            f"platform(s) {', '.join(missing)}; at least one "
            "canonical zip per known platform "
            f"({'/'.join(KNOWN_PLATFORMS)}) is required, so a "
            "dropped table row cannot shrink the release")


def _known_asset(name, version):
    """True for exactly the asset shapes a release may promise:
    a canonical platform zip, the versioned setup.exe, or
    SHA256SUMS.txt. Validation is by this allowlist, not by
    spelling checks on one suffix: a row naming anything else
    (.zi, .tar.gz, .dmg, setup.EXE, a trailing space, a
    fullwidth dot) is a mistyped promise, and silently
    dropping it would let the notes appear to promise an
    asset nothing packages or compares."""
    return (_zip_platform(name, version) is not None
            or name == f"crabbyfiles-{version}-setup.exe"
            or name == "SHA256SUMS.txt")


def _unknown_asset_error(name, version):
    return (f"draft notes asset table row {name!r} is not a "
            "known asset shape (canonical linux/macos/windows "
            f"zip, crabbyfiles-{version}-setup.exe, or "
            "SHA256SUMS.txt); fix the row, or teach "
            "release-dry-run.py the new asset's packager first, "
            "instead of silently dropping the asset it appears "
            "to promise")


def _asset_like(text, strong=False):
    """True when a table cell purports to name a release asset.

    Detection only, for rows that fail capture: normalising
    (NFKC, format characters stripped, case folded) means a
    fullwidth dot or a zero-width split cannot hide the stem.
    Whether a captured name is actually valid is judged by
    _known_asset, never by this heuristic. The strong form
    (later cells, where a contents cell may legitimately be
    just `crabbyfiles.exe` or `INSTALL-MACOS.md`) requires a
    platform/arch/setup stem beside the name stem."""
    folded = "".join(
        ch for ch in unicodedata.normalize("NFKC", text)
        if unicodedata.category(ch) != "Cf").casefold()
    platform = any(p in folded for p in KNOWN_PLATFORMS)
    arch = any(a in folded for a in
               ("x86_64", "aarch64", "arm64", "x64"))
    if "sha256" in folded or "setup.exe" in folded:
        return True
    if strong:
        return (("crabby" in folded and (platform or arch))
                or (platform and arch and "." in folded))
    if "crabby" in folded:
        return True
    return platform and "." in folded and any(
        ext in folded for ext in ("zip", "tar", "dmg", "exe",
                                  "gz", "xz"))


def _clean_cell(cell):
    """A table cell with Markdown decoration stripped: outer
    whitespace, code-span backticks, bold/italic markers, and
    a [text](url) link reduced to its text."""
    cleaned = cell.strip().strip("`").strip()
    cleaned = cleaned.strip("*_~").strip().strip("`").strip()
    link = re.fullmatch(r"\[([^\]]+)\]\([^)]*\)", cleaned)
    if link:
        cleaned = link.group(1).strip().strip("`").strip()
    return cleaned


def _uncaptured_asset_error(line, captured=False):
    """Refusal for a table-shaped line naming an asset in a
    shape the row capture does not accept (no backticks, no
    pipe after the closing backtick, bold/link instead of a
    code span, asset in a later cell): such a row renders as
    promising the asset while staying invisible to the
    harness, which is exactly how an extra-arch row would
    pass green unpromised. Prose mentions inside a contents
    cell are not promises and stand. With captured=True the
    first cell already yielded its row, so only later cells
    are judged. A line not starting with a pipe is only a
    row when its first cell alone names an asset (missing
    leading pipe); a shell pipeline in a code fence is not."""
    pipe_led = line.lstrip().startswith("|")
    # Split into cells on unescaped pipes; the empty fragments
    # outside the outer pipes are not cells.
    cells = re.split(r"(?<!\\)\|", line)
    if cells and not cells[0].strip():
        cells = cells[1:]
    if cells and not cells[-1].strip():
        cells = cells[:-1]
    for index, cell in enumerate(cells):
        if captured and index == 0:
            continue
        if not pipe_led and index > 0:
            break
        cleaned = _clean_cell(cell)
        if not cleaned:
            continue
        candidates = [cleaned] if len(cleaned.split()) == 1 \
            else []
        if index == 0:
            # The asset cell: a code span anywhere in it naming
            # an asset is a promise even with junk after it
            # (missing pipe shape), and in a pipe-led row its
            # first token is too.
            candidates += re.findall(r"`([^`]+)`", cell)
            if pipe_led:
                candidates.append(_clean_cell(cell.split()[0]))
        for candidate in candidates:
            if _asset_like(candidate, strong=index > 0):
                return (f"draft notes table line {line.strip()!r} "
                        f"names asset {candidate!r} in a shape "
                        "the asset table capture does not accept "
                        "(rows look like: | `asset-name` | ... |); "
                        "fix the row instead of leaving the asset "
                        "it appears to promise invisible")
    return None


def expected_assets(notes_text, version, with_setup):
    """Zip asset names promised in the draft-notes asset table.

    Table rows look like: | `crabbyfiles-linux-x86_64.zip` | ... |
    (optional leading whitespace and blockquote markers are
    tolerated, as Markdown renders those as table rows too).
    The setup.exe row is conditional in the notes, so it is only
    expected with --with-setup. SHA256SUMS.txt must be promised,
    every known platform must promise at least one canonical
    zip, every captured row must match a known asset shape,
    no row may repeat, and a table-shaped line naming an asset
    in an uncaptured shape refuses by name instead of being
    silently dropped.
    """
    names = []
    for raw_line in notes_text.splitlines():
        # A BOM or blockquote markers before the row do not
        # stop Markdown rendering it as a table row.
        line = re.sub(r"^[\s\u200b-\u200d\u2060\ufeff]*"
                      r"(?:>[ \t]*)*", "", raw_line)
        match = re.match(r"[ \t]*\|\s*`([^`]+)`\s*\|", line)
        if match:
            names.append(match.group(1))
        if "|" in line:
            error = _uncaptured_asset_error(
                line, captured=bool(match))
            if error:
                return None, error
    seen = set()
    for name in names:
        if not _known_asset(name, version):
            return None, _unknown_asset_error(name, version)
        if name in seen:
            return None, (f"draft notes asset table promises "
                          f"{name} more than once")
        seen.add(name)
    zips = sorted(n for n in names if n.endswith(".zip"))
    if "SHA256SUMS.txt" not in names:
        return None, "draft notes asset table does not promise SHA256SUMS.txt"
    if not zips:
        return None, "draft notes asset table promises no zip assets"
    error = _completeness_error(zips, version)
    if error:
        return None, error
    setup = f"crabbyfiles-{version}-setup.exe"
    if with_setup:
        if setup not in names:
            return None, f"draft notes do not promise {setup}"
        zips.append(setup)
    return sorted(zips), None


def packaging_steps(fix, stub, want, version, stub_env):
    """Packaging steps for exactly the promised zip assets.

    Returns (steps, error); steps are (argv, env) pairs. The
    setup.exe stub is not a zip and is written by the caller.
    Deriving the steps from the notes (instead of hardcoding
    one arch per platform) is what lets a new promised arch --
    macOS x86_64 beside arm64 -- package without a harness
    edit, while an unknown promised zip still fails loudly.
    """
    steps = []
    seen = set()
    setup = f"crabbyfiles-{version}-setup.exe"
    for name in want:
        # Category rule, same as expected_assets: only known
        # asset shapes may reach a packaging step, so a
        # mistyped name (.zi, .tar.gz, setup.EXE) refuses by
        # name here too instead of depending on the caller
        # having filtered it out first.
        if not _known_asset(name, version) \
                or name == "SHA256SUMS.txt":
            return None, (f"draft notes promise asset {name} "
                          "with no known packaging step; teach "
                          "release-dry-run.py its packager first")
        if name in seen:
            return None, f"draft notes promise {name} more than once"
        seen.add(name)
        if name == setup:
            # The one promised non-zip asset; caller stubs it.
            continue
        platform = _zip_platform(name, version)
        if platform == "windows":
            steps.append(
                (["bash", str(fix / "packaging/windows/package-zip.sh")],
                 dict(stub_env, SKIP_BUILD="1")))
            continue
        pattern = dict(_ZIP_STEP_PATTERNS)[platform]
        steps.append(
            (["sh",
              str(fix / f"packaging/{platform}/package-zip.sh"),
              str(stub), pattern.match(name).group(1)], stub_env))
    # Completeness floor, enforced again here so deriving steps
    # can never package a release missing a whole platform even
    # if a caller bypasses expected_assets.
    error = _completeness_error(seen, version)
    if error:
        return None, error
    return steps, None


def run(argv, env=None):
    """Run a step retaining only a bounded output tail.

    capture_output loaded a step's entire stdout/stderr: a
    packaging script printing gigabytes exhausted memory before
    the timeout. Hash lines / error tails live at the end.
    """
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env)
    except OSError as exc:
        raise DryRunError(f"could not run {argv[0]}: {exc}") from exc
    tails = {name: bytearray() for name in ("stdout", "stderr")}

    def drain(name, stream):
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                tail = tails[name]
                tail.extend(chunk)
                if len(tail) > MAX_STEP_OUTPUT:
                    del tail[:len(tail) - MAX_STEP_OUTPUT]
        except (OSError, ValueError):
            pass

    readers = [threading.Thread(
        target=drain, args=(name, getattr(proc, name)), daemon=True)
        for name in tails]
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout=120)
    except subprocess.TimeoutExpired as exc:
        proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        raise DryRunError(
            f"{Path(argv[1] if len(argv) > 1 else argv[0]).name} "
            f"timed out after {exc.timeout}s") from exc
    for reader in readers:
        reader.join(timeout=10)
    return types.SimpleNamespace(
        returncode=proc.returncode,
        stdout=bytes(tails["stdout"]).decode("utf-8", "replace"),
        stderr=bytes(tails["stderr"]).decode("utf-8", "replace"))


def sha256_of(path):
    """Streamed hash of exactly the bytes present at open.

    Regular-file-only (a fifo swapped into dist/ must not hang
    the open) and growth past the fstat size refuses.
    """
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise DryRunError(f"{path} is not a regular file")
        remaining = os.fstat(fd).st_size
        while remaining:
            chunk = os.read(fd, min(1024 * 1024, remaining))
            if not chunk:
                raise DryRunError(f"{path} shrank while hashing")
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(fd, 1):
            raise DryRunError(f"{path} grew while hashing")
    finally:
        os.close(fd)
    return digest.hexdigest()


class _CopyBudget:
    def __init__(self):
        self.files = 0
        self.bytes = 0

    def charge(self, path, size):
        self.files += 1
        self.bytes += size
        if self.files > MAX_FIXTURE_FILES or \
                self.bytes > MAX_FIXTURE_BYTES:
            raise DryRunError(
                f"fixture copy exceeds bounds at {path} "
                f"({self.files} files, {self.bytes} bytes)")


def copy_file_checked(src, dst, budget):
    """Copy one regular, non-symlink file or raise DryRunError.

    Opened O_NOFOLLOW and streamed exactly fstat-size bytes:
    copyfile followed a symlink swapped in after the lstat and
    copied however much the target grew, past the budget.
    """
    try:
        fd = os.open(src, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise DryRunError(
            f"fixture source {src} is not a regular file "
            f"(symlink/non-regular entries are refused, so the "
            f"fixture cannot escape the checkout): {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise DryRunError(
                f"fixture source {src} is not a regular file "
                "(symlink/non-regular entries are refused, so the "
                "fixture cannot escape the checkout)")
        budget.charge(src, info.st_size)
        remaining = info.st_size
        with open(dst, "wb") as out:
            while remaining:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    raise DryRunError(
                        f"fixture source {src} shrank while copying")
                out.write(chunk)
                remaining -= len(chunk)
            if os.read(fd, 1):
                raise DryRunError(
                    f"fixture source {src} grew while copying")
        os.chmod(dst, stat.S_IMODE(info.st_mode))
    except OSError as exc:
        raise DryRunError(f"fixture copy {src}: {exc}") from exc
    finally:
        os.close(fd)


def copy_tree_checked(src, dst, budget, ignore_names=()):
    """copytree with symlink/non-regular refusal and bounds.

    Iterative with a depth cap and every entry (directories
    included) charged to the budget: recursion over a deeply
    nested tree raised RecursionError, and millions of empty
    directories were never charged at all.
    """
    if os.path.islink(src) or not os.path.isdir(src):
        raise DryRunError(f"fixture source {src} is not a real "
                          "directory")
    stack = [(Path(src), Path(dst), 0)]
    while stack:
        cur_src, cur_dst, depth = stack.pop()
        if depth > MAX_FIXTURE_DEPTH:
            raise DryRunError(
                f"fixture source {cur_src} nests deeper than "
                f"{MAX_FIXTURE_DEPTH} levels")
        cur_dst.mkdir(parents=True, exist_ok=True)
        entries = []
        with os.scandir(cur_src) as scan:
            for entry in scan:
                if depth == 0 and entry.name in ignore_names:
                    continue
                budget.charge(entry.path, 0)
                entries.append(entry)
        for entry in sorted(entries, key=lambda e: e.name):
            target = cur_dst / entry.name
            if entry.is_symlink():
                raise DryRunError(
                    f"fixture source {entry.path} is a symlink; "
                    "refusing to copy through it")
            if entry.is_dir(follow_symlinks=False):
                stack.append((Path(entry.path), target, depth + 1))
            elif entry.is_file(follow_symlinks=False):
                # copy_file_checked charges the file again for
                # its bytes; the entry charge above bounds the
                # entry count even for zero-byte files/dirs.
                copy_file_checked(Path(entry.path), target, budget)
            else:
                raise DryRunError(
                    f"fixture source {entry.path} is not a regular "
                    "file or directory")


def build_fixture(root, fix):
    """Copy the minimal tree the three zip scripts read."""
    budget = _CopyBudget()
    (fix / "packaging").mkdir(parents=True)
    copy_tree_checked(root / "packaging/macos",
                      fix / "packaging/macos", budget)
    copy_tree_checked(root / "packaging/windows",
                      fix / "packaging/windows", budget,
                      ignore_names=("msix", "store-listing", "winget"))
    (fix / "packaging/linux").mkdir(parents=True)
    copy_file_checked(root / "packaging/linux/package-zip.sh",
                      fix / "packaging/linux/package-zip.sh", budget)
    copy_file_checked(root / "packaging/suite-apps.tsv",
                      fix / "packaging/suite-apps.tsv", budget)
    (fix / "crates/app").mkdir(parents=True)
    copy_file_checked(root / "crates/app/Cargo.toml",
                      fix / "crates/app/Cargo.toml", budget)
    (fix / "docs").mkdir()
    for name in ("LICENSE", "README.md"):
        copy_file_checked(root / name, fix / name, budget)
    for name in ("USER_GUIDE.md", "SHELL_INTEGRATION.md"):
        copy_file_checked(root / "docs" / name,
                          fix / "docs" / name, budget)
    copy_tree_checked(root / "assets/icons", fix / "assets/icons",
                      budget)
    copy_tree_checked(root / "brand", fix / "brand", budget)
    # Stub binaries: distinct bytes per platform so a swapped
    # asset cannot hash-match by accident.
    bins = fix / "stub-bin"
    bins.mkdir()
    stub = bins / "crabbyfiles"
    stub.write_bytes(b"stub core binary (dry run, not a real build)\n")
    stub.chmod(0o755)
    rel = fix / "target/x86_64-pc-windows-gnu/release"
    rel.mkdir(parents=True)
    (rel / "crabbyfiles.exe").write_bytes(b"stub exe (dry run)\n")
    (rel / "crabby_shell.dll").write_bytes(b"stub dll (dry run)\n")
    return stub


def check_zip_assets(dist, want, version):
    """Open each zip asset and assert its promised contents.

    The dry run used to hash zips it never opened: a zip missing
    LICENSE, with the binary at the wrong path, or without the
    exec bit (unusable on Linux/macOS) passed. Required entries
    per platform, LICENSE in every zip, exec bit on the
    linux/mac binary, no duplicate/absolute/escaping/symlink
    entries. Returns a problem string or None.
    """
    stage = f"crabbyfiles-{version}-windows-x64"
    required = {
        "linux": ({"crabbyfiles", "LICENSE", "README.md"},
                  "crabbyfiles"),
        "macos": ({"LICENSE", "INSTALL-MACOS.md",
                   "CrabbyFiles.app/Contents/Info.plist",
                   "CrabbyFiles.app/Contents/MacOS/crabbyfiles"},
                  "CrabbyFiles.app/Contents/MacOS/crabbyfiles"),
        "windows": ({f"{stage}/crabbyfiles.exe",
                     f"{stage}/crabby_shell.dll",
                     f"{stage}/LICENSE", f"{stage}/README.md",
                     f"{stage}/docs/USER_GUIDE.md",
                     f"{stage}/docs/SHELL_INTEGRATION.md"}, None),
    }
    for name in want:
        if not name.endswith(".zip"):
            continue
        platform = next((k for k in required if k in name), None)
        if platform is None:
            return f"zip asset {name} has no content assertions"
        want_entries, exec_entry = required[platform]
        try:
            with zipfile.ZipFile(dist / name) as archive:
                infos = archive.infolist()
        except (OSError, zipfile.BadZipFile) as exc:
            return f"{name} is not a readable zip: {exc}"
        if len(infos) > MAX_ZIP_ENTRIES:
            return (f"{name} contains {len(infos)} entries "
                    f"(cap {MAX_ZIP_ENTRIES})")
        if sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED:
            return f"{name} uncompressed size exceeds the cap"
        names = [i.filename for i in infos]
        if len(names) != len(set(names)) or \
                len({n.casefold() for n in names}) != len(names):
            return (f"{name} contains duplicate entries "
                    "(case-folded duplicates collide on "
                    "case-insensitive filesystems)")
        for info in infos:
            entry = info.filename
            # Backslash/drive forms escape on Windows extractors
            # even though they are plain names on POSIX:
            # '..\..\evil.exe' and 'C:\evil' must refuse here.
            if entry.startswith(("/", "\\")) or \
                    ".." in entry.replace("\\", "/").split("/") or \
                    "\\" in entry or \
                    re.match(r"^[A-Za-z]:", entry) or \
                    any(ord(c) < 0x20 or ord(c) == 0x7F
                        for c in entry):
                return f"{name} contains escaping entry {entry!r}"
            unix_mode = info.external_attr >> 16
            if stat.S_ISLNK(unix_mode):
                return f"{name} contains symlink entry {entry!r}"
        missing = sorted(want_entries - set(names))
        if missing:
            return f"{name} is missing entries {missing}"
        by_name = {i.filename: i for i in infos}
        for entry in want_entries:
            if by_name[entry].file_size == 0:
                return f"{name} entry {entry} is zero bytes"
        if exec_entry:
            mode = by_name[exec_entry].external_attr >> 16
            if not mode & 0o111:
                return (f"{name} entry {exec_entry} has no exec "
                        f"bit (mode {mode:o}); it would not run "
                        "after unzip")
    return None


def main():
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0], allow_abbrev=False)
    parser.add_argument("--root", action=_Once, default=None,
                        help="checkout root (default: script's repo)")
    parser.add_argument("--with-setup", action=_OnceTrue,
                        help="also stub the conditional setup.exe asset")
    parser.add_argument("--keep", action=_OnceTrue,
                        help="keep the temp fixture tree (prints path)")
    args = parser.parse_args()
    if args.root == "":
        return fail("--root must not be empty")
    root = Path(args.root).resolve() if args.root is not None else \
        Path(__file__).resolve().parents[2]
    notes = read_bounded(root / NOTES_REL)
    if notes is None:
        return fail(f"cannot read {NOTES_REL} under {root}")
    cargo = read_bounded(root / "crates/app/Cargo.toml")
    if cargo is None:
        return fail("cannot read crates/app/Cargo.toml")
    version_match = re.search(r'^version\s*=\s*"([^"]+)"', cargo, re.M)
    if not version_match:
        return fail("no version in crates/app/Cargo.toml")
    version = version_match.group(1)
    # The version becomes a path component (setup.exe stub,
    # asset names): a Cargo version carrying '/' or '..' must
    # refuse, never traverse out of the fixture tree.
    if not re.fullmatch(
            r"\d+\.\d+\.\d+(?:\.\d+)?"
            r"(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?", version):
        return fail(f"crates/app version {version!r} is not a "
                    "plain release version")

    want, error = expected_assets(notes, version, args.with_setup)
    if error:
        return fail(error)
    windows_zip = f"crabbyfiles-{version}-windows-x64.zip"
    if windows_zip not in want:
        return fail(f"draft notes do not promise {windows_zip} "
                    f"(version {version} from Cargo.toml)")

    tmp = Path(tempfile.mkdtemp(prefix="crabby-release-dry-run-"))
    try:
        fix = tmp / "tree"
        fix.mkdir()
        stub = build_fixture(root, fix)
        dist = fix / "dist"

        # Stub binaries are text, so the packaging arch gates
        # (ELF/Mach-O/PE) need their explicit dry-run escape;
        # without it the packagers rightly refuse.
        stub_env = dict(os.environ, CRABBY_ALLOW_STUB_BINARIES="1")
        steps, error = packaging_steps(fix, stub, want, version,
                                       stub_env)
        if error:
            return fail(error)
        printed = {}
        for argv, env in steps:
            proc = run(argv, env=env)
            if proc.returncode != 0:
                return fail(f"{Path(argv[1]).parent.name} package-zip "
                            f"rc{proc.returncode}: {proc.stderr.strip()}")
            for line in proc.stdout.splitlines():
                match = re.match(r"^([0-9a-f]{64})  (\S+)$", line.strip())
                if match:
                    printed[match.group(2)] = match.group(1)
        if args.with_setup:
            (dist / f"crabbyfiles-{version}-setup.exe").write_bytes(
                b"stub installer (dry run, unsigned)\n")

        got = sorted(p.name for p in dist.iterdir() if p.is_file())
        if got != want:
            return fail(f"dist assets {got} != draft-notes assets {want}")
        problem = check_zip_assets(dist, want, version)
        if problem:
            return fail(problem)

        gen = str(root / "tools/signing/generate-sha256sums.py")
        proc = run([sys.executable, gen, "--dir", str(dist)])
        if proc.returncode != 0:
            return fail(f"generate-sha256sums rc{proc.returncode}: "
                        f"{proc.stderr.strip()}")
        sums_text = read_bounded(dist / "SHA256SUMS.txt")
        if sums_text is None:
            return fail("SHA256SUMS.txt not written or unreadable")
        listed = {}
        for line in sums_text.splitlines():
            match = re.match(r"^([0-9a-f]{64})  (\S+)$", line)
            if not match:
                return fail(f"malformed SHA256SUMS line: {line!r}")
            listed[match.group(2)] = match.group(1)
        if sorted(listed) != want:
            return fail(f"SHA256SUMS lists {sorted(listed)} != {want}")
        for name, digest in listed.items():
            actual = sha256_of(dist / name)
            if actual != digest:
                return fail(f"SHA256SUMS hash mismatch for {name}")
            if name in printed and printed[name] != digest:
                return fail(f"package-zip printed hash for {name} "
                            "differs from SHA256SUMS.txt")

        verify = str(root / "tools/signing/verify-release.sh")
        proc = run(["sh", verify, str(dist)])
        if proc.returncode != 0:
            return fail(f"verify-release rc{proc.returncode}: "
                        f"{proc.stdout.strip()} {proc.stderr.strip()}")
        proc = run([sys.executable, gen, "--dir", str(dist), "--check"])
        if proc.returncode != 0:
            return fail(f"generate-sha256sums --check rc{proc.returncode}: "
                        f"{proc.stderr.strip()}")

        # Tamper: one flipped byte in a copy must fail verify.
        tampered = tmp / "tampered"
        copy_tree_checked(dist, tampered, _CopyBudget())
        victim = tampered / want[0]
        if victim.stat().st_size == 0:
            return fail(f"tamper victim {want[0]} is zero bytes")
        with open(victim, "r+b") as handle:
            first = handle.read(1)
            handle.seek(0)
            handle.write(bytes([first[0] ^ 0xFF]))
        proc = run(["sh", verify, str(tampered)])
        if proc.returncode == 0:
            return fail(f"verify-release accepted tampered {want[0]}")

        print(f"release-dry-run: OK ({len(want)} assets + SHA256SUMS.txt, "
              f"version {version}, stub binaries; tamper refused)")
        return 0
    except DryRunError as exc:
        return fail(str(exc))
    except OSError as exc:
        return fail(f"filesystem error: {exc}")
    finally:
        # --keep prints the fixture path on failure too: that is
        # exactly when someone needs to inspect it.
        if args.keep:
            print(f"release-dry-run: fixture kept at {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
