#!/usr/bin/env python3
"""Tests for release-dry-run.py failure handling and zip checks.

Run: python3 tools/signing/test_release_dry_run.py
The full happy path runs against the real checkout (stub
binaries); these pin the audited defects: subprocess timeout /
OSError must be a clean FAIL, --keep must print the fixture path
even on failure, repeated/abbreviated flags refuse, fixture
copies refuse symlinks, and zip contents/exec bits are asserted.
"""

import contextlib
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "release_dry_run", HERE / "release-dry-run.py")
dry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dry)


def make_zip(path, entries):
    """entries: {name: (bytes, unix_mode)}"""
    with zipfile.ZipFile(path, "w") as archive:
        for name, (data, mode) in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = mode << 16
            archive.writestr(info, data)


class DryRunTests(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "argv",
                               ["release-dry-run.py", *argv]):
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                rc = dry.main()
        return rc, out.getvalue(), err.getvalue()

    def test_repeated_and_abbreviated_flags_refused(self):
        for argv in (("--keep", "--keep"), ("--with-setup", "--with-setup"),
                     ("--kee",), ("--root", "a", "--root", "b")):
            with self.assertRaises(SystemExit) as ctx:
                self.run_main(*argv)
            self.assertEqual(ctx.exception.code, 2, argv)

    def test_packaging_steps_derived_from_promised_assets(self):
        fix, stub = Path("/fix"), Path("/fix/stub-bin/crabbyfiles")
        env = {"CRABBY_ALLOW_STUB_BINARIES": "1"}
        want = ["crabbyfiles-0.2.0-windows-x64.zip",
                "crabbyfiles-linux-aarch64.zip",
                "crabbyfiles-linux-x86_64.zip",
                "crabbyfiles-macos-arm64.zip",
                "crabbyfiles-macos-x86_64.zip",
                "crabbyfiles-0.2.0-setup.exe"]
        steps, error = dry.packaging_steps(fix, stub, want,
                                           "0.2.0", env)
        self.assertIsNone(error)
        # One step per promised zip (setup.exe is stubbed by the
        # caller); macOS x86_64 packages beside arm64 with no
        # harness edit, each under its own arch label.
        self.assertEqual(
            [argv[1].split("/packaging/")[1] + " " +
             (argv[3] if len(argv) > 3 else "")
             for argv, _env in steps],
            ["windows/package-zip.sh ",
             "linux/package-zip.sh aarch64",
             "linux/package-zip.sh x86_64",
             "macos/package-zip.sh arm64",
             "macos/package-zip.sh x86_64"])
        self.assertEqual(steps[0][1]["SKIP_BUILD"], "1")
        # Unknown, duplicate, and non-canonical promised zips
        # refuse by name instead of surfacing as dist mismatch.
        for bad in (["crabbyfiles-macos-amd64.zip"],
                    ["crabbyfiles-linux-arm64.zip"],
                    ["crabbyfiles-freebsd-x86_64.zip"],
                    ["crabbyfiles-macos-arm64.zip",
                     "crabbyfiles-macos-arm64.zip"]):
            steps, error = dry.packaging_steps(fix, stub, bad,
                                               "0.2.0", env)
            self.assertIsNone(steps, bad)
            self.assertIn(bad[0], error)

    def test_completeness_floor_and_malformed_zip_rows_refused(self):
        def notes(rows):
            return "\n".join(f"| `{row}` | contents |"
                             for row in rows)

        full = ["crabbyfiles-0.2.0-setup.exe",
                "crabbyfiles-0.2.0-windows-x64.zip",
                "crabbyfiles-linux-x86_64.zip",
                "crabbyfiles-macos-arm64.zip",
                "SHA256SUMS.txt"]
        # Extra arches beside the floor still succeed: macOS
        # x86_64 next to arm64 is the #3285 shape.
        want, error = dry.expected_assets(
            notes(full + ["crabbyfiles-macos-x86_64.zip"]),
            "0.2.0", False)
        self.assertIsNone(error)
        self.assertIn("crabbyfiles-macos-x86_64.zip", want)
        self.assertEqual(len(want), 4)
        # Any single arch satisfies its platform's floor.
        want, error = dry.expected_assets(
            notes([row.replace("linux-x86_64", "linux-aarch64")
                   for row in full]), "0.2.0", False)
        self.assertIsNone(error)
        # A dropped platform row refuses by platform name
        # instead of shrinking the release green.
        for dropped in ("linux", "macos", "windows"):
            rows = [row for row in full if dropped not in row]
            want, error = dry.expected_assets(
                notes(rows), "0.2.0", False)
            self.assertIsNone(want, dropped)
            self.assertIn(dropped, error)
        rows = [row for row in full
                if "linux" not in row and "macos" not in row]
        want, error = dry.expected_assets(notes(rows), "0.2.0",
                                          False)
        self.assertIsNone(want)
        self.assertIn("linux", error)
        self.assertIn("macos", error)
        # Every captured row must match a known asset shape:
        # a mistyped row beside the correct rows refuses by
        # name instead of being silently dropped, whatever the
        # typo -- near-zip spellings, other archive shapes,
        # mistyped non-zip rows, a wrong-version setup row.
        for malformed in ("crabbyfiles-macos-x86_64.zip ",
                          "crabbyfiles-macos-x86_64.ZIP",
                          "crabbyfiles-macos-x86_64.zip.bak",
                          "crabbyfiles-macos-x86_64.zi",
                          "crabbyfiles-macos-x86_64.zp",
                          "crabbyfiles-macos-x86_64.izp",
                          "crabbyfiles-macos-x86_64\uff0ezip",
                          "crabbyfiles-macos-x86_64.z\u200bip",
                          "crabbyfiles-macos-x86_64.tar.gz",
                          "crabbyfiles-macos-x86_64.dmg",
                          "crabbyfiles-linux-x86_64.tar.xz",
                          "crabbyfiles-0.2.0-setup.EXE",
                          "crabbyfiles-0.2.0-setup.exe ",
                          "crabbyfiles-0.2.1-setup.exe",
                          "SHA256SUMS.txt "):
            want, error = dry.expected_assets(
                notes(full + [malformed]), "0.2.0", False)
            self.assertIsNone(want, malformed)
            self.assertIn(repr(malformed), error)
        # A repeated row refuses too, setup/SHA rows included.
        for repeated in ("crabbyfiles-macos-arm64.zip",
                         "crabbyfiles-0.2.0-setup.exe",
                         "SHA256SUMS.txt"):
            want, error = dry.expected_assets(
                notes(full + [repeated]), "0.2.0", False)
            self.assertIsNone(want, repeated)
            self.assertIn(repeated, error)
        # Row-shape escapes: a Markdown-valid row naming the
        # extra arch in an uncaptured shape refuses by name
        # instead of passing green unpromised, while optional
        # leading whitespace is captured as the row it is.
        want, error = dry.expected_assets(
            notes(full) + "\n | `crabbyfiles-macos-x86_64.zip`"
            " | contents |", "0.2.0", False)
        self.assertIsNone(error)
        self.assertIn("crabbyfiles-macos-x86_64.zip", want)
        for line in (
                "| crabbyfiles-macos-x86_64.zip | contents |",
                "| `crabbyfiles-macos-x86_64.zip` contents |",
                "crabbyfiles-macos-x86_64.zip | contents |",
                "| **crabbyfiles-macos-x86_64.zip** | contents |",
                "| ``crabbyfiles-macos-x86_64.zip`` | contents |",
                "| macOS | `crabbyfiles-macos-x86_64.zip` |"):
            want, error = dry.expected_assets(
                notes(full) + "\n" + line, "0.2.0", False)
            self.assertIsNone(want, line)
            self.assertIn("crabbyfiles-macos-x86_64.zip", error)
        # packaging_steps enforces the same floor and category
        # refusal on its own, so no caller can derive steps for
        # a platform-missing or mistyped promised set.
        fix, stub = Path("/fix"), Path("/fix/stub-bin/crabbyfiles")
        env = {"CRABBY_ALLOW_STUB_BINARIES": "1"}
        for bad, named in (
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-macos-arm64.zip"], "linux"),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip"], "macos"),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip",
                  "crabbyfiles-macos-x86_64.zip "],
                 "crabbyfiles-macos-x86_64.zip "),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip",
                  "crabbyfiles-macos-arm64.zip",
                  "crabbyfiles-macos-x86_64.ZIP"],
                 "crabbyfiles-macos-x86_64.ZIP"),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip",
                  "crabbyfiles-macos-arm64.zip",
                  "crabbyfiles-macos-x86_64.zi"],
                 "crabbyfiles-macos-x86_64.zi"),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip",
                  "crabbyfiles-macos-arm64.zip",
                  "crabbyfiles-macos-x86_64.tar.gz"],
                 "crabbyfiles-macos-x86_64.tar.gz"),
                (["crabbyfiles-0.2.0-windows-x64.zip",
                  "crabbyfiles-linux-x86_64.zip",
                  "crabbyfiles-macos-arm64.zip",
                  "crabbyfiles-0.2.0-setup.EXE"],
                 "crabbyfiles-0.2.0-setup.EXE"),
                (["crabbyfiles-0.2.0-setup.exe",
                  "crabbyfiles-0.2.0-setup.exe"],
                 "crabbyfiles-0.2.0-setup.exe")):
            steps, error = dry.packaging_steps(fix, stub, bad,
                                               "0.2.0", env)
            self.assertIsNone(steps, bad)
            self.assertIn(named, error)

    def test_timeout_is_fail_not_traceback_and_keep_prints_path(self):
        class FakeProc:
            stdout = io.BytesIO(b"")
            stderr = io.BytesIO(b"")
            returncode = None

            def wait(self, timeout=None):
                if timeout == 120:
                    raise subprocess.TimeoutExpired("sh", 120)
                return -9

            def kill(self):
                pass

        with mock.patch.object(dry.subprocess, "Popen",
                               return_value=FakeProc()):
            rc, out, err = self.run_main("--keep")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", err)
        self.assertIn("timed out", err)
        self.assertNotIn("Traceback", err)
        self.assertIn("fixture kept at", out)
        kept = out.rsplit("fixture kept at", 1)[1].strip()
        self.assertTrue(Path(kept).is_dir())
        shutil.rmtree(kept)

    def test_oserror_is_fail_not_traceback(self):
        with mock.patch.object(dry.subprocess, "Popen",
                               side_effect=OSError("no sh")):
            rc, out, err = self.run_main()
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", err)
        self.assertNotIn("Traceback", err)

    def test_fixture_copy_refuses_symlink_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "real.txt").write_text("real")
            (src / "escape.txt").symlink_to("/etc/passwd")
            with self.assertRaises(dry.DryRunError):
                dry.copy_tree_checked(src, root / "dst",
                                      dry._CopyBudget())
            with self.assertRaises(dry.DryRunError):
                dry.copy_file_checked(src / "escape.txt",
                                      root / "copy", dry._CopyBudget())

    def test_zip_content_assertions(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            linux = "crabbyfiles-linux-x86_64.zip"
            good = {
                "crabbyfiles": (b"bin", 0o755),
                "LICENSE": (b"mit", 0o644),
                "README.md": (b"readme", 0o644),
            }
            make_zip(dist / linux, good)
            self.assertIsNone(
                dry.check_zip_assets(dist, [linux], "0.2.0"))
            # Missing LICENSE.
            make_zip(dist / linux,
                     {k: v for k, v in good.items() if k != "LICENSE"})
            self.assertIn("LICENSE", dry.check_zip_assets(
                dist, [linux], "0.2.0"))
            # No exec bit on the binary.
            bad = dict(good, crabbyfiles=(b"bin", 0o644))
            make_zip(dist / linux, bad)
            self.assertIn("exec bit", dry.check_zip_assets(
                dist, [linux], "0.2.0"))
            # Escaping entry.
            bad = dict(good)
            bad["../evil"] = (b"x", 0o644)
            make_zip(dist / linux, bad)
            self.assertIn("escaping", dry.check_zip_assets(
                dist, [linux], "0.2.0"))
            # Not a zip at all.
            (dist / linux).write_bytes(b"not a zip")
            self.assertIn("not a readable zip", dry.check_zip_assets(
                dist, [linux], "0.2.0"))


    def test_zip_backslash_casefold_and_deep_copy_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp)
            linux = "crabbyfiles-linux-x86_64.zip"
            good = {
                "crabbyfiles": (b"bin", 0o755),
                "LICENSE": (b"mit", 0o644),
                "README.md": (b"readme", 0o644),
            }
            for extra in ("..\\..\\evil.exe", "C:\\evil.exe",
                          "license"):
                bad = dict(good)
                bad[extra] = (b"x", 0o644)
                make_zip(dist / linux, bad)
                self.assertIsNotNone(
                    dry.check_zip_assets(dist, [linux], "0.2.0"),
                    extra)
            # Deeply nested fixture: RecursionError before.
            deep = dist / "deep"
            path = deep
            for _ in range(80):
                path = path / "d"
            path.mkdir(parents=True)
            (path / "f.txt").write_text("x")
            with self.assertRaises(dry.DryRunError):
                dry.copy_tree_checked(deep, dist / "copy",
                                      dry._CopyBudget())
        rc, _out, err = self.run_main("--root", "")
        self.assertEqual(rc, 1)
        self.assertIn("must not be empty", err)


if __name__ == "__main__":
    unittest.main()
