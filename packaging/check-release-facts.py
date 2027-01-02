#!/usr/bin/env python3
"""Drift-check public release facts against source truth.

Guards the counts that silently stale between releases:
- README agent-catalog "N typed actions" vs the host-side
  catalog size asserted in crates/crabby-agent/tests/bus.rs.
- Draft release notes suite-catalog row claim vs
  packaging/suite-apps.tsv data rows.
- README exact screenshot count vs PNGs on disk under
  screenshots/ and the gallery header in screenshots/README.md,
  plus gallery index completeness: <img src> refs == disk
  exactly (no unindexed, dangling, or duplicate shots) and
  every gallery TOC count == that directory's PNG count.
- README "**N crates**" vs crate directories under crates/.
- Pre-release version claims (README, CHANGELOG header,
  RELEASE_CHECKLIST snapshot heading) vs crates/app version,
  and the checklist snapshot's screenshot/catalog/crate/suite
  counts vs source, so the snapshot cannot silently stale.
- ARCHITECTURE current-status counts (crates, screenshots,
  typed actions) and the draft-notes re-measure line (PNGs,
  catalog, suite rows, crates) vs the same source truth, and
  EVERY gallery header claim (the gallery carries stacked
  historical header paragraphs; pinning only the first let a
  later paragraph stale silently).
- Draft notes must stay labelled DRAFT / not published while
  no v0.2.0 tag claim is made (publishing is Roshan-gated;
  this checker never publishes anything).
- Every repo path backticked in the public docs (README,
  PACKAGING, DISTRO, CONTRIBUTING, RELEASE_CHECKLIST) exists,
  and every relative markdown link in them resolves, so a
  renamed script/doc cannot leave public docs pointing at
  nothing.
- GitHub templates (.github/ISSUE_TEMPLATE, PR template)
  point at the current crabbyfiles/crabbyfiles owner, their
  contact-link/doc targets exist, and issue-form field ids
  are unique (a stale pre-transfer owner link shipped once).
- GitHub repo URLs in the public docs (README badge/clone/
  releases links, CONTRIBUTING, SECURITY, CONTRIBUTORS, …)
  use the current owner, blob/tree main targets exist, and
  actions/workflows/<name> badge/link targets are real
  workflow files.
- Every relative markdown link in the root public docs and
  docs/*.md resolves, and every #anchor matches a heading in
  the target doc (fenced draft snippets exempt), so a renamed
  doc or reworded heading cannot silently break cross-links.
- LICENSE stays the full MIT text (grant, as-is, liability
  clauses) matching every crate's license field and the
  README/CONTRIBUTING license + copyright claims, and
  SECURITY.md keeps its private reporting route, scope, and
  no-telemetry claim.
- Exactly one screenshot-count claim per secondary site
  (README organized line, ARCHITECTURE bold claim, checklist
  snapshot, draft re-measure): a union-merge stacked pair
  fails even when one of the pair matches disk. Duplicate
  adjacent long lines in those docs (the same merge artifact
  class) and a second current claim stacked into the gallery
  header paragraph fail too.
- Registry-count honesty: the facade CATALOG_PIN in
  crates/crabby-agent/src/apps.rs vs the bus-asserted size;
  while they differ, README and ARCHITECTURE must state the
  count as unreconciled naming both numbers, and every
  facade-descriptor/pin claim must equal CATALOG_PIN.
  Neither doc may claim the ISO is boot-tested while
  docs/DISTRO.md records no green QEMU run observed yet.
- Latest-release honesty: ARCHITECTURE must state the
  latest published release as the v0.2.0 unsigned
  pre-release published 2026-12-19 (macOS arm64 +
  x86_64). Judged by positional inversion over rendered
  segments, not word lists: every segment after the
  claim anywhere in the doc, every segment before it in
  its section, and every heading must match a pinned
  segment exactly (whole segment, prefix included);
  elsewhere any segment carrying release/version/build/
  unsigned/arch/develop wording or a version-like token
  (v0.1.3, bare 0.1.3, v0-1-3) must be pinned. Visible
  but non-asserting contexts (footnote definitions,
  blockquotes, fenced/indented/inline code, pre/code
  elements, image alt text) never satisfy the claim
  but are judged for contradictions on the same
  positional/trigger rules; truly invisible contexts
  (comments, hidden/invisible-by-style elements judged
  by rendering category, closed dialog/details,
  noscript, retracted text, link titles) neither
  satisfy nor contradict. Anything else fails closed.
  Honest limits (spelled-out versions, framing prose
  in an earlier section, CSS-class hiding, inline
  hiding outside the judged rendering categories) are
  named at _PINNED_SEGMENT_TEXTS.
- ARCHITECTURE action counts in every form ("(N actions",
  "Registry N actions", typed actions), standalone-app count
  (apps/*/app.toml minus the core Files app), and direct /
  external dependency counts derived from the workspace
  manifests and Cargo.lock.
- README Settings page counts vs settings_core.rs, core-app
  count vs apps/*/app.toml, every crate count (total vs
  workspace framing), and exact (never floor "N+") screenshot
  claims.
- Download/verify presence: README Download, USER_GUIDE
  Install, and draft Downloads each name SHA256SUMS.txt, a
  verify command, the unsigned warning, and the three
  platform zip assets; PACKAGING carries the SHA256SUMS
  verify instruction and the suite group breakdown matching
  suite-apps.tsv; USER_GUIDE/PACKAGING version claims match
  the crate version with the unsigned warning present.
- False-green hardening: EVERY stacked claim is checked
  (not just the first match), source asserts/version/license
  must be unique and in their real section, suite-apps.tsv
  rows must be well-formed, referenced paths/links must stay
  inside the repo, checked files/screenshots must be regular
  non-symlink files, and substring lookalikes (asset.zip.bak,
  "not unsigned") do not satisfy download pins.

Round-26 depth: claims are read as rendered (HTML comments
stripped), screenshots must be valid PNGs (signature/IHDR/
IEND, not just *.png names), titled/angle/unquoted links
resolve, [dependencies.<name>] table-form deps count, and
source asserts inside strings/block comments do not count.
--root DIR runs the same check against a fixture tree for
packaging/test-checker-mutations.py.

Read-only. Exit 1 with one line per drift.
"""
import colorsys
import html
import math
import os
import unicodedata
import stat
import pathlib
import re
import sys
import time


MAX_READ_BYTES = 8 * 1024 * 1024


def _read_bounded(path, limit, head=False):
    """Read at most limit bytes from a regular file, refusing
    non-regular files (a fifo in the checked tree must not hang the
    checker) and files over the limit (proven by reading limit+1
    bytes, not by trusting metadata)."""
    # O_NOFOLLOW: a symlinked README/manifest pointing at a
    # hand-tuned file outside the repo must not launder claims.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"refusing to read non-regular file: {path}")
        chunks, total = [], 0
        while total < limit + (0 if head else 1):
            chunk = os.read(fd, min(65536, limit + (0 if head else 1) - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if not head and total > limit:
            raise OSError(f"file exceeds {limit} bytes: {path}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_text_bounded(path, errors="strict"):
    return _read_bounded(path, MAX_READ_BYTES).decode("utf-8", errors)


def read_md_bounded(path):
    """Markdown as rendered: HTML comments are not visible
    claims. A correct count parked in <!-- ... --> while the
    visible text went stale (or vanished) used to satisfy
    every claim pin that searched the raw file. An unclosed
    comment hides everything to EOF, as rendered. Single
    pass with str.find: a regex rescan from every "<!--"
    opener is quadratic on an unclosed-comment flood."""
    text = read_text_bounded(path)
    pieces = []
    index = 0
    while True:
        start = text.find("<!--", index)
        if start == -1:
            pieces.append(text[index:])
            return "".join(pieces)
        pieces.append(text[index:start])
        close = text.find("-->", start + 4)
        if close == -1:
            return "".join(pieces)
        index = close + 3


def read_bytes_bounded(path):
    return _read_bounded(path, MAX_READ_BYTES)


def read_head_bounded(path, count):
    return _read_bounded(path, count, head=True)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _assert_values(text, pattern):
    """Distinct values of a source assert, ignoring matches
    commented out on their line (a commented stale assert
    before the real one used to win the first-match search),
    inside /* */ block comments, or inside string literals
    (an assert quoted in a string was laundered as the
    source-truth count after the real assert was removed)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r'r#".*?"#', '""', text, flags=re.S)
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    values = set()
    for m in re.finditer(pattern, text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        if "//" in text[line_start:m.start()]:
            continue
        values.add(_num(m.group(1)))
    return values


def catalog_size(root):
    bus = read_text_bounded((root / "crates/crabby-agent/tests/bus.rs"))
    values = _assert_values(
        bus, r"assert_eq!\(reg\.descriptors\(\)\.len\(\), (\d+)\)")
    # Contradictory asserts are not a source truth to pin to.
    return values.pop() if len(values) == 1 else None


def facade_catalog_pin(root):
    """CATALOG_PIN in crates/crabby-agent/src/apps.rs, or
    None when the file is absent (self-test fixtures) or the
    pin is missing/contradictory."""
    path = root / "crates/crabby-agent/src/apps.rs"
    if not path.exists():
        return None
    values = _assert_values(
        read_text_bounded(path),
        r"const CATALOG_PIN: usize = (\d[\d_]*);")
    return values.pop() if len(values) == 1 else None


def registry_honesty_problems(root, size):
    """The facade catalog pin and the bus-asserted registry
    size diverged (facade 1318 vs bus/host/ttev 1295) while
    ARCHITECTURE stated 1295 as settled. While they differ,
    README and ARCHITECTURE must say unreconciled and name
    both numbers; facade claims must equal the pin. Also
    guards the ISO boot claim: DISTRO.md records no green
    QEMU run observed yet, so boot-tested must not appear
    in README/ARCHITECTURE until that record changes."""
    problems = []
    pin = facade_catalog_pin(root)
    if pin is None and (root / "crates/crabby-agent/src/apps.rs").exists():
        # Fail closed, mirroring catalog_size: an existing
        # apps.rs with a missing/contradictory pin must not
        # silently skip every pin check below.
        problems.append(
            "facade CATALOG_PIN missing or contradictory in "
            "crates/crabby-agent/src/apps.rs")
    docs = {}
    for label, rel in (("README", "README.md"),
                       ("ARCHITECTURE", "docs/ARCHITECTURE.md")):
        path = root / rel
        if path.exists():
            docs[label] = read_md_bounded(path)
    for label, text in docs.items():
        if "boot-tested" in text.lower():
            problems.append(
                f"{label} claims the ISO is boot-tested; "
                "docs/DISTRO.md records no green QEMU run "
                "observed yet")
        if pin is not None:
            for pattern in (r"([0-9][0-9,]{0,11}) facade descriptors",
                            r"facade (?:catalog )?pin ([0-9][0-9,]{0,11})"):
                for n in re.findall(pattern, text):
                    if _num(n) != pin:
                        problems.append(
                            f"{label} claims {n} facade "
                            f"descriptors, CATALOG_PIN is {pin}")
    if pin is not None and size is not None and pin != size:
        for label, text in docs.items():
            named = all(
                re.search(rf"\b{n:,}\b|\b{n}\b", text)
                for n in (pin, size))
            if "unreconciled" not in text.lower() or not named:
                problems.append(
                    f"{label} does not state the registry "
                    f"count as unreconciled naming both "
                    f"facade pin {pin} and bus size {size}")
    return problems


_CONFUSABLES = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0443": "y",
    "\u0445": "x", "\u0456": "i", "\u0458": "j",
    "\u0455": "s", "\u04bb": "h", "\u03b1": "a",
    "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c7": "x", "\u03bd": "v",
    "\u03ba": "k", "\u03bc": "u",
})

# Latest-release honesty, judged by structural inversion
# over segments, not by vocabularies. Review rounds of
# finite word lists (contradiction tokens, trigger
# synonyms, abbreviation lists, confusable letters) each
# leaked the same-class neighbour word, and bounding the
# inversion to the claim's block leaked the neighbour
# paragraph. So the judgement is positional, not lexical:
#
# - Every segment AFTER the canonical claim, anywhere in
#   the doc (any paragraph, list item, heading, or table
#   row), must match a pinned segment EXACTLY. A pronoun
#   retraction ("It was yanked."), a signing/architecture/
#   availability reversal, or a stacked second claim in a
#   later block is simply an unpinned segment and fails.
# - Every segment BEFORE the claim in the claim's section
#   (from the nearest preceding heading, or the start of
#   the doc when there is none) must be pinned too, and
#   every heading anywhere must be pinned: headings and
#   section prose are what frame the claim, so "The
#   following statement is false." or a "Do not believe
#   this" heading cannot frame it unjudged.
# - Anywhere else (earlier sections), a segment is judged
#   when it carries a trigger: release/version/build/
#   unsigned/arch/develop/unreleased wording, or a
#   version-like token in any spelling the tokenizer
#   keeps together -- v-prefixed or bare dotted
#   (v0.1.3, 0.1.3), or a hyphen/underscore/spaced
#   numeric triple (v0-1-3) -- so the noun in
#   "Latest download is 0.1.3." does not matter.
# - A claim parked where a reader does not see it as the
#   doc's assertion never satisfies the guard. Two tiers:
#   visible-but-non-asserting contexts (footnote
#   definitions, blockquotes, fenced/indented/inline
#   code, pre/code/textarea elements, image alt text in
#   inline/reference/collapsed/shortcut form, and rendered
#   form-control/attribute text -- a select's shown option
#   (selected, default-first, or every option of a listbox)
#   and option/optgroup labels, an input's shown value or
#   placeholder, an iframe's srcdoc document) cannot
#   satisfy the claim but ARE judged for contradictions
#   on the same positional/trigger rules above, so a
#   visible "It was yanked." in a footnote, quote, code
#   block, or alt text after the claim fails unless
#   pinned deliberately; truly invisible contexts
#   (HTML comments closed or unclosed to EOF,
#   script/style/template/noscript/head/title, fallback
#   content of replaced/embedded elements and other
#   not-rendered element states, hidden, aria-hidden, or
#   invisible-by-style elements nested included (judged
#   on entity-decoded attribute values), a closed
#   <dialog>, an unshown popover, a closed <details>
#   except its first <summary> child, link
#   destinations/titles, and retracted text
#   ~~strikethrough~~/<del>/<s>) neither satisfy nor
#   contradict. Invisible-by-style is judged by
#   rendering category over the effective inline
#   declarations, not by spelling list: removal
#   (display/visibility), transparency (opacity and
#   alpha channels parsed generically in any color
#   function or hex length, filter opacity), zero size
#   (font-size/zoom, zero box with clipped overflow,
#   clip/clip-path zero area), degenerate transform
#   (zero scale factor, singular matrix, edge-on
#   rotateX/rotateY), far off-screen displacement
#   (positioned offsets, text-indent, margins,
#   translate; logical properties folded to physical
#   under the declared or inherited direction, CSS
#   identifier/value escapes decoded, !important parsed
#   as CSS does, and a declaration whose value cannot
#   be a value of its property -- grammar shape
#   included: function arity, required percentage/angle
#   component types, known units, keyword arity --
#   dropped as a browser drops it), inherited judged
#   properties tracked down the element stack
#   (visibility, color/text-fill, font-size with
#   relative sizes resolved against the inherited size
#   so 2em of zero is zero, direction, text-indent,
#   color-scheme, and the backdrop surface composited
#   from background layers over ancestors, so a child
#   override renders while display/opacity ancestors
#   stay absolute), and text color equal to that
#   backdrop in some scheme a reader could be in -- by
#   computed color across spellings and spaces
#   (named/hex/rgb/hsl/lab/oklch/color()/relative/
#   color-mix/light-dark, a declared color-scheme
#   selecting its branch and an undeclared either
#   branch matching), by identical normalized spelling
#   or currentColor where no computation is needed, by
#   a gradient whose stops all match after alpha
#   composition through the layers beneath, or failing
#   closed when a present text/background pair cannot
#   be computed or ruled out.
#   Judged values computed by CSS
#   math functions (min/max/clamp and kin, color-mix
#   alpha) are evaluated by magnitude and type-checked
#   (mixed number/length math is an invalid declaration
#   browsers drop, so it never hides; length-percentage
#   mixes stay valid); unjudgeable math in a judged
#   value fails closed, as do unjudged clip functions
#   (path()/url()/shape()) and zero-area clip geometry
#   (either ellipse radius, collinear polygon).
#
# Anything else fails closed and a human updates the pin
# deliberately in the same change that rewords the doc;
# that includes edits to the status table after the
# claim, which is the price of judging the whole tail.
# Honest limits: a spelled-out version ("zero point one
# point three") and a bare hyphenated triple (0-1-3,
# token-identical to a date plus a count) carry no
# version-like token and are judged only positionally
# (after the claim / in its section); framing prose in
# an earlier section,
# separated from the claim by a heading, is judged only
# when triggered (the heading itself is always pinned);
# hiding via a CSS class is not judged (no stylesheet is
# read), only inline style/hidden/aria-hidden; inline
# hiding outside the judged rendering categories is
# likewise not judged -- var()/env() values, calc()
# arithmetic beyond a single term, masks, stacking
# behind an opaque background, color matching a page
# background not declared inline on the element or an
# ancestor, offsets
# that are off-screen only on a small viewport, and
# transforms other than zero-scale/singular/edge-on/
# far-translate; and single-tilde strikethrough is not
# GFM and is read as literal text. The canonical
# segment is the published
# record: latest published release is the v0.2.0 unsigned
# pre-release published 2026-12-19 (macOS arm64 + x86_64).
_CANONICAL_SEGMENT = tuple(
    "latest published release is the v0.2.0 unsigned pre "
    "release published 2026 12 19 macos arm64 x86 64"
    .split())
_PINNED_SEGMENT_TEXTS = (
    # Triggered segments elsewhere in ARCHITECTURE.
    "neither is built by the app build or shipped",
    "build scripts no ui frameworks webview",
    ("62 in the default shipped tree is named at its exact "
     "version in the ci allowlist and covered by in the "
     "same workflow"),
    ("binary size single file small 11.8 mib release "
     "explorer binary 12 342 232 b"),
    # Every heading (headings frame what follows).
    "architecture",
    "crate map",
    "engine shared by explorer suite and shell",
    "explorer",
    "suite apps",
    "shell layer and system surfaces",
    "system tools",
    "agent native semantic api",
    "dependency policy",
    "budgets",
    "current status honest",
    # Pre-claim segments in the claim's section.
    ("workspace 52 crates 51 workspace quarantined tls "
     "rustls 3 241 screenshots in agent registry at 1295 "
     "typed actions asserted by the bus host ttev "
     "registries facade catalog pin 1 318 descriptors "
     "unreconciled neither figure settled 1292 measured "
     "recount 2026 12 19 integrator landing 1 2026 12 22 1 "
     "2026 12 22"),
    "catalog pin test in",
    "green",
    # Every segment after the canonical claim, anywhere
    # in the doc (status paragraph, table, closing lines).
    "unsigned unnotarized",
    ("historical 2026 12 16 snapshot superseded not a "
     "current count 528k lines of rust 2 878 tests green"),
    ("the 296 components 53 280 planning sub tasks figure "
     "is likewise a superseded historical scope "
     "denominator not a current plan count or a completion "
     "claim"),
    "windows runs on real hardware",
    "macos runs in ci on apple silicon",
    "live detail",
    "area status",
    ("linux x11 app window input clipboard xdnd drag out "
     "working screenshot simulated input verified"),
    ("explorer features 4 views dual pane ops queue "
     "terminal settings wizard tags shelf git badges "
     "properties implemented in app core vm verified"),
    ("search persistent index content search collections "
     "working"),
    "home root only no ocr no live watching",
    ("archives zip tar gzip xz bzip2 zstd 7z rar5 stored "
     "browse compress extract in app"),
    "rar compressed entries unsupported",
    ("nearby sharing mdns pin qr noise encrypted trusted "
     "devices localhost e2e unit tested"),
    "real two device lan test pending udp blocked in vm",
    "network smb2 3 webdav ftp sftp ssh http s tls 1.3 x",
    "509 chains implemented",
    ("sftp verified vs real openssh sshd smb signing cmac "
     "gmac hmac 3.1.1 preauth smb3 encryption ccm gcm mock "
     "e2e ms vectors https openssl e2e"),
    "smb kerberos aes 256 nfs pending",
    ("windows win32 backend shell integration runs on real "
     "windows 11 hardware views preview quick look context "
     "menus gpu compositing verified"),
    ("double click single instance title flat 33 mb "
     "working set proven in windows ci"),
    "large profile indexer ram retest pending",
    "thumbnail preview com dll ships with installer zip",
    ("preview handler implemented ipreviewhandler "
     "iinitializewithstream file iobjectwithsite "
     "iolewindow visuals not yet verified on real windows"),
    ("embedded terminal uses conpty dynamically loaded 10 "
     "1809 with powershell by default windows powershell "
     "cmd also not yet real hardware verified"),
    ("wayland client shm input data device mock compositor "
     "verified"),
    "real compositor untested",
    "no fractional scaling ime",
    ("text shaping bidi fallback variable fonts "
     "implemented"),
    "indic arabic typographic completeness ime pending",
    "gpu vulkan vulkan quad compositing of the full ui",
    "gpu compositing verified on real windows iris xe",
    "cpu painter is the always works fallback",
    "no direct3d backend yet",
    "accessibility at spi runtime server",
    "orca verification windows uia pending",
    ("i18n rtl wasm plugins 7 languages main chrome rtl "
     "mirroring"),
    "sandboxed plugin runtime live verified",
    ("updates crash session signed update mechanism no "
     "server yet crash log session restore"),
    ("android companion kotlin skeleton source only never "
     "compiled"),
    ("macos cocoa backend runs in ci on apple silicon full "
     "tests gui smoke"),
    "unsigned via",
    "real mac retina gatekeeper finder checks pending",
    "suite apps 18 standalone apps",
    ("19 core apps including files see crate map in tree "
     "on shared engine screenshot verified light dark "
     "glass"),
    ("depth varies by app not yet a daily driver suite on "
     "real hardware"),
    ("shell layer settings control panel in tree taskbar "
     "launcher notifications quick settings search widgets "
     "wm lock login previews"),
    ("vm screenshot verified not a replacement session on "
     "real hardware yet"),
    ("agent semantic api registry count unreconciled "
     "facade pin 1 318 descriptors"),
    ("bus host ttev assert 1295 typed actions deny by "
     "default host sessions confirmation tokens mcp ipc "
     "audit undo"),
    "security findings tracked there",
    ("distro spin installer debian live iso prototype qemu "
     "boot test wired in ci manual dispatch with no green "
     "run observed yet"),
    ("installer prototype is dry run only never writes "
     "disks"),
    ("compatibility proton wine vm detection dry run "
     "launch seamless vm plans"),
    "no real proton wine vm launch verified yet",
    ("rust kernel quarantined research excluded from "
     "workspace"),
    "long term not a shipped os",
    "code signing store packaging license unsigned builds",
    "signing undecided pending",
    "live status",
    "plan",
    "spec",
)
_PINNED_SEGMENTS = frozenset(
    [_CANONICAL_SEGMENT]
    + [tuple(text.split()) for text in _PINNED_SEGMENT_TEXTS])
# Visible-but-non-asserting segments pinned deliberately:
# the inline-code spans in ARCHITECTURE that sit in/after
# the claim's section or carry a trigger elsewhere (the
# `--version` proxy in the budgets table). Kept in a
# separate set so pinning a code span never licenses the
# same words as the doc's own assertion; a non-asserting
# segment may match either set, an asserting segment
# only _PINNED_SEGMENTS.
_PINNED_NONASSERTING_TEXTS = (
    "version",
    "screenshots",
    "search explain query",
    "files folder customization",
    "crates crabby agent src apps rs",
    "packaging check release facts py",
    "docs tracker md",
    "crabby shell dll",
    "pwsh",
    "app",
    "packaging macos make app sh",
    "screenshots apps",
    "docs agent api matrix md",
    "docs distro md",
    "crabby compat",
    "research kernel",
    "docs plan md",
    "docs spec blueprint md",
    "docs spec features md",
)
_PINNED_NONASSERTING_SEGMENTS = frozenset(
    tuple(text.split())
    for text in _PINNED_NONASSERTING_TEXTS)
_SEGMENT_TRIGGERS = frozenset((
    "release", "releases", "version", "versions",
    "build", "builds", "unsigned", "arm64", "x86",
    "unreleased"))
# A version-like token triggers judgement whatever noun
# carries it: v-prefixed dotted (v0.1.3, v0.2), or bare
# dotted with at least three components (0.1.3; a bare
# two-component decimal like 11.8 is a measurement, not
# a version claim). The hyphenated/spaced triple form is
# judged on the token sequence in _segment_triggered.
_VERSION_TOKEN = re.compile(
    r"(?:v\d+(?:\.\d+)+|\d+(?:\.\d+){2,})")


def _segment_triggered(segment):
    for index, token in enumerate(segment):
        if token in _SEGMENT_TRIGGERS \
                or token.startswith("develop") \
                or _VERSION_TOKEN.fullmatch(token):
            return True
        # Hyphen/underscore/spaced version triple
        # (v0-1-3): a v-prefixed short numeric token
        # followed by two short numeric tokens. The bare
        # form (0-1-3) is not judged on tokens alone: a
        # date followed by a count (2026 12 14, 12 direct)
        # and a grouped byte count (19 484 784) are the
        # same token shape in the real doc, so bare
        # triples would false-positive on honest prose;
        # they are a named residual, judged only
        # positionally like spelled-out versions.
        if index + 2 < len(segment) \
                and token.startswith("v") \
                and token[1:].isdigit() \
                and len(token) <= 3 \
                and segment[index + 1].isdigit() \
                and len(segment[index + 1]) <= 3 \
                and segment[index + 2].isdigit() \
                and len(segment[index + 2]) <= 3:
            return True
    return False


# Element tiers for the latest-release guard. Invisible
# tags are never rendered as the doc's text: non-rendered
# elements, retracted del/s, fallback content of replaced/
# embedded elements (canvas/iframe/video/audio/object/
# applet -- a supporting browser shows the element, not
# its children; an iframe's srcdoc document is rendered
# and is judged as a non-asserting carrier in the
# scanner, as are a select's shown option and
# option/optgroup labels and an input's shown value or
# placeholder), form-control content that is not shown
# page text (datalist, unshown options), ruby fallback
# rp, and SVG definition/descriptive content (desc,
# metadata, defs, symbol, gradients, pattern, marker,
# clipPath, mask, filter). Non-asserting tags render
# visibly but as quoted/literal content, so they are
# judged for contradictions without satisfying the claim.
# Element state that is not rendered until shown (closed
# dialog, popover, closed details except its first
# summary) is judged in _tag_effect, not by tag alone.
_INVISIBLE_TAGS = frozenset((
    "script", "style", "template", "noscript", "head",
    "title", "del", "s", "canvas", "iframe", "video",
    "audio", "object", "applet", "datalist", "select",
    "option", "optgroup", "rp", "noframes", "noembed",
    "desc", "metadata", "defs", "symbol", "marker",
    "pattern", "clippath", "mask", "filter",
    "lineargradient", "radialgradient"))
# Literal-content elements: content is scanned verbatim
# to the matching close tag, never as markdown/HTML.
_LITERAL_TAGS = frozenset(("pre", "code", "textarea"))
# Block-level elements separate segments as rendered, so
# summary/dialog/details text does not merge into the
# prose segment around it.
_BLOCK_TAGS = frozenset((
    "address", "article", "aside", "blockquote", "details",
    "dialog", "div", "dl", "fieldset", "figcaption",
    "figure", "footer", "form", "h1", "h2", "h3", "h4",
    "h5", "h6", "header", "hr", "li", "main", "nav", "ol",
    "p", "section", "summary", "table", "td", "th", "tr",
    "ul"))
_VOID_TAGS = frozenset((
    "area", "base", "br", "col", "embed", "hr", "img",
    "input", "link", "meta", "param", "source", "track",
    "wbr"))
# Bounds that keep the stripping scan linear: a construct
# whose closer is not found inside its window counts as
# unclosed, and past a small count of those the scan
# fails closed instead of rescanning from every opener
# (the regex version was quadratic on "<a" / "[" floods).
_MAX_UNCLOSED_CONSTRUCTS = 32
_MAX_BRACKET_SPAN = 2000
_MAX_INLINE_SPAN = 8192
_SPECIAL_CONSTRUCT = re.compile(
    r"<!--|~~|!\[|\[|`+|</?[a-zA-Z]|[\x01-\x04]")

_CSS_LENGTH = re.compile(
    r"([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)"
    r"([a-z%]*)$")
# Approximate px per unit, for far-off-screen judgement
# only; the threshold is orders of magnitude past any
# viewport, so unit precision does not matter.
_CSS_UNIT_PX = {
    "px": 1.0, "em": 16.0, "rem": 16.0, "pt": 4.0 / 3,
    "pc": 16.0, "in": 96.0, "cm": 37.8, "mm": 3.78,
    "q": 0.945, "ch": 8.0, "ex": 8.0, "vh": 10.0,
    "vw": 10.0, "vmin": 10.0, "vmax": 10.0, "svh": 10.0,
    "svw": 10.0, "lvh": 10.0, "lvw": 10.0, "dvh": 10.0,
    "dvw": 10.0, "cap": 11.0, "ic": 16.0, "lh": 19.0,
    "rex": 8.0, "rch": 8.0, "rcap": 11.0, "ric": 16.0,
    "rlh": 19.0, "vi": 10.0, "vb": 10.0, "svi": 10.0,
    "svb": 10.0, "svmin": 10.0, "svmax": 10.0,
    "lvi": 10.0, "lvb": 10.0, "lvmin": 10.0,
    "lvmax": 10.0, "dvi": 10.0, "dvb": 10.0,
    "dvmin": 10.0, "dvmax": 10.0, "mozmm": 3.78, "cqw": 10.0,
    "cqh": 10.0, "cqi": 10.0, "cqb": 10.0,
    "cqmin": 10.0, "cqmax": 10.0,
}


# CSS math functions are evaluated generically (min/max/
# clamp and the other math functions), not by spelling:
# a judged value that hides behind math is judged by
# its computed magnitude, and math that cannot be judged
# (mixed incompatible units, domain errors, nesting past
# a small bound) fails closed as _UnjudgedCssMath, a
# ValueError the guard reports as a clean problem --
# hostile nesting must never traceback or stall. The
# named honest limit stays: var()/env() evaluate to
# None (unjudged), wherever they appear inside math;
# calc() arithmetic is judged as an expression.
_MAX_CSS_MATH_DEPTH = 32
_CSS_MATH_FUNCTIONS = frozenset((
    "min", "max", "clamp", "abs", "sign", "round",
    "sqrt", "pow", "hypot", "mod", "rem", "sin", "cos",
    "tan", "asin", "acos", "atan", "atan2", "log", "exp"))
_CSS_ANGLE_DEG = {
    "deg": 1.0, "grad": 0.9, "turn": 360.0,
    "rad": 180.0 / math.pi,
}


class _UnjudgedCssMath(ValueError):
    """CSS math in a judged value that cannot be judged;
    the guard fails closed on it."""


def _css_unescape(value):
    """Decode CSS escapes as the CSS tokenizer does: a
    backslash plus 1-6 hex digits (and one optional
    whitespace terminator) is that code point, a
    backslash plus any other character is that
    character, so display:n\\6fne, opacit\\79:0 and
    opacity:\\30 read as the declarations a browser
    applies. One linear pass; an escaped newline is a
    line continuation, NUL/surrogate/out-of-range code
    points become U+FFFD."""
    if "\\" not in value:
        return value
    pieces, index, end = [], 0, len(value)
    while index < end:
        ch = value[index]
        if ch != "\\":
            pieces.append(ch)
            index += 1
            continue
        index += 1
        if index >= end:
            pieces.append("\ufffd")
            break
        ch = value[index]
        if ch in "\r\n\f":
            if ch == "\r" and index + 1 < end \
                    and value[index + 1] == "\n":
                index += 1
            index += 1
            continue
        if ch in "0123456789abcdefABCDEF":
            start = index
            while index < end and index - start < 6 \
                    and value[index] in \
                    "0123456789abcdefABCDEF":
                index += 1
            code = int(value[start:index], 16)
            if index < end and value[index] in " \t\r\n\f":
                if value[index] == "\r" \
                        and index + 1 < end \
                        and value[index + 1] == "\n":
                    index += 1
                index += 1
            if code == 0 or code > 0x10FFFF \
                    or 0xD800 <= code <= 0xDFFF:
                pieces.append("\ufffd")
            else:
                pieces.append(chr(code))
            continue
        pieces.append(ch)
        index += 1
    return "".join(pieces)


# A math value whose argument types cannot combine
# (number with length/percentage/angle, length with
# angle, ...): the declaration is invalid and browsers
# drop it, so it must never judge an element invisible.
# Distinct from None (unjudged: var()/env(), the
# named honest limit) and from
# _UnjudgedCssMath (valid but unjudgeable magnitude,
# which fails closed).
_CSS_INVALID = object()
_CSS_NON_LENGTH_UNITS = frozenset((
    "s", "ms", "hz", "khz", "dpi", "dpcm", "dppx", "x",
    "fr"))
# Every length unit CSS defines: absolute, font-relative
# (including the root-relative r* forms), viewport
# (small/large/dynamic variants of each axis), and
# container-query units. A dimension in any other unit
# (12quux) is not a length at all: the declaration is
# invalid and a browser drops it, so it must never
# displace an earlier hiding declaration.
_CSS_LENGTH_UNITS = frozenset((
    "px", "cm", "mm", "q", "in", "pt", "pc", "mozmm",
    "em", "rem", "ex", "rex", "ch", "rch", "cap", "rcap",
    "ic", "ric", "lh", "rlh",
    "vw", "vh", "vi", "vb", "vmin", "vmax",
    "svw", "svh", "svi", "svb", "svmin", "svmax",
    "lvw", "lvh", "lvi", "lvb", "lvmin", "lvmax",
    "dvw", "dvh", "dvi", "dvb", "dvmin", "dvmax",
    "cqw", "cqh", "cqi", "cqb", "cqmin", "cqmax"))
_CSS_KNOWN_UNITS = _CSS_LENGTH_UNITS | frozenset((
    "%", "deg", "grad", "rad", "turn")) \
    | _CSS_NON_LENGTH_UNITS


def _css_category(unit):
    """The CSS value type of a parsed unit: number,
    percentage, length, angle, or the unit itself for
    time/frequency/resolution/flex types. An unknown
    unit keeps its own name as its category, so it
    matches no judged type and the declaration carrying
    it is dropped as a browser drops it."""
    if unit in ("", "number"):
        return "number"
    if unit == "%":
        return "percentage"
    if unit == "length-percentage":
        return "length-percentage"
    if unit in ("deg", "grad", "rad", "turn"):
        return "angle"
    if unit in ("s", "ms"):
        return "time"
    if unit in ("hz", "khz"):
        return "frequency"
    if unit in ("dpi", "dpcm", "dppx", "x"):
        return "resolution"
    if unit in _CSS_LENGTH_UNITS:
        return "length"
    return unit


# Possessive quantifiers: a flood of bare digits (the
# decoded escape flood) must not backtrack digit by
# digit looking for a unit that is not there.
_DIMENSION_TOKEN = re.compile(
    r"(?<![\w-])[+-]?(?:\d++\.?\d*+|\.\d++)"
    r"(?:[eE][+-]?\d++)?([a-z%]+)")


def _has_unknown_unit(value):
    """A dimension token in a unit CSS does not define,
    outside quoted strings, url(...) targets, and hex
    colors (whose digits are not dimensions). Such a
    token anywhere in a judged value -- including inside
    calc() arithmetic the magnitude evaluator cannot
    judge -- makes the declaration invalid."""
    if not any(ch.isdigit() for ch in value):
        return False  # no dimension token at all
    value = re.sub(r"\"[^\"]*\"|'[^']*'", "", value)
    value = re.sub(r"url\([^)]*\)", "", value)
    value = re.sub(r"#[0-9a-f]+", "", value)
    for match in _DIMENSION_TOKEN.finditer(value):
        if match.group(1) not in _CSS_KNOWN_UNITS:
            return True
    return False


def _css_unwrap_calc(value):
    """calc(<single term>) unwraps to its term; calc()
    arithmetic beyond that is a named honest limit and
    simply fails to parse as a term. Index-based, so a
    calc() nest thousands deep unwraps in linear time
    (slicing the string per level was quadratic)."""
    lo, hi = 0, len(value)
    while value[lo:lo + 5] == "calc(" and hi > lo \
            and value[hi - 1] == ")":
        lo += 5
        hi -= 1
        while lo < hi and value[lo].isspace():
            lo += 1
        while hi > lo and value[hi - 1].isspace():
            hi -= 1
    return value[lo:hi]


# Math values are carried internally as (magnitude,
# unit, percent): percent is None except for a
# length-percentage, whose magnitude is its length
# component in px and percent its percentage
# component, so calc(100% - 10px) keeps both parts
# and its sign is known only when they agree.
_CSS_TIME_S = {"s": 1.0, "ms": 0.001}
_CSS_FREQ_HZ = {"hz": 1.0, "khz": 1000.0}
_CSS_RES_DPI = {"dpi": 1.0, "dpcm": 2.54,
                "dppx": 96.0, "x": 96.0}


def _math_category(unit):
    if unit == "length-percentage":
        return "length-percentage"
    return _css_category(unit)


def _math_external(part):
    """An internal math value as the (magnitude, unit)
    pair callers judge: a length-percentage collapses
    to its one nonzero component, keeps a sign-known
    magnitude when both components agree in sign, and
    carries NaN when they disagree (its sign, and so
    zero/nonnegative judgement, depends on the basis;
    type judgement still reads length-percentage)."""
    if part is None or part is _CSS_INVALID:
        return part
    magnitude, unit, percent = part
    if unit != "length-percentage":
        return magnitude, unit
    if percent == 0:
        return magnitude, "px"
    if magnitude == 0:
        return percent, "%"
    if (magnitude > 0) == (percent > 0):
        return magnitude + percent, "length-percentage"
    return float("nan"), "length-percentage"


def _math_components(part):
    """(length px, percent) components of a length,
    percentage, or length-percentage value."""
    magnitude, unit, percent = part
    if unit == "length-percentage":
        return magnitude, percent
    if unit == "%":
        return 0.0, magnitude
    return magnitude, 0.0


def _math_sign(part):
    """-1/0/1 sign of a math value, or None when a
    length-percentage's components disagree."""
    magnitude, unit, percent = part
    if unit == "length-percentage":
        if magnitude == 0 and percent == 0:
            return 0
        if magnitude >= 0 and percent >= 0:
            return 1
        if magnitude <= 0 and percent <= 0:
            return -1
        return None
    return (magnitude > 0) - (magnitude < 0)


def _math_add(left, right, sign):
    if left is _CSS_INVALID or right is _CSS_INVALID:
        return _CSS_INVALID
    if left is None or right is None:
        return None
    categories = {_math_category(left[1]),
                  _math_category(right[1])}
    if categories <= {"length", "percentage",
                      "length-percentage"}:
        l_len, l_pct = _math_components(left)
        r_len, r_pct = _math_components(right)
        return (l_len + sign * r_len,
                "length-percentage",
                l_pct + sign * r_pct)
    if len(categories) == 1:
        return (left[0] + sign * right[0], left[1], None)
    return _CSS_INVALID


def _math_scale(part, factor):
    magnitude, unit, percent = part
    if unit == "length-percentage":
        return (magnitude * factor, unit,
                percent * factor)
    return magnitude * factor, unit, None


def _math_mul(left, right):
    if left is _CSS_INVALID or right is _CSS_INVALID:
        return _CSS_INVALID
    if left is None or right is None:
        return None
    if _math_category(left[1]) == "number":
        return _math_scale(right, left[0])
    if _math_category(right[1]) == "number":
        return _math_scale(left, right[0])
    return _CSS_INVALID


def _math_div(left, right):
    if left is _CSS_INVALID or right is _CSS_INVALID:
        return _CSS_INVALID
    if left is None or right is None:
        return None
    if _math_category(right[1]) != "number":
        return _CSS_INVALID
    if right[0] == 0:
        raise _UnjudgedCssMath(
            "CSS math divides by zero in a judged "
            "value; failing closed")
    return _math_scale(left, 1.0 / right[0])


def _eval_math_function(name, args, strategy="nearest"):
    """A CSS math function over internal values, judged
    by arity and argument types as CSS math requires:
    same-type arguments (length-percentage the one
    compatible mix), number-only sqrt/pow/log/exp and
    inverse trig, number-or-angle trig. A malformed
    call (wrong arity, mixed types) is _CSS_INVALID, a
    declaration a browser drops; a valid call whose
    magnitude cannot be computed (domain error, zero
    interval/divisor, non-finite result) raises
    _UnjudgedCssMath and fails closed. An argument
    resting on var()/env() makes the result unjudged
    (None), but known arguments are still type-checked
    against each other."""
    if any(arg is _CSS_INVALID for arg in args):
        return _CSS_INVALID
    arity = {
        "min": (1, None), "max": (1, None),
        "hypot": (1, None), "clamp": (3, 3),
        "abs": (1, 1), "sign": (1, 1), "sqrt": (1, 1),
        "exp": (1, 1), "sin": (1, 1), "cos": (1, 1),
        "tan": (1, 1), "asin": (1, 1), "acos": (1, 1),
        "atan": (1, 1), "pow": (2, 2), "atan2": (2, 2),
        "mod": (2, 2), "rem": (2, 2), "log": (1, 2),
        "round": (1, 2),
    }
    low, high = arity[name]
    if len(args) < low or high is not None \
            and len(args) > high:
        return _CSS_INVALID
    known = [arg for arg in args if arg is not None]
    categories = [_math_category(arg[1]) for arg in known]
    if name in ("sqrt", "pow", "log", "exp",
                "asin", "acos", "atan"):
        if any(cat != "number" for cat in categories):
            return _CSS_INVALID
    elif name in ("sin", "cos", "tan"):
        if any(cat not in ("number", "angle")
               for cat in categories):
            return _CSS_INVALID
    elif name not in ("abs", "sign"):
        distinct = set(categories)
        if len(distinct) > 1 and not distinct <= {
                "length", "percentage",
                "length-percentage"}:
            return _CSS_INVALID
    if len(known) != len(args):
        return None
    values = [arg[0] for arg in args]
    try:
        if name == "abs":
            magnitude, unit, percent = args[0]
            if unit == "length-percentage":
                return (abs(magnitude), unit,
                        abs(percent))
            return abs(magnitude), unit, None
        if name == "sign":
            sign = _math_sign(args[0])
            return (float("nan") if sign is None
                    else float(sign), "number", None)
        if name in ("sin", "cos", "tan"):
            radians = math.radians(values[0]) \
                if categories[0] == "angle" else values[0]
            return (getattr(math, name)(radians),
                    "number", None)
        if name in ("asin", "acos", "atan"):
            return (math.degrees(
                getattr(math, name)(values[0])),
                "deg", None)
        if name == "sqrt":
            return math.sqrt(values[0]), "number", None
        if name == "pow":
            return (math.pow(values[0], values[1]),
                    "number", None)
        if name == "log":
            return (math.log(values[0], *values[1:]),
                    "number", None)
        if name == "exp":
            return math.exp(values[0]), "number", None
        # Same-type functions from here.
        mixed = len(set(categories)) > 1 or \
            "length-percentage" in categories and any(
                arg[1] == "length-percentage"
                and arg[0] != 0 and arg[2] != 0
                for arg in args)
        if name == "atan2":
            if not mixed:
                return (math.degrees(math.atan2(
                    values[0], values[1])), "deg", None)
            signs = [_math_sign(arg) for arg in args]
            if signs[0] == 0 and signs[1] is not None:
                return (0.0 if signs[1] >= 0 else 180.0,
                        "deg", None)
            if signs[1] == 0 and signs[0]:
                return 90.0 * signs[0], "deg", None
            return float("nan"), "deg", None
        if mixed:
            # A length-percentage result whose exact
            # magnitude is basis-dependent: keep its
            # sign (or its disagreement) and no more.
            if name == "hypot":
                length = math.hypot(*[
                    _math_components(arg)[0]
                    for arg in args])
                percent = math.hypot(*[
                    _math_components(arg)[1]
                    for arg in args])
                return length, "length-percentage", percent
            if name in ("min", "max", "clamp"):
                signs = [_math_sign(arg) for arg in args]
                if name == "min":
                    sign = 0 if 0 in signs else \
                        -1 if -1 in signs else \
                        1 if all(s == 1 for s in signs) \
                        else None
                elif name == "max":
                    sign = 1 if 1 in signs else \
                        0 if all(s == 0 for s in signs) \
                        else -1 if all(
                            s == -1 for s in signs) \
                        else None
                else:
                    sign = 1 if signs[0] == 1 else \
                        -1 if signs[2] == -1 else \
                        0 if all(s == 0 for s in signs) \
                        else None
                if sign == 0:
                    return 0.0, "length-percentage", 0.0
                if sign is None:
                    return 1.0, "length-percentage", -1.0
                return (float(sign),
                        "length-percentage", float(sign))
            if name in ("round", "mod", "rem"):
                divisor = args[1] if len(args) == 2 \
                    else None
                if divisor is not None \
                        and _math_sign(divisor) == 0:
                    raise _UnjudgedCssMath(
                        f"CSS {name}() with a zero "
                        "interval/divisor in a judged "
                        "value; failing closed")
                return 1.0, "length-percentage", -1.0
        unit = args[0][1]
        if unit == "length-percentage":
            # Every argument collapses to one component.
            if all(arg[2] == 0
                   or arg[1] != "length-percentage"
                   for arg in args) and all(
                    _math_components(arg)[1] == 0
                    for arg in args):
                values = [_math_components(arg)[0]
                          for arg in args]
                unit = "px"
            elif all(_math_components(arg)[0] == 0
                     for arg in args):
                values = [_math_components(arg)[1]
                          for arg in args]
                unit = "%"
            else:
                return 1.0, "length-percentage", -1.0
        if name == "min":
            result = min(values)
        elif name == "max":
            result = max(values)
        elif name == "clamp":
            result = max(values[0],
                         min(values[1], values[2]))
        elif name == "hypot":
            result = math.hypot(*values)
        elif name == "round":
            interval = values[1] if len(values) == 2 else 1
            if interval == 0:
                raise _UnjudgedCssMath(
                    "CSS round() with a zero interval "
                    "in a judged value; failing closed")
            steps = values[0] / interval
            if strategy == "up":
                steps = math.ceil(steps)
            elif strategy == "down":
                steps = math.floor(steps)
            elif strategy == "to-zero":
                steps = math.trunc(steps)
            else:
                steps = math.floor(steps + 0.5)
            result = steps * interval
        elif name == "mod":
            result = values[0] % values[1]
        elif name == "rem":
            result = math.fmod(values[0], values[1])
        else:  # pragma: no cover - arity table is total
            return _CSS_INVALID
    except (ValueError, OverflowError,
            ZeroDivisionError) as error:
        if isinstance(error, _UnjudgedCssMath):
            raise
        raise _UnjudgedCssMath(
            f"CSS {name}() is not computable in a "
            "judged value; failing closed") from error
    if not math.isfinite(result):
        raise _UnjudgedCssMath(
            f"CSS {name}() is not finite in a judged "
            "value; failing closed")
    return float(result), unit, None


def _css_float(text):
    """A CSS number token's magnitude, bounded so a
    digit flood converts in linear time: digits past
    the first few hundred cannot change the float,
    and a huge exponent is infinity or zero."""
    mantissa, _, exponent = text.lower().partition("e")
    if exponent:
        exp_digits = exponent.lstrip("+-").lstrip("0")
        if len(exp_digits) > 6:
            if float(mantissa[:400] or "0") == 0:
                return 0.0
            return float("-inf") if (
                mantissa.startswith("-")
                != exponent.startswith("-")) \
                else float("inf") \
                if not exponent.startswith("-") else 0.0
    if len(mantissa) > 400:
        # Keep the sign, integer digits, and enough
        # fraction; an integer part past 320 digits is
        # infinity however the fraction reads.
        sign = "-" if mantissa.startswith("-") else ""
        body = mantissa.lstrip("+-")
        integer, _, fraction = body.partition(".")
        integer = integer.lstrip("0")
        if len(integer) > 320:
            return float(sign + "inf")
        mantissa = sign + (integer or "0") + "." \
            + fraction[:400]
    return float(mantissa + ("e" + exponent
                              if exponent else ""))


_CSS_NUMBER_TOKEN = re.compile(
    r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
_CSS_IDENT_TOKEN = re.compile(
    r"--[a-z0-9_-]+|-?[a-z_][a-z0-9_-]*", re.I)


def _css_math_tokens(text):
    """Tokens of a math expression as (kind, value,
    whitespace-before): numbers/dimensions/percentages
    already normalized to internal values (an unknown
    unit is _CSS_INVALID), idents, functions (ident
    immediately followed by its paren), and the
    punctuation ( ) , * / + -. A sign attached to a
    number is part of it, as CSS tokenizes, so
    calc(12px -4px) is two dimensions in a row and
    calc(+ 12px) an operator with no left operand;
    whitespace around a binary + or - is recorded
    because CSS requires it there. One linear pass."""
    tokens, index, end = [], 0, len(text)
    whitespace = False
    while index < end:
        ch = text[index]
        if ch.isspace():
            whitespace = True
            index += 1
            continue
        before, whitespace = whitespace, False
        if ch in "(),*/":
            tokens.append((ch, ch, before))
            index += 1
            continue
        if ch in "\"'":
            close = text.find(ch, index + 1)
            index = end if close == -1 else close + 1
            tokens.append(("other", ch, before))
            continue
        if ch in "+-" and not (
                index + 1 < end and (
                    text[index + 1].isdigit()
                    or text[index + 1] in "._-"
                    or text[index + 1].isalpha())):
            tokens.append((ch, ch, before))
            index += 1
            continue
        number = _CSS_NUMBER_TOKEN.match(text, index)
        if number and (ch.isdigit() or ch == "."
                       or ch in "+-"):
            cursor = number.end()
            unit = ""
            if cursor < end and text[cursor] == "%":
                unit, cursor = "%", cursor + 1
            else:
                unit_match = re.match(
                    r"[a-z]+", text[cursor:], re.I)
                if unit_match:
                    unit = unit_match.group(0).lower()
                    cursor += len(unit)
            magnitude = _css_float(number.group(0))
            if unit == "":
                value = magnitude, "number", None
            elif unit == "%":
                value = magnitude, "%", None
            elif unit in _CSS_UNIT_PX:
                value = (magnitude * _CSS_UNIT_PX[unit],
                         "px", None)
            elif unit in _CSS_ANGLE_DEG:
                value = (magnitude * _CSS_ANGLE_DEG[unit],
                         "deg", None)
            elif unit in _CSS_TIME_S:
                value = (magnitude * _CSS_TIME_S[unit],
                         "s", None)
            elif unit in _CSS_FREQ_HZ:
                value = (magnitude * _CSS_FREQ_HZ[unit],
                         "hz", None)
            elif unit in _CSS_RES_DPI:
                value = (magnitude * _CSS_RES_DPI[unit],
                         "dpi", None)
            elif unit in _CSS_LENGTH_UNITS:
                value = magnitude, unit, None
            elif unit == "fr":
                value = magnitude, "fr", None
            else:
                value = _CSS_INVALID
            tokens.append(("value", value, before))
            index = cursor
            continue
        ident = _CSS_IDENT_TOKEN.match(text, index)
        if ident:
            name = ident.group(0).lower()
            cursor = ident.end()
            if cursor < end and text[cursor] == "(":
                tokens.append(("function", name, before))
                index = cursor + 1
            else:
                tokens.append(("ident", name, before))
                index = cursor
            continue
        tokens.append(("other", ch, before))
        index += 1
    return tokens


def _parse_css_math(text, depth=0):
    """A calc-sum expression judged as an expression:
    + and - (whitespace required on both sides, as CSS
    tokenizes) over * and / over values -- numbers,
    dimensions, percentages, parenthesized sums, calc()
    and the math functions, the pi/e/infinity/nan
    constants, and var()/env() as the unjudged limit.
    A dangling or missing operator, a unary sign
    separated from its operand, an unknown function or
    unit, or operands whose types cannot combine
    (length times length, length plus time) is
    _CSS_INVALID: a browser drops the declaration, so
    it must never displace an earlier hiding one.
    Nesting past the math depth bound fails closed."""
    tokens = _css_math_tokens(text)
    position = [0]

    def peek():
        if position[0] < len(tokens):
            return tokens[position[0]]
        return None

    def take():
        token = peek()
        position[0] += 1
        return token

    def parse_sum(level):
        left = parse_product(level)
        while True:
            token = peek()
            if token is None or token[0] not in ("+", "-"):
                return left
            take()
            following = peek()
            if not token[2] or following is None \
                    or not following[2]:
                return _CSS_INVALID
            right = parse_product(level)
            left = _math_add(
                left, right,
                1 if token[0] == "+" else -1)
            if left is _CSS_INVALID:
                return left

    def parse_product(level):
        left = parse_value(level)
        while True:
            token = peek()
            if token is None or token[0] not in ("*", "/"):
                return left
            take()
            right = parse_value(level)
            left = _math_mul(left, right) \
                if token[0] == "*" \
                else _math_div(left, right)
            if left is _CSS_INVALID:
                return left

    def parse_value(level):
        token = take()
        if token is None:
            return _CSS_INVALID
        kind, value = token[0], token[1]
        if kind == "value":
            return value
        if kind == "ident":
            constants = {
                "pi": math.pi, "e": math.e,
                "infinity": float("inf"),
                "-infinity": float("-inf"),
                "nan": float("nan"),
            }
            if value in constants:
                return constants[value], "number", None
            return _CSS_INVALID
        if kind == "(":
            if level >= _MAX_CSS_MATH_DEPTH:
                raise _UnjudgedCssMath(
                    "CSS math nested past "
                    f"{_MAX_CSS_MATH_DEPTH} levels in a "
                    "judged value; failing closed")
            result = parse_sum(level + 1)
            closing = take()
            if closing is None or closing[0] != ")":
                return _CSS_INVALID
            return result
        if kind != "function":
            return _CSS_INVALID
        if level >= _MAX_CSS_MATH_DEPTH:
            raise _UnjudgedCssMath(
                "CSS math nested past "
                f"{_MAX_CSS_MATH_DEPTH} levels in a "
                "judged value; failing closed")
        if value in ("var", "env"):
            # The named limit: consume the balanced
            # argument stream (its fallback is a token
            # stream, not a math expression) and read
            # the value as unjudged, but a var() whose
            # first argument is no custom property name
            # is invalid however it is spelled.
            first = peek()
            if value == "var" and (
                    first is None or first[0] != "ident"
                    or not first[1].startswith("--")):
                return _CSS_INVALID
            if value == "env" and (
                    first is None or first[0] != "ident"):
                return _CSS_INVALID
            nesting = 1
            while nesting:
                inner = take()
                if inner is None:
                    return _CSS_INVALID
                if inner[0] in ("function", "("):
                    nesting += 1
                elif inner[0] == ")":
                    nesting -= 1
            return None
        if value == "calc":
            result = parse_sum(level + 1)
            closing = take()
            if closing is None or closing[0] != ")":
                return _CSS_INVALID
            return result
        if value not in _CSS_MATH_FUNCTIONS:
            return _CSS_INVALID
        strategy = "nearest"
        if value == "round":
            first, second = peek(), None
            if position[0] + 1 < len(tokens):
                second = tokens[position[0] + 1]
            if first is not None \
                    and first[0] == "ident" \
                    and first[1] in ("nearest", "up",
                                     "down", "to-zero") \
                    and second is not None \
                    and second[0] == ",":
                strategy = first[1]
                take()
                take()
        args = [parse_sum(level + 1)]
        while peek() is not None and peek()[0] == ",":
            take()
            args.append(parse_sum(level + 1))
        closing = take()
        if closing is None or closing[0] != ")":
            return _CSS_INVALID
        return _eval_math_function(value, args, strategy)

    result = parse_sum(depth)
    if position[0] != len(tokens):
        return _CSS_INVALID
    return result


def _css_eval(value, depth=0):
    """Evaluate a CSS numeric value -- a number, length,
    percentage, or angle, possibly computed by calc()
    arithmetic or a math function -- to (magnitude,
    unit) with lengths normalized to px and angles to
    deg, or None when the value is not numeric or
    rests on the var()/env() named limit. The inside
    of a math function is judged as an expression
    (operator presence and required whitespace, operand
    types, known functions), so a calc() a browser
    drops at parse time -- calc(12px + ), calc(12px *
    2px), calc(12px+4px), calc(banana(12px)) -- is
    _CSS_INVALID and never displaces an earlier hiding
    declaration, wherever a judged value contains it.
    A math result that is a number carries unit
    "number" so font-size:calc(0) is not mistaken for
    a unitless-zero length; a length-percentage result
    carries unit "length-percentage". Math that is
    valid but uncomputable raises _UnjudgedCssMath."""
    value = value.strip()
    if not value:
        return None
    unwrapped = _css_unwrap_calc(value)
    if unwrapped != value:
        # A calc() nest thousands deep unwraps
        # iteratively above; a paren nest around a
        # single term strips the same way, so neither
        # flood recurses.
        lead = len(unwrapped) - len(
            unwrapped.lstrip("("))
        trail = len(unwrapped) - len(
            unwrapped.rstrip(")"))
        if lead and lead == trail:
            inner = unwrapped[lead:len(unwrapped) - trail]
            if "(" not in inner and ")" not in inner:
                unwrapped = inner.strip()
        return _math_external(
            _parse_css_math(unwrapped, depth))
    function = re.match(r"([a-z][a-z0-9-]*)\(", value)
    if function and function.group(1) in \
            _CSS_MATH_FUNCTIONS:
        return _math_external(
            _parse_css_math(value, depth))
    match = _CSS_LENGTH.fullmatch(value)
    if not match:
        return None
    magnitude, unit = _css_float(match.group(1)), \
        match.group(2)
    if unit in _CSS_UNIT_PX:
        return magnitude * _CSS_UNIT_PX[unit], "px"
    if unit in _CSS_ANGLE_DEG:
        return magnitude * _CSS_ANGLE_DEG[unit], "deg"
    if unit in _CSS_TIME_S:
        return magnitude * _CSS_TIME_S[unit], "s"
    if unit in _CSS_FREQ_HZ:
        return magnitude * _CSS_FREQ_HZ[unit], "hz"
    if unit in _CSS_RES_DPI:
        return magnitude * _CSS_RES_DPI[unit], "dpi"
    return magnitude, unit


def _css_number(value):
    """A CSS number or percentage as a float (percentages
    as fractions), or None."""
    part = _css_eval(value)
    if part is None or part is _CSS_INVALID:
        return None
    magnitude, unit = part
    if unit == "%":
        return magnitude / 100
    return magnitude if unit in ("", "number") else None


def _css_length(value):
    """(magnitude, unit) for a CSS length/percentage, or
    None. A plain unitless value is returned either way
    for callers that judge zero (unitless zero is a
    length); a math number, angle, or time is not a
    length however small, and invalid typed math is
    dropped as a browser drops it."""
    part = _css_eval(value)
    if part is None or part is _CSS_INVALID:
        return None
    if part[1] == "" or _css_category(part[1]) in (
            "length", "percentage",
            "length-percentage"):
        return part
    return None


def _is_zero_length(value):
    length = _css_length(value)
    return length is not None and length[0] == 0


def _is_far_offscreen(value):
    """A displacement that moves text far past any
    viewport edge: at most -999px equivalent, or at
    most -100% of the containing block."""
    length = _css_length(value)
    if length is None:
        return False
    magnitude, unit = length
    if unit == "%":
        return magnitude <= -100
    factor = _CSS_UNIT_PX.get(unit)
    return factor is not None \
        and magnitude * factor <= -999


def _length_compare(first, second):
    """-1/0/1 comparing two parsed lengths, or None when
    the units cannot be compared. Zero is zero in any
    unit, so a zero side compares by the other side's
    sign whatever units the two sides carry."""
    if first[0] == 0 and second[0] == 0:
        return 0
    if first[0] == 0:
        return -1 if second[0] > 0 else 1
    if second[0] == 0:
        return 1 if first[0] > 0 else -1
    if first[1] != second[1]:
        return None
    return (first[0] > second[0]) - (first[0] < second[0])


def _rect_is_empty(parsed):
    """rect(top right bottom left) with no width or
    height, comparing sides unit-insensitively at zero
    (rect(0 0 10px 0) is empty whatever units mix)."""
    if any(part is None for part in parsed):
        return False
    width = _length_compare(parsed[1], parsed[3])
    height = _length_compare(parsed[2], parsed[0])
    return (width is not None and width <= 0) or (
        height is not None and height <= 0)


def _css_tokens(value):
    """Whitespace/comma-separated tokens outside
    parentheses, so a math function with spaces or
    commas inside (min(0, 1)) stays one token."""
    tokens, depth, start = [], 0, None
    for index, ch in enumerate(value):
        if depth == 0 and ch in " \t\r\n\f,":
            if start is not None:
                tokens.append(value[start:index])
                start = None
            continue
        if start is None:
            start = index
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
    if start is not None:
        tokens.append(value[start:])
    return tokens


def _split_top_level(value, separator=","):
    """Split on a separator outside parentheses."""
    parts, depth, start = [], 0, 0
    for index, ch in enumerate(value):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == separator and depth == 0:
            parts.append(value[start:index])
            start = index + 1
    parts.append(value[start:])
    return [part.strip() for part in parts]


def _css_functions(value):
    """(name, argument-string) for each top-level
    function in a value, arguments kept whole so a
    nested math function (scale(min(0, 1))) is judged
    as the outer function's argument, not lost."""
    functions, index = [], 0
    while True:
        match = re.search(r"([a-z][a-z0-9-]*)\(",
                          value[index:])
        if not match:
            return functions
        start = index + match.end()
        depth, cursor = 1, start
        while cursor < len(value) and depth:
            if value[cursor] == "(":
                depth += 1
            elif value[cursor] == ")":
                depth -= 1
            cursor += 1
        if depth:
            functions.append(
                (match.group(1), value[start:]))
            return functions
        functions.append(
            (match.group(1), value[start:cursor - 1]))
        index = cursor


# The CSS named colors, as rrggbb, so a computed-color
# comparison can judge red against #ff0000 or
# rgb(255,0,0) instead of comparing spellings.
_NAMED_COLORS = {
    "aliceblue": "f0f8ff", "antiquewhite": "faebd7", "aqua": "00ffff", "aquamarine": "7fffd4",
    "azure": "f0ffff", "beige": "f5f5dc", "bisque": "ffe4c4", "black": "000000",
    "blanchedalmond": "ffebcd", "blue": "0000ff", "blueviolet": "8a2be2", "brown": "a52a2a",
    "burlywood": "deb887", "cadetblue": "5f9ea0", "chartreuse": "7fff00", "chocolate": "d2691e",
    "coral": "ff7f50", "cornflowerblue": "6495ed", "cornsilk": "fff8dc", "crimson": "dc143c",
    "cyan": "00ffff", "darkblue": "00008b", "darkcyan": "008b8b", "darkgoldenrod": "b8860b",
    "darkgray": "a9a9a9", "darkgreen": "006400", "darkgrey": "a9a9a9", "darkkhaki": "bdb76b",
    "darkmagenta": "8b008b", "darkolivegreen": "556b2f", "darkorange": "ff8c00", "darkorchid": "9932cc",
    "darkred": "8b0000", "darksalmon": "e9967a", "darkseagreen": "8fbc8f", "darkslateblue": "483d8b",
    "darkslategray": "2f4f4f", "darkslategrey": "2f4f4f", "darkturquoise": "00ced1", "darkviolet": "9400d3",
    "deeppink": "ff1493", "deepskyblue": "00bfff", "dimgray": "696969", "dimgrey": "696969",
    "dodgerblue": "1e90ff", "firebrick": "b22222", "floralwhite": "fffaf0", "forestgreen": "228b22",
    "fuchsia": "ff00ff", "gainsboro": "dcdcdc", "ghostwhite": "f8f8ff", "gold": "ffd700",
    "goldenrod": "daa520", "gray": "808080", "green": "008000", "greenyellow": "adff2f",
    "grey": "808080", "honeydew": "f0fff0", "hotpink": "ff69b4", "indianred": "cd5c5c",
    "indigo": "4b0082", "ivory": "fffff0", "khaki": "f0e68c", "lavender": "e6e6fa",
    "lavenderblush": "fff0f5", "lawngreen": "7cfc00", "lemonchiffon": "fffacd", "lightblue": "add8e6",
    "lightcoral": "f08080", "lightcyan": "e0ffff", "lightgoldenrodyellow": "fafad2", "lightgray": "d3d3d3",
    "lightgreen": "90ee90", "lightgrey": "d3d3d3", "lightpink": "ffb6c1", "lightsalmon": "ffa07a",
    "lightseagreen": "20b2aa", "lightskyblue": "87cefa", "lightslategray": "778899", "lightslategrey": "778899",
    "lightsteelblue": "b0c4de", "lightyellow": "ffffe0", "lime": "00ff00", "limegreen": "32cd32",
    "linen": "faf0e6", "magenta": "ff00ff", "maroon": "800000", "mediumaquamarine": "66cdaa",
    "mediumblue": "0000cd", "mediumorchid": "ba55d3", "mediumpurple": "9370db", "mediumseagreen": "3cb371",
    "mediumslateblue": "7b68ee", "mediumspringgreen": "00fa9a", "mediumturquoise": "48d1cc", "mediumvioletred": "c71585",
    "midnightblue": "191970", "mintcream": "f5fffa", "mistyrose": "ffe4e1", "moccasin": "ffe4b5",
    "navajowhite": "ffdead", "navy": "000080", "oldlace": "fdf5e6", "olive": "808000",
    "olivedrab": "6b8e23", "orange": "ffa500", "orangered": "ff4500", "orchid": "da70d6",
    "palegoldenrod": "eee8aa", "palegreen": "98fb98", "paleturquoise": "afeeee", "palevioletred": "db7093",
    "papayawhip": "ffefd5", "peachpuff": "ffdab9", "peru": "cd853f", "pink": "ffc0cb",
    "plum": "dda0dd", "powderblue": "b0e0e6", "purple": "800080", "rebeccapurple": "663399",
    "red": "ff0000", "rosybrown": "bc8f8f", "royalblue": "4169e1", "saddlebrown": "8b4513",
    "salmon": "fa8072", "sandybrown": "f4a460", "seagreen": "2e8b57", "seashell": "fff5ee",
    "sienna": "a0522d", "silver": "c0c0c0", "skyblue": "87ceeb", "slateblue": "6a5acd",
    "slategray": "708090", "slategrey": "708090", "snow": "fffafa", "springgreen": "00ff7f",
    "steelblue": "4682b4", "tan": "d2b48c", "teal": "008080", "thistle": "d8bfd8",
    "tomato": "ff6347", "turquoise": "40e0d0", "violet": "ee82ee", "wheat": "f5deb3",
    "white": "ffffff", "whitesmoke": "f5f5f5", "yellow": "ffff00", "yellowgreen": "9acd32",
}


def _color_component(token, scale):
    """One rgb/hsl component as a float on its scale
    (255 for rgb channels, 100 for percentages), from a
    number, percentage, math function, or the missing
    component keyword none; None when unjudged or of a
    type a color component cannot carry."""
    token = token.strip()
    if token == "none":
        return 0.0
    part = _css_eval(token)
    if part is None or part is _CSS_INVALID:
        return None
    magnitude, unit = part
    if unit == "%":
        return magnitude / 100 * scale
    if unit in ("", "number"):
        return magnitude
    return None


def _split_color_alpha(args):
    """(component-string, alpha-string or None) for a
    color function argument list, splitting on the
    top-level slash when present."""
    parts = _split_top_level(args, "/")
    if len(parts) == 2:
        return parts[0], parts[1].strip()
    if len(parts) > 2:
        return args, ""
    return args, None


def _srgb_channels(linear, alpha):
    """Linear sRGB channels to a clamped 0-255 RGBA
    tuple, as displayed on an sRGB screen."""
    channels = []
    for channel in linear:
        if channel <= 0.0031308:
            encoded = 12.92 * channel
        else:
            encoded = 1.055 * channel ** (1 / 2.4) - 0.055
        channels.append(
            min(255.0, max(0.0, encoded * 255)))
    return tuple(channels) + (alpha,)


def _xyz_d65_rgba(xyz, alpha):
    x, y, z = xyz
    return _srgb_channels((
        3.2404542 * x - 1.5371385 * y - 0.4985314 * z,
        -0.9692660 * x + 1.8760108 * y + 0.0415560 * z,
        0.0556434 * x - 0.2040259 * y + 1.0572252 * z),
        alpha)


def _xyz_d50_rgba(xyz, alpha):
    """XYZ with a D50 white point (lab/lch) to sRGB,
    Bradford-adapted to D65 first."""
    x, y, z = xyz
    return _xyz_d65_rgba((
        0.9555766 * x - 0.0230393 * y + 0.0631636 * z,
        -0.0282895 * x + 1.0099416 * y + 0.0210077 * z,
        0.0122982 * x - 0.0204830 * y + 1.3299098 * z),
        alpha)


def _lab_rgba(lightness, a_axis, b_axis, alpha):
    """CIE Lab (D50, as CSS lab()/lch() define it) to
    sRGB."""
    fy = (lightness + 16) / 116
    fx = fy + a_axis / 500
    fz = fy - b_axis / 200

    def inverse(f):
        return f ** 3 if f ** 3 > 216 / 24389 \
            else (116 * f - 16) * 27 / 24389

    return _xyz_d50_rgba((
        0.96422 * inverse(fx), inverse(fy),
        0.82521 * inverse(fz)), alpha)


def _oklab_rgba(lightness, a_axis, b_axis, alpha):
    """Oklab (CSS oklab()/oklch()) to sRGB."""
    l_root = lightness + 0.3963377774 * a_axis \
        + 0.2158037573 * b_axis
    m_root = lightness - 0.1055613458 * a_axis \
        - 0.0638541728 * b_axis
    s_root = lightness - 0.0894841775 * a_axis \
        - 1.2914855480 * b_axis
    lms = (l_root ** 3, m_root ** 3, s_root ** 3)
    return _srgb_channels((
        4.0767416621 * lms[0] - 3.3077115913 * lms[1]
        + 0.2309699292 * lms[2],
        -1.2684380046 * lms[0] + 2.6097574011 * lms[1]
        - 0.3413193965 * lms[2],
        -0.0041960863 * lms[0] - 0.7034186147 * lms[1]
        + 1.7076147010 * lms[2]), alpha)


def _color_axis(token, percent_scale):
    """A lab/oklch axis component: a number, a
    percentage of its reference range, none, or math;
    None when unjudged."""
    token = token.strip()
    if token == "none":
        return 0.0
    part = _css_eval(token)
    if part is None or part is _CSS_INVALID:
        return None
    magnitude, unit = part
    if unit == "%":
        return magnitude / 100 * percent_scale
    if unit in ("", "number"):
        return magnitude
    return None


def _color_alpha_token(token):
    """The alpha component of a color function as
    0-1, or None when unjudged."""
    if token is None or token == "none":
        return 1.0
    alpha = _css_number(token)
    if alpha is None:
        return None
    return min(1.0, max(0.0, alpha))


def _color_values(value, depth=0):
    """A color's computed RGBA possibilities as a list
    of (r, g, b, a) with channels 0-255 and alpha 0-1,
    or None when the color cannot be computed here
    (currentcolor, system colors, var(), color spaces
    without a conversion below). Judged by computed
    color, not spelling: named colors, every hex
    length, rgb/hsl/hwb in comma or space form with
    math components, lab/lch/oklab/oklch and
    color(srgb/srgb-linear/display-p3/xyz...) converted
    to sRGB, relative colors (rgb(from red r g b) is
    red), color-mix() interpolated in srgb (or of one
    repeated color in any space), transparent, and
    light-dark() as its two scheme possibilities.
    Equality of text and background is then a numeric
    comparison across spellings and spaces (red ==
    #f00 == hsl(0,100%,50%) == color(srgb 1 0 0))."""
    value = value.strip().lower()
    if value == "transparent":
        return [(0.0, 0.0, 0.0, 0.0)]
    named = _NAMED_COLORS.get(value)
    if named is not None:
        return [(
            float(int(named[0:2], 16)),
            float(int(named[2:4], 16)),
            float(int(named[4:6], 16)), 1.0)]
    hex_match = re.fullmatch(r"#([0-9a-f]+)", value)
    if hex_match:
        digits = hex_match.group(1)
        if len(digits) in (3, 4):
            channels = [int(ch * 2, 16) for ch in digits]
        elif len(digits) in (6, 8):
            channels = [int(digits[i:i + 2], 16)
                        for i in range(0, len(digits), 2)]
        else:
            return None
        alpha = channels[3] / 255 if len(channels) == 4 \
            else 1.0
        return [(float(channels[0]), float(channels[1]),
                 float(channels[2]), alpha)]
    function = re.fullmatch(
        r"([a-z][a-z0-9-]*)\((.*)\)", value, re.S)
    if not function:
        return None
    name, args = function.group(1), function.group(2)
    if depth >= _MAX_CSS_MATH_DEPTH:
        raise _UnjudgedCssMath(
            "color function nested past "
            f"{_MAX_CSS_MATH_DEPTH} levels in a judged "
            "value; failing closed")
    if name == "light-dark":
        parts = _split_top_level(args)
        if len(parts) != 2:
            return None
        values = []
        for part in parts:
            branch = _color_values(part, depth + 1)
            if branch is None:
                return None
            values.extend(branch)
        return values
    if name == "color-mix":
        parts = _split_top_level(args)
        space = None
        if parts and parts[0].startswith("in "):
            words = parts[0].split()
            space = words[1] if len(words) > 1 else None
            parts = parts[1:]
        if len(parts) < 2:
            return None
        components = []
        for part in parts:
            percent, color_tokens = None, []
            for token in _css_tokens(part):
                evaluated = _css_eval(token)
                if evaluated is not None \
                        and evaluated is not _CSS_INVALID \
                        and evaluated[1] == "%" \
                        and percent is None:
                    percent = evaluated[0]
                else:
                    color_tokens.append(token)
            branch = _color_values(
                " ".join(color_tokens), depth + 1)
            if branch is None or len(branch) != 1:
                return None
            components.append((percent, branch[0]))
        specified = sum(percent for percent, _ in
                        components if percent is not None)
        missing = sum(1 for percent, _ in components
                      if percent is None)
        share = max(0.0, 100.0 - specified) / missing \
            if missing else 0.0
        weighted = [(share if percent is None else percent,
                     color)
                    for percent, color in components
                    if (share if percent is None
                        else percent) != 0]
        if not weighted:
            return [(0.0, 0.0, 0.0, 0.0)]
        total_weight = sum(weight for weight, _ in weighted)
        if total_weight <= 0:
            return None
        # Percentages normalize to 100 for the color; a
        # sum under 100 also scales the alpha down.
        alpha_scale = min(1.0, total_weight / 100)
        normalized = [(weight / total_weight * 100, color)
                      for weight, color in weighted]
        same_rgb = all(
            color[:3] == normalized[0][1][:3]
            for _, color in normalized)
        if space not in (None, "srgb") and not same_rgb:
            return None
        alpha_weight = sum(weight * color[3]
                           for weight, color in normalized)
        if alpha_weight == 0:
            return [(0.0, 0.0, 0.0, 0.0)]
        channels = [
            sum(weight * color[3] * color[channel]
                for weight, color in normalized)
            / alpha_weight
            for channel in range(3)]
        return [(channels[0], channels[1], channels[2],
                 alpha_weight / 100 * alpha_scale)]
    if name in ("lab", "lch", "oklab", "oklch", "color",
                "rgb", "rgba", "hsl", "hsla", "hwb"):
        main, alpha_token = _split_color_alpha(args)
        tokens = _css_tokens(main)
        # Relative color syntax: channels taken from an
        # origin color by keyword (rgb(from red r g b)),
        # substituted with numbers, or both. Taking every
        # channel unchanged is the origin color in any
        # space, so that case needs no conversion.
        if tokens and tokens[0] == "from":
            if len(tokens) < 2:
                return None
            origin = _color_values(tokens[1], depth + 1)
            if origin is None or len(origin) != 1:
                return None
            origin = origin[0]
            channels = tokens[2:]
            keywords = {
                "rgb": "rgb", "rgba": "rgb",
                "hsl": "hsl", "hsla": "hsl",
                "hwb": "hwb", "lab": "lab", "lch": "lch",
                "oklab": "lab", "oklch": "lch",
            }.get(name)
            if keywords is None \
                    or len(channels) != 3:
                return None
            if channels == list(keywords) \
                    and alpha_token in (None, "alpha"):
                return [origin]
            if alpha_token == "alpha":
                alpha = origin[3]
            else:
                alpha = _color_alpha_token(alpha_token)
                if alpha is None:
                    return None
            if name in ("rgb", "rgba"):
                values = []
                for token, keyword in zip(
                        channels, "rgb"):
                    if token == keyword:
                        values.append(
                            origin["rgb".index(keyword)])
                    else:
                        channel = _color_component(
                            token, 255)
                        if channel is None:
                            return None
                        values.append(channel)
                return [tuple(
                    min(255.0, max(0.0, channel))
                    for channel in values) + (alpha,)]
            if name in ("hsl", "hsla", "hwb"):
                hue, lightness, saturation = \
                    colorsys.rgb_to_hls(
                        origin[0] / 255, origin[1] / 255,
                        origin[2] / 255)
                if name == "hwb":
                    known = {
                        "h": hue * 360,
                        "w": min(origin[:3]) / 255 * 100,
                        "b": (1 - max(origin[:3]) / 255)
                        * 100}
                else:
                    known = {
                        "h": hue * 360,
                        "s": saturation * 100,
                        "l": lightness * 100}
                values = []
                for token, keyword in zip(
                        channels, keywords):
                    if token == keyword:
                        values.append(known[keyword])
                    elif keyword == "h":
                        part = _css_eval(token)
                        if part is None \
                                or part is _CSS_INVALID \
                                or part[1] not in (
                                    "deg", "", "number"):
                            return None
                        values.append(part[0])
                    else:
                        channel = _color_component(
                            token, 100)
                        if channel is None:
                            return None
                        values.append(channel)
                hue = values[0] % 360
                second = min(100.0, max(0.0, values[1])) \
                    / 100
                third = min(100.0, max(0.0, values[2])) \
                    / 100
                if name == "hwb":
                    if second + third >= 1:
                        gray = second / (second + third)
                        red = green = blue = gray
                    else:
                        pure = colorsys.hls_to_rgb(
                            hue / 360, 0.5, 1.0)
                        factor = 1 - second - third
                        red, green, blue = (
                            channel * factor + second
                            for channel in pure)
                else:
                    red, green, blue = \
                        colorsys.hls_to_rgb(
                            hue / 360, third, second)
                return [(red * 255, green * 255,
                         blue * 255, alpha)]
            # A substituted lab/lch/oklab/oklch channel
            # needs the origin in that space; uncomputed
            # here, so the pair judgement fails closed.
            return None
        alpha = _color_alpha_token(alpha_token)
        if alpha is None:
            return None
        if name in ("lab", "lch", "oklab", "oklch"):
            if len(tokens) != 3:
                return None
            if name == "lab":
                lightness = _color_axis(tokens[0], 100)
                a_axis = _color_axis(tokens[1], 125)
                b_axis = _color_axis(tokens[2], 125)
                if None in (lightness, a_axis, b_axis):
                    return None
                return [_lab_rgba(
                    lightness, a_axis, b_axis, alpha)]
            if name == "oklab":
                lightness = _color_axis(tokens[0], 1)
                a_axis = _color_axis(tokens[1], 0.4)
                b_axis = _color_axis(tokens[2], 0.4)
                if None in (lightness, a_axis, b_axis):
                    return None
                return [_oklab_rgba(
                    lightness, a_axis, b_axis, alpha)]
            hue_part = _css_eval(tokens[2]) \
                if tokens[2] != "none" else (0.0, "deg")
            if hue_part is None \
                    or hue_part is _CSS_INVALID \
                    or hue_part[1] not in (
                        "deg", "", "number"):
                return None
            hue = math.radians(hue_part[0])
            if name == "lch":
                lightness = _color_axis(tokens[0], 100)
                chroma = _color_axis(tokens[1], 150)
                if None in (lightness, chroma):
                    return None
                return [_lab_rgba(
                    lightness, chroma * math.cos(hue),
                    chroma * math.sin(hue), alpha)]
            lightness = _color_axis(tokens[0], 1)
            chroma = _color_axis(tokens[1], 0.4)
            if None in (lightness, chroma):
                return None
            return [_oklab_rgba(
                lightness, chroma * math.cos(hue),
                chroma * math.sin(hue), alpha)]
        if name == "color":
            if len(tokens) != 4:
                return None
            space, channels = tokens[0], [
                _color_axis(token, 1)
                for token in tokens[1:]]
            if any(channel is None
                   for channel in channels):
                return None
            if space == "srgb":
                return [tuple(
                    min(255.0, max(0.0, channel * 255))
                    for channel in channels) + (alpha,)]
            if space == "srgb-linear":
                return [_srgb_channels(channels, alpha)]
            if space == "display-p3":
                linear = [
                    channel / 12.92
                    if channel <= 0.04045 else
                    ((channel + 0.055) / 1.055) ** 2.4
                    for channel in channels]
                return [_xyz_d65_rgba((
                    0.4865709 * linear[0]
                    + 0.2656677 * linear[1]
                    + 0.1982173 * linear[2],
                    0.2289746 * linear[0]
                    + 0.6917385 * linear[1]
                    + 0.0792869 * linear[2],
                    0.0451134 * linear[1]
                    + 1.0439444 * linear[2]), alpha)]
            if space in ("xyz", "xyz-d65"):
                return [_xyz_d65_rgba(channels, alpha)]
            if space == "xyz-d50":
                return [_xyz_d50_rgba(channels, alpha)]
            return None
    if name in ("rgb", "rgba", "hsl", "hsla", "hwb"):
        main, alpha_token = _split_color_alpha(args)
        tokens = _css_tokens(main)
        if alpha_token is None and len(tokens) == 4:
            alpha_token = tokens.pop()
        if len(tokens) != 3:
            return None
        if alpha_token is None or alpha_token == "none":
            alpha = 1.0
        else:
            alpha = _css_number(alpha_token)
            if alpha is None:
                return None
            alpha = min(1.0, max(0.0, alpha))
        if name in ("rgb", "rgba"):
            channels = [_color_component(token, 255)
                        for token in tokens]
            if any(channel is None for channel in channels):
                return None
            return [tuple(
                min(255.0, max(0.0, channel))
                for channel in channels) + (alpha,)]
        hue_part = _css_eval(tokens[0])
        if hue_part is None or hue_part is _CSS_INVALID \
                or hue_part[1] not in ("deg", "", "number"):
            return None
        hue = hue_part[0] % 360
        second = _color_component(tokens[1], 100)
        third = _color_component(tokens[2], 100)
        if second is None or third is None:
            return None
        second = min(100.0, max(0.0, second)) / 100
        third = min(100.0, max(0.0, third)) / 100
        if name in ("hsl", "hsla"):
            red, green, blue = colorsys.hls_to_rgb(
                hue / 360, third, second)
        else:
            if second + third >= 1:
                gray = second / (second + third)
                red = green = blue = gray
            else:
                pure = colorsys.hls_to_rgb(
                    hue / 360, 0.5, 1.0)
                factor = 1 - second - third
                red, green, blue = (
                    channel * factor + second
                    for channel in pure)
        return [(red * 255, green * 255, blue * 255,
                 alpha)]
    return None


def _rgba_close(one, other):
    """Two computed RGBA colors equal within a small
    tolerance covering rounding and cross-space
    conversion (a color-mix midpoint 127.5 against
    rgb(128,0,128); a lab() spelling of red converted
    through its D50 white point)."""
    return all(abs(one[i] - other[i]) <= 8.0
               for i in range(3)) \
        and abs(one[3] - other[3]) <= 0.01


def _composite_over(foreground, background):
    """A foreground RGBA composited over a background
    RGBA (source-over): a transparent layer leaves the
    background, a half-alpha red over red is red, and
    semi-transparent text over a matching background
    paints that background color."""
    fore_alpha, back_alpha = foreground[3], background[3]
    alpha = fore_alpha + back_alpha * (1 - fore_alpha)
    if alpha <= 0:
        return (0.0, 0.0, 0.0, 0.0)
    return tuple(
        (foreground[i] * fore_alpha
         + background[i] * back_alpha * (1 - fore_alpha))
        / alpha for i in range(3)) + (alpha,)


def _scheme_pair(values, scheme=None):
    """A computed color's possibilities as a
    (light-scheme, dark-scheme) pair: a plain color is
    itself in both schemes, light-dark() branches in
    order, and a declared single color-scheme collapses
    the pair to the branch it selects (the painted
    color no longer depends on the reader's scheme).
    None when the color cannot be computed here."""
    if not values:
        return None
    if len(values) == 1:
        return (values[0], values[0])
    if len(values) != 2:
        return None
    if scheme == "light":
        return (values[0], values[0])
    if scheme == "dark":
        return (values[1], values[1])
    return (values[0], values[1])


def _colors_close(first_values, second_values):
    """Computed RGBA possibilities equal in some scheme
    a reader could be in: light-dark(red, blue) against
    a red background matches in the light scheme, so
    equality cannot be ruled out and the pair fails
    closed, while light-dark(red, blue) against
    light-dark(blue, red) differs branch by branch in
    both schemes and is known to differ. The text side
    is composited over the background side first, so
    semi-transparent text matching the background hue
    paints the background color."""
    first = _scheme_pair(first_values)
    second = _scheme_pair(second_values)
    if first is None or second is None:
        return False
    return any(
        _rgba_close(_composite_over(one, other), other)
        for one, other in zip(first, second))


# System colors: their computed values are the UA's,
# but identical spellings are the same color and the
# paired text/background keywords contrast by design.
_SYSTEM_COLORS = frozenset((
    "canvas", "canvastext", "linktext", "visitedtext",
    "activetext", "buttonface", "buttontext",
    "buttonborder", "field", "fieldtext", "highlight",
    "highlighttext", "selecteditem",
    "selecteditemtext", "mark", "marktext", "graytext",
    "accentcolor", "accentcolortext"))
_SYSTEM_CONTRAST_PAIRS = frozenset((
    frozenset(pair) for pair in (
        ("canvas", "canvastext"),
        ("buttonface", "buttontext"),
        ("field", "fieldtext"),
        ("highlight", "highlighttext"),
        ("selecteditem", "selecteditemtext"),
        ("mark", "marktext"),
        ("accentcolor", "accentcolortext"))))
_COLOR_FUNCTIONS = frozenset((
    "rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch",
    "oklab", "oklch", "color", "color-mix",
    "light-dark", "contrast-color", "device-cmyk"))
_GRADIENT_FUNCTIONS = frozenset((
    "linear-gradient", "radial-gradient",
    "conic-gradient", "repeating-linear-gradient",
    "repeating-radial-gradient",
    "repeating-conic-gradient"))


def _normalized_color_spelling(value):
    """A color spelling normalized for identity:
    whitespace and punctuation spacing folded, numbers
    canonicalized, so lab(50% 10 10) and
    lab( 50.0%  10.00 10 ) read as one spelling."""
    value = value.strip().lower()
    value = re.sub(r"\s*([(),/])\s*", r"\1", value)
    value = re.sub(r"\s+", " ", value)

    def canonical(match):
        number = float(match.group(0))
        return str(int(number)) if number == int(number) \
            else repr(number)

    return re.sub(
        r"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?",
        canonical, value)


def _is_currentcolor_identity(value):
    """currentcolor itself, or a relative color taking
    every channel from currentcolor unchanged
    (rgb(from currentcolor r g b)): the text color by
    definition, whatever it computes to."""
    value = value.strip().lower()
    if value == "currentcolor":
        return True
    function = re.fullmatch(
        r"([a-z][a-z0-9-]*)\((.*)\)", value, re.S)
    if not function:
        return False
    keywords = {
        "rgb": "rgb", "rgba": "rgb", "hsl": "hsl",
        "hsla": "hsl", "hwb": "hwb", "lab": "lab",
        "lch": "lch", "oklab": "lab", "oklch": "lch",
    }.get(function.group(1))
    if keywords is None:
        return False
    main, alpha = _split_color_alpha(function.group(2))
    return _css_tokens(main) == [
        "from", "currentcolor", *keywords] \
        and alpha in (None, "alpha")


def _color_pair_judgement(text, background,
                          text_scheme=None,
                          background_scheme=None):
    """Whether a text color and a background color are
    the same computed color in some scheme a reader
    could be in: True (identical in a possible scheme),
    False (known to differ in every scheme, or resting
    on the var()/env() named limit), or None (both
    present but equality cannot be computed or ruled
    out here -- the caller fails closed). A declared
    single color-scheme on either side selects that
    side's light-dark() branch; undeclared, either
    branch matching is a match, since an ancestor or
    the page may put the reader in that scheme.
    Equality that needs no computation is judged
    generically: identical normalized spellings match
    in any space (lab/oklch/color()/system colors),
    and a currentcolor background is the text color by
    definition. Computed colors compare across spaces
    with the text composited over the background;
    system text/background pairs contrast by design."""
    text = text.strip().lower()
    background = background.strip().lower()
    if _is_currentcolor_identity(background):
        return True
    if _normalized_color_spelling(text) \
            == _normalized_color_spelling(background):
        return True
    if re.search(r"\b(?:var|env)\s*\(", text) \
            or re.search(r"\b(?:var|env)\s*\(", background):
        return False  # named honest limit
    if _is_currentcolor_identity(text):
        # The caller resolves an inherited color first;
        # unresolved, the initial color is canvastext.
        return True if background == "canvastext" \
            else False
    text_values = _color_values(text)
    background_values = _color_values(background)
    # canvas/canvastext have known scheme values (white
    # on black swapping by scheme), so they judge as
    # scheme pairs like light-dark() branches: black
    # text on a canvas background matches in the dark
    # scheme unless a declared scheme rules it out.
    _canvas_values = {
        "canvas": [(255.0, 255.0, 255.0, 1.0),
                   (0.0, 0.0, 0.0, 1.0)],
        "canvastext": [(0.0, 0.0, 0.0, 1.0),
                       (255.0, 255.0, 255.0, 1.0)],
    }
    if text_values is None:
        text_values = _canvas_values.get(text)
    if background_values is None:
        background_values = _canvas_values.get(background)
    if text_values is not None \
            and background_values is not None:
        text_pair = _scheme_pair(text_values, text_scheme)
        background_pair = _scheme_pair(
            background_values, background_scheme)
        if text_pair is not None \
                and background_pair is not None:
            return any(
                _rgba_close(
                    _composite_over(one, other), other)
                for one, other in zip(
                    text_pair, background_pair))
    if frozenset((text, background)) \
            in _SYSTEM_CONTRAST_PAIRS:
        return False
    if background == "canvas" and text in (
            "linktext", "visitedtext",
            "activetext", "graytext"):
        return False
    # Any other system color against a computed color
    # is paired against its background by design, so
    # the pair is known to differ.
    for system, values in (
            (text, background_values),
            (background, text_values)):
        if system in _SYSTEM_COLORS \
                and values is not None:
            return False
    return None


def _component_is(token, categories, allow_none=True):
    """A single component token of an allowed CSS type
    (number/percentage/angle/length), judged by its
    computed type: a plain value, math computing that
    type, the missing-component keyword none where the
    grammar allows it, or a var()/env() resting on
    the named limit. Math contents are judged as
    expressions, so calc(255 + ) is no component. A component of the wrong type
    -- hsl saturation without its percent sign, an rgb
    channel in px, a hue in quux -- cannot be that
    component, so the declaration carrying it is
    invalid however plausible its spelling."""
    token = token.strip()
    if token == "none":
        return allow_none
    if _has_unknown_unit(token):
        return False
    part = _css_eval(token)
    if part is _CSS_INVALID:
        return False
    if part is None:
        return bool(re.search(
            r"\b(?:var|env)\s*\(", token))
    magnitude, unit = part
    if _css_category(unit) in categories:
        return True
    if _css_category(unit) == "length-percentage" \
            and {"length", "percentage"} <= categories:
        return True
    # A plain unitless zero is a length; a math number
    # (unit "number") is not, and no unitless value is
    # an angle.
    return unit == "" and magnitude == 0 \
        and "length" in categories


# Predefined color spaces for color() and the
# interpolation spaces color-mix()/gradients accept.
_COLOR_SPACES = frozenset((
    "srgb", "srgb-linear", "display-p3", "a98-rgb",
    "prophoto-rgb", "rec2020", "xyz", "xyz-d50",
    "xyz-d65"))
_INTERPOLATION_SPACES = _COLOR_SPACES | frozenset((
    "lab", "oklab", "lch", "oklch", "hsl", "hwb"))


def _gradient_parse(value):
    """(name, preamble tokens, [(stop color, position
    tokens)]) of a gradient function, or None
    when the value is not a well-formed gradient: at
    least two color stops (a one-stop gradient is
    invalid and a browser drops it), each stop a color
    with at most two position components, position
    hints only between stops, and at most one
    direction/shape preamble before the first stop
    (to right, 45deg, circle at center, from 0deg,
    in oklch longer hue)."""
    function = re.fullmatch(
        r"([a-z][a-z0-9-]*)\((.*)\)",
        value.strip().lower(), re.S)
    if not function \
            or function.group(1) not in _GRADIENT_FUNCTIONS:
        return None
    stops, preamble = [], []
    preamble_seen, hint_pending = False, False
    clause_keywords = (
        "to", "left", "right", "top", "bottom", "center",
        "circle", "ellipse", "at", "from", "closest-side",
        "farthest-side", "closest-corner",
        "farthest-corner", "in", "srgb", "srgb-linear",
        "display-p3", "a98-rgb", "prophoto-rgb",
        "rec2020", "lab", "lch", "oklab", "oklch", "hsl",
        "hwb", "xyz", "xyz-d50", "xyz-d65", "shorter",
        "longer", "increasing", "decreasing", "hue")
    for part in _split_top_level(function.group(2)):
        tokens = _css_tokens(part)
        if not tokens:
            return None
        first = tokens[0]
        if _is_color_value(first):
            if len(tokens) > 3 or not all(
                    _component_is(
                        token, {"length", "percentage"},
                        allow_none=False)
                    for token in tokens[1:]):
                return None
            stops.append((first, tokens[1:]))
            hint_pending = False
        elif len(tokens) == 1 and _component_is(
                first, {"length", "percentage"},
                allow_none=False):
            # A position hint sits between two stops.
            if not stops or hint_pending:
                return None
            hint_pending = True
        elif not stops and not preamble_seen and all(
                token in clause_keywords
                or _component_is(
                    token, {"length", "percentage",
                            "angle"}, allow_none=False)
                for token in tokens):
            # One preamble, with each clause keyword at
            # most once and no opposing sides together:
            # "to right 45deg" and "to left right" are
            # not directions a browser accepts. An angle
            # needs its unit (a bare number is no angle).
            if any(tokens.count(word) > 1 for word in (
                    "to", "in", "at", "from", "circle",
                    "ellipse")) \
                    or ("left" in tokens
                        and "right" in tokens) \
                    or ("top" in tokens
                        and "bottom" in tokens) \
                    or sum(1 for token in tokens
                           if _component_is(
                               token, {"angle"},
                               allow_none=False)) > 1:
                return None
            if "to" in tokens and (
                    tokens[0] != "to" or len(tokens) < 2
                    or tokens[1] not in (
                        "left", "right", "top", "bottom")):
                return None
            preamble_seen = True
            preamble = tokens
        else:
            return None
    if len(stops) < 2 or hint_pending:
        return None
    return function.group(1), preamble, stops


def _gradient_stops(value):
    """The stop colors of a gradient function, or None
    when the value is not a well-formed gradient."""
    parsed = _gradient_parse(value)
    if parsed is None:
        return None
    return [color for color, _ in parsed[2]]


def _gradient_surface_colors(value):
    """The stop colors of a gradient that paint some
    extent of it, or None when the value is no
    well-formed gradient. A stop whose color appears
    only at a point -- blue 0 0% before transparent
    0%, a differing final stop at 100% after a matching
    range to 100% -- paints nothing a reader sees, so
    it is dropped from the backdrop surface; a stop
    bounding a solid range or a nonzero interpolation
    interval (a half-blue gradient) stays. Stop
    positions are judged in percent (an unpositioned
    stop takes its distributed position, positions
    clamp non-decreasing as CSS fixup requires); a
    position whose extent cannot be shown in percent
    (a nonzero length, a length-percentage mix) fails
    closed and the layer contributes no differing
    surface. A radial shape sized to zero paints
    nothing either."""
    parsed = _gradient_parse(value)
    if parsed is None:
        return None
    name, preamble, entries = parsed
    if "radial" in name:
        shape = preamble[:preamble.index("at")] \
            if "at" in preamble else preamble
        for token in shape:
            part = _css_eval(token)
            if part is not None \
                    and part is not _CSS_INVALID \
                    and _css_category(part[1]) in (
                        "length", "percentage",
                        "length-percentage") \
                    and part[0] == 0:
                return []
    ranges = []
    for color, positions in entries:
        values = []
        for token in positions:
            part = _css_eval(token)
            if part is None or part is _CSS_INVALID:
                return []
            magnitude, unit = part
            if unit == "%":
                values.append(magnitude)
            elif magnitude == 0:
                values.append(0.0)
            else:
                return []
        if not values:
            ranges.append([color, None, None])
        elif len(values) == 1:
            ranges.append([color, values[0], values[0]])
        else:
            ranges.append([color, values[0], values[1]])
    if ranges[0][1] is None:
        ranges[0][1] = ranges[0][2] = 0.0
    if ranges[-1][1] is None:
        ranges[-1][1] = ranges[-1][2] = 100.0
    index = 0
    while index < len(ranges):
        if ranges[index][1] is not None:
            index += 1
            continue
        end = index
        while ranges[end][1] is None:
            end += 1
        before = ranges[index - 1][2]
        after = ranges[end][1]
        span = end - index + 1
        for offset in range(index, end):
            position = before + (after - before) \
                * (offset - index + 1) / span
            ranges[offset][1] = ranges[offset][2] = position
        index = end
    previous_end = None
    for entry in ranges:
        if previous_end is not None:
            entry[1] = max(entry[1], previous_end)
        entry[2] = max(entry[2], entry[1])
        previous_end = entry[2]
    kept = []
    for index, (color, start, end) in enumerate(ranges):
        paints = end > start \
            or index == 0 and start > 0 \
            or index == len(ranges) - 1 and end < 100 \
            or index > 0 and start > ranges[index - 1][2] \
            or index + 1 < len(ranges) \
            and ranges[index + 1][1] > end
        if paints:
            kept.append(color)
    return kept


def _background_position_axes(tokens):
    """The (x, y) components of a background-position
    token list: a keyword, a percentage/length, or the
    offset token of a side-offset pair (right 10px),
    per axis."""
    sides = ("left", "right", "top", "bottom", "center")
    if len(tokens) >= 3:
        axes = [None, None]
        index = 0
        while index < len(tokens):
            side = tokens[index]
            offset = None
            if index + 1 < len(tokens) \
                    and tokens[index + 1] not in sides:
                offset = tokens[index + 1]
                index += 1
            component = offset if offset is not None \
                else side
            if side in ("left", "right"):
                axes[0] = component
            elif side in ("top", "bottom"):
                axes[1] = component
            index += 1
        return axes
    if len(tokens) == 1:
        token = tokens[0]
        if token in ("left", "right"):
            return [token, "center"]
        if token in ("top", "bottom"):
            return ["center", token]
        return [token, "center"]
    if len(tokens) == 2:
        first, second = tokens
        if first in ("top", "bottom") and second in (
                "left", "right", "center"):
            return [second, first]
        if first in ("top", "bottom"):
            return [second, first]
        return [first, second]
    return [None, None]


def _position_component_shifts(component):
    """Whether a position component shifts a full-size
    tile off the area it would cover: a nonzero length
    (or a length-percentage whose length part cannot
    be shown zero) does; a keyword, a percentage
    (which aligns a full-size tile exactly), and a
    zero length do not."""
    if component is None or component in (
            "left", "right", "top", "bottom", "center"):
        return False
    part = _css_eval(component)
    if part is None or part is _CSS_INVALID:
        return True
    magnitude, unit = part
    if unit == "%":
        return False
    return magnitude != 0 or magnitude != magnitude


def _background_layer_covers(size, position, repeat,
                             position_x=None,
                             position_y=None):
    """Whether a background layer's extent is shown to
    cover the text area, judged by size, repeat, and
    position together: the default layer (auto size,
    repeating) covers; a zero dimension paints
    nothing; a partial or fixed-length dimension
    covers only by tiling in that axis (repeat/round,
    not space, whose tiles leave gaps); cover covers,
    contain does not; and a non-repeating axis whose
    tile is shifted by a nonzero length position
    leaves part of the area to what is beneath. A
    differing layer whose extent cannot be shown to
    cover contributes nothing to the backdrop surface
    -- fail closed -- while a genuinely covering layer
    (full size, cover, a repeating tile) reads as the
    backdrop it paints. var()/env() extent is the
    named limit and keeps its covering reading."""
    for value in (size, position, repeat,
                  position_x, position_y):
        if value and re.search(
                r"\b(?:var|env)\s*\(", value):
            return True
    repeat_tokens = _css_tokens(repeat) if repeat \
        else ["repeat"]
    if repeat_tokens == ["repeat-x"]:
        tiling = [True, False]
    elif repeat_tokens == ["repeat-y"]:
        tiling = [False, True]
    elif len(repeat_tokens) == 1:
        tiling = [repeat_tokens[0] in ("repeat", "round")] * 2
    else:
        tiling = [token in ("repeat", "round")
                  for token in repeat_tokens[:2]]
    size_tokens = _css_tokens(size) if size else ["auto"]
    if size_tokens == ["cover"]:
        dimensions = ["full", "full"]
    elif size_tokens == ["contain"]:
        dimensions = ["partial", "partial"]
    else:
        if len(size_tokens) == 1:
            size_tokens = size_tokens + ["auto"]
        dimensions = []
        for token in size_tokens[:2]:
            if token == "auto":
                dimensions.append("full")
                continue
            part = _css_eval(token)
            if part is None or part is _CSS_INVALID:
                dimensions.append("partial")
                continue
            magnitude, unit = part
            if magnitude == 0:
                dimensions.append("zero")
            elif unit == "%" and magnitude >= 100:
                dimensions.append("full")
            else:
                dimensions.append("partial")
    if "zero" in dimensions:
        return False
    for axis in (0, 1):
        if dimensions[axis] != "full" \
                and not tiling[axis]:
            return False
    position_tokens = _css_tokens(position) \
        if position else ["0%", "0%"]
    axes = _background_position_axes(position_tokens)
    for axis, override in enumerate(
            (position_x, position_y)):
        if override:
            tokens = _css_tokens(override)
            if tokens:
                axes[axis] = tokens[-1] \
                    if len(tokens) == 2 else tokens[0]
    for axis in (0, 1):
        if not tiling[axis] \
                and _position_component_shifts(axes[axis]):
            return False
    return True


def _flatten_background_tokens(layer):
    """A background shorthand layer's tokens with the
    position/size slash separated out, so 0/0, 0 / 0,
    and center/cover read as the same token stream.
    A slash inside a function token (a gradient stop,
    calc() division) is not the separator."""
    flattened = []
    for token in _css_tokens(layer):
        if "/" in token and "(" not in token:
            pieces = token.split("/")
            for index, piece in enumerate(pieces):
                if index:
                    flattened.append("/")
                if piece:
                    flattened.append(piece)
        else:
            flattened.append(token)
    return flattened



def _is_color_value(value, depth=0):
    """Whether a value can be a CSS color at all, judged
    by the color grammar's shape -- function arity,
    legacy comma versus modern space syntax, required
    percentage/angle component types, known color
    spaces -- generically, not by spelling. rgb(1,2),
    rgb(255,0,0,0,0), hsl(0,100,50) without percent
    signs, and hwb() in comma form cannot be colors, so
    a declaration carrying one is invalid and a browser
    drops it; it must never displace an earlier hiding
    declaration. Nested colors (light-dark branches,
    color-mix components, a relative color's origin)
    are judged by the same grammar."""
    value = value.strip().lower()
    if value in _NAMED_COLORS or value in _SYSTEM_COLORS \
            or value in ("transparent", "currentcolor"):
        return True
    if value.startswith("#"):
        return bool(re.fullmatch(
            r"#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})",
            value))
    function = re.fullmatch(
        r"([a-z][a-z0-9-]*)\((.*)\)", value, re.S)
    if not function \
            or function.group(1) not in _COLOR_FUNCTIONS:
        return False
    if _has_unknown_unit(value):
        return False
    if depth >= _MAX_CSS_MATH_DEPTH:
        return True  # downstream judgement fails closed
    name, args = function.group(1), function.group(2)
    if name == "light-dark":
        parts = _split_top_level(args)
        return len(parts) == 2 and all(
            _is_color_value(part, depth + 1)
            for part in parts)
    if name == "contrast-color":
        return _is_color_value(args, depth + 1)
    if name == "color-mix":
        parts = _split_top_level(args)
        if parts and parts[0].startswith("in "):
            words = parts[0].split()
            if len(words) not in (2, 4) \
                    or words[1] not in \
                    _INTERPOLATION_SPACES \
                    or len(words) == 4 and (
                        words[2] not in (
                            "shorter", "longer",
                            "increasing", "decreasing")
                        or words[3] != "hue"):
                return False
            parts = parts[1:]
        if len(parts) != 2:
            return False
        for part in parts:
            colors = percents = 0
            for token in _css_tokens(part):
                if _is_color_value(token, depth + 1):
                    colors += 1
                elif _component_is(
                        token, {"percentage"},
                        allow_none=False):
                    percents += 1
                else:
                    return False
            if colors != 1 or percents > 1:
                return False
        return True
    # Channel grammar per function: (allowed types,
    # relative-color channel keyword) per channel.
    number_percent = {"number", "percentage"}
    hue = {"number", "angle"}
    percent_only = {"percentage"}
    specs = {
        "rgb": [(number_percent, "r"),
                (number_percent, "g"),
                (number_percent, "b")],
        "rgba": [(number_percent, "r"),
                 (number_percent, "g"),
                 (number_percent, "b")],
        "hsl": [(hue, "h"), (percent_only, "s"),
                (percent_only, "l")],
        "hsla": [(hue, "h"), (percent_only, "s"),
                 (percent_only, "l")],
        "hwb": [(hue, "h"), (percent_only, "w"),
                (percent_only, "b")],
        "lab": [(number_percent, "l"),
                (number_percent, "a"),
                (number_percent, "b")],
        "oklab": [(number_percent, "l"),
                  (number_percent, "a"),
                  (number_percent, "b")],
        "lch": [(number_percent, "l"),
                (number_percent, "c"), (hue, "h")],
        "oklch": [(number_percent, "l"),
                  (number_percent, "c"), (hue, "h")],
        "color": [(number_percent, keyword)
                  for keyword in "rgb"],
        "device-cmyk": [(number_percent, "")
                        for _ in range(4)],
    }
    spec = specs[name]
    main, alpha = _split_color_alpha(args)
    if alpha == "":
        return False  # more than one slash

    def alpha_is_valid(allow_none):
        if alpha is None:
            return True
        tokens = _css_tokens(alpha)
        return len(tokens) == 1 and _component_is(
            tokens[0], number_percent,
            allow_none=allow_none)

    comma_parts = _split_top_level(args)
    if len(comma_parts) > 1:
        # Legacy comma syntax exists only for rgb/hsl
        # (and their a-aliases): exactly three channels
        # and an optional alpha, each a single component,
        # no slash, no none keyword.
        if name not in ("rgb", "rgba", "hsl", "hsla") \
                or alpha is not None \
                or len(comma_parts) not in (3, 4):
            return False
        components = []
        for part in comma_parts:
            tokens = _css_tokens(part)
            if len(tokens) != 1:
                return False
            components.append(tokens[0])
        if not all(
                _component_is(token, types,
                              allow_none=False)
                for token, (types, _) in zip(
                    components, spec)):
            return False
        return len(components) == 3 or _component_is(
            components[3], number_percent,
            allow_none=False)
    tokens = _css_tokens(main)
    if tokens and tokens[0] == "from":
        # Relative color: from <origin> [space] channels,
        # each channel its keyword or a component of the
        # channel's type; alpha may be the alpha keyword.
        if name == "device-cmyk" or len(tokens) < 2 \
                or not _is_color_value(
                    tokens[1], depth + 1):
            return False
        channels = tokens[2:]
        if name == "color":
            if not channels \
                    or channels[0] not in _COLOR_SPACES:
                return False
            channels = channels[1:]
        if len(channels) != len(spec):
            return False
        if not all(
                token == keyword
                or name == "color"
                and token in ("x", "y", "z")
                or _component_is(token, types)
                for token, (types, keyword) in zip(
                    channels, spec)):
            return False
        return alpha == "alpha" or alpha_is_valid(True)
    if name == "color":
        if not tokens or tokens[0] not in _COLOR_SPACES:
            return False
        tokens = tokens[1:]
    if len(tokens) != len(spec):
        return False
    if not all(
            _component_is(token, types)
            for token, (types, _) in zip(tokens, spec)):
        return False
    return alpha_is_valid(True)


def _color_alpha_value(value, depth=0):
    """A color's alpha as a float, or None when it rests
    on an unjudged value. Judged generically, in
    whatever spelling carries it: the transparent
    keyword, hex alpha digits, any color function's
    alpha component (slash form, or the fourth comma
    component -- itself possibly a math function), a
    named color (opaque), or color-mix() of components
    whose percentage-weighted alphas sum. No color
    function is enumerated; the alpha position and the
    mix weights are the category."""
    value = value.strip()
    if value == "transparent":
        return 0.0
    if re.fullmatch(r"#[0-9a-f]{3}|#[0-9a-f]{6}", value):
        return 1.0
    if re.fullmatch(r"#[0-9a-f]{4}", value):
        return int(value[-1], 16) / 15
    if re.fullmatch(r"#[0-9a-f]{8}", value):
        return int(value[-2:], 16) / 255
    function = re.fullmatch(
        r"([a-z][a-z0-9-]*)\((.*)\)", value, re.S)
    if not function:
        # A named color is opaque; currentcolor, system
        # colors, and non-color keywords rest on context
        # or are invalid, so their alpha is unjudged.
        if value in _NAMED_COLORS:
            return 1.0
        return None
    name, args = function.group(1), function.group(2)
    if name == "light-dark":
        # The scheme is not known here, so the alpha is
        # judged only when both branches agree on it:
        # light-dark(transparent, transparent) is
        # transparent in either scheme, a mixed pair is
        # context-dependent and unjudged.
        if depth >= _MAX_CSS_MATH_DEPTH:
            raise _UnjudgedCssMath(
                "light-dark() nested past "
                f"{_MAX_CSS_MATH_DEPTH} levels in a judged "
                "value; failing closed")
        parts = _split_top_level(args)
        if len(parts) != 2:
            return None
        alphas = [_color_alpha_value(part, depth + 1)
                  for part in parts]
        if any(alpha is None for alpha in alphas):
            return None
        if all(alpha <= 0 for alpha in alphas):
            return 0.0
        return alphas[0] if alphas[0] == alphas[1] else None
    if name == "color-mix":
        if depth >= _MAX_CSS_MATH_DEPTH:
            raise _UnjudgedCssMath(
                "color-mix() nested past "
                f"{_MAX_CSS_MATH_DEPTH} levels in a judged "
                "value; failing closed")
        parts = _split_top_level(args)
        if parts and parts[0].startswith("in "):
            parts = parts[1:]
        if len(parts) < 2:
            return None
        components = []
        for part in parts:
            percent, color_tokens = None, []
            for token in _css_tokens(part):
                evaluated = _css_eval(token)
                if evaluated is not None \
                        and evaluated is not _CSS_INVALID \
                        and evaluated[1] == "%" \
                        and percent is None:
                    percent = evaluated[0]
                else:
                    color_tokens.append(token)
            components.append((
                percent,
                _color_alpha_value(
                    " ".join(color_tokens), depth + 1)))
        specified = sum(percent for percent, _ in
                        components if percent is not None)
        missing = sum(1 for percent, _ in components
                      if percent is None)
        # An unspecified percentage takes an equal share
        # of what the specified ones leave; weights are
        # then normalized, which cannot create alpha
        # where every weighted component has none.
        share = max(0.0, 100.0 - specified) / missing \
            if missing else 0.0
        total = 0.0
        for percent, alpha in components:
            weight = share if percent is None else percent
            if weight == 0:
                continue
            if alpha is None:
                return None
            total += weight * alpha
        return total / 100
    # The alpha component: after a top-level slash, or
    # the fourth comma component. A slash inside a
    # nested function is not the alpha separator.
    alpha, depth_paren = None, 0
    for index, ch in enumerate(args):
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren = max(0, depth_paren - 1)
        elif ch == "/" and depth_paren == 0:
            alpha = args[index + 1:].strip()
    if alpha is None:
        parts = _split_top_level(args)
        if len(parts) == 4:
            alpha = parts[3]
        elif len(parts) == 3:
            return 1.0  # no alpha component: opaque
        else:
            return None
    return _css_number(alpha)


def _color_alpha_is_zero(value, scheme=None):
    """A color fully transparent in the scheme that
    paints it: a declared single color-scheme selects
    the light-dark() branch, so
    light-dark(red, transparent) under color-scheme:
    dark is transparent, while undeclared it is
    transparent only when both branches are."""
    value = value.strip().lower()
    function = re.fullmatch(
        r"light-dark\((.*)\)", value, re.S)
    if function and scheme in ("light", "dark"):
        parts = _split_top_level(function.group(1))
        if len(parts) == 2:
            return _color_alpha_is_zero(
                parts[0] if scheme == "light" else parts[1],
                scheme)
    alpha = _color_alpha_value(value)
    return alpha is not None and alpha <= 0


def _angle_is_edge_on(value):
    """An angle whose cosine is zero (90deg, 270deg,
    0.25turn, ...): a rotateX/rotateY there presents
    the element edge-on, with zero projected area."""
    part = _css_eval(value)
    if part is None or part is _CSS_INVALID \
            or part[1] != "deg":
        return False
    return abs(part[0] % 180 - 90) < 1e-9


def _clip_path_is_empty(value):
    """A clip-path with zero visible area, judged by
    shape geometry: inset() whose opposite sides meet,
    a zero radius on either axis of a circle/ellipse, a
    rect/xywh with no width or height, or a polygon
    whose vertices are collinear (or fewer than three).
    Percentages are judged against the element box;
    lengths only when a single inset is far past any
    plausible element size. A clip function this cannot
    judge geometrically -- path(), url(), shape(), any
    other -- fails closed as empty rather than passing
    unjudged, so a claim clipped by one never satisfies
    the guard."""
    for name, args in _css_functions(value):
        tokens = _css_tokens(args)
        if name == "inset" and tokens:
            sides = tokens[:4]
            # Drop a trailing "round ..." radius clause.
            if "round" in sides:
                sides = sides[:sides.index("round")]
            if len(sides) == 1:
                sides = sides * 4
            elif len(sides) == 2:
                sides = [sides[0], sides[1],
                         sides[0], sides[1]]
            elif len(sides) == 3:
                sides = [sides[0], sides[1],
                         sides[2], sides[1]]
            if len(sides) != 4:
                continue
            parsed = [_css_length(side) for side in sides]
            if any(part is None for part in parsed):
                continue
            for first, second in ((0, 2), (1, 3)):
                a, b = parsed[first], parsed[second]
                if a[1] == b[1] == "%" \
                        and a[0] + b[0] >= 100:
                    return True
                if any(part[0] >= 999 and part[1] == "px"
                       or part[0] >= 100
                       and part[1] == "%"
                       for part in (a, b)):
                    return True
        elif name == "circle" and tokens:
            if _is_zero_length(tokens[0]):
                return True
        elif name == "ellipse" and tokens:
            # Either radius at zero collapses the ellipse
            # to a line or point, whatever the other is.
            radii = tokens[:2]
            if any(_is_zero_length(radius)
                   for radius in radii):
                return True
        elif name == "xywh" and len(tokens) >= 4:
            if _is_zero_length(tokens[2]) \
                    or _is_zero_length(tokens[3]):
                return True
        elif name == "rect" and len(tokens) >= 4:
            parsed = [_css_length(token)
                      for token in tokens[:4]]
            if _rect_is_empty(parsed):
                return True
        elif name == "polygon":
            if tokens and tokens[0] in ("evenodd",
                                        "nonzero"):
                tokens = tokens[1:]
            if any(re.search(r"\b(?:var|env)\s*\(", token)
                   for token in tokens):
                continue  # named honest limit
            parsed = [_css_length(token) for token in tokens]
            if len(parsed) < 6 or len(parsed) % 2 \
                    or any(part is None for part in parsed):
                # Fewer than three points, a dangling
                # coordinate, or a coordinate that is not
                # a length/percentage: no judged area.
                return True
            points = [(parsed[i], parsed[i + 1])
                      for i in range(0, len(parsed), 2)]
            # Coordinates compare per axis; a zero adopts
            # its axis unit. Mixed nonzero units on an
            # axis cannot be placed against each other
            # here, so that polygon fails closed.
            axes = []
            for axis in (0, 1):
                units = {point[axis][1] for point in points
                         if point[axis][0] != 0}
                if len(units) > 1:
                    return True
                axes.append([point[axis][0]
                             for point in points])
            xs, ys = axes
            # Collinearity, not signed area: a bowtie's
            # signed area is zero while its lobes render,
            # but vertices on one line bound no area.
            origin = next(
                (i for i in range(len(xs))
                 if xs[i] != xs[0] or ys[i] != ys[0]), None)
            if origin is None:
                return True  # every vertex the same point
            dx = xs[origin] - xs[0]
            dy = ys[origin] - ys[0]
            scale = max(1.0, abs(dx), abs(dy),
                        max(abs(x) for x in xs),
                        max(abs(y) for y in ys))
            if all(abs((x - xs[0]) * dy
                       - (y - ys[0]) * dx)
                   <= 1e-9 * scale * scale
                   for x, y in zip(xs, ys)):
                return True
        else:
            # path(), url(), shape(), and any other clip
            # function: unjudged geometry fails closed.
            return True
    return False


def _transform_is_degenerate(value):
    """A transform with zero projected area or a far
    off-screen translation, judged by function geometry
    generically: any zero scale factor on a rendered
    axis, a singular matrix, an edge-on rotateX/rotateY,
    or a far translate on either axis."""
    for name, args in _css_functions(value):
        tokens = _css_tokens(args)
        if name in ("scale", "scalex", "scaley") \
                and tokens:
            factors = [_css_number(token)
                       for token in tokens[:2]]
            if any(factor == 0 for factor in factors):
                return True
        elif name == "scale3d" and len(tokens) >= 2:
            factors = [_css_number(token)
                       for token in tokens[:2]]
            if any(factor == 0 for factor in factors):
                return True
        elif name == "matrix" and len(tokens) == 6:
            numbers = [_css_number(token) for token in tokens]
            if all(number is not None for number in numbers) \
                    and numbers[0] * numbers[3] \
                    - numbers[1] * numbers[2] == 0:
                return True
        elif name in ("rotatex", "rotatey") and tokens:
            if _angle_is_edge_on(tokens[0]):
                return True
        elif name in ("translate", "translatex",
                      "translatey", "translate3d"):
            axes = tokens[:1] if name == "translatex" \
                else tokens[1:2] if name == "translatey" \
                else tokens[:2]
            if any(_is_far_offscreen(axis) for axis in axes):
                return True
    return False


# Logical properties folded to physical, so a judged
# longhand is judged however it is spelled:
# inset-inline-start is left in LTR and right under
# direction:rtl in the same style (the inline entries
# swap in _effective_declarations), margin-block-start
# is margin-top, inline-size is width, and so on.
_LOGICAL_PROPS = {
    "inset-inline-start": "left",
    "inset-inline-end": "right",
    "inset-block-start": "top",
    "inset-block-end": "bottom",
    "margin-inline-start": "margin-left",
    "margin-inline-end": "margin-right",
    "margin-block-start": "margin-top",
    "margin-block-end": "margin-bottom",
    "padding-inline-start": "padding-left",
    "padding-inline-end": "padding-right",
    "padding-block-start": "padding-top",
    "padding-block-end": "padding-bottom",
    "inline-size": "width",
    "block-size": "height",
    "min-inline-size": "min-width",
    "max-inline-size": "max-width",
    "min-block-size": "min-height",
    "max-block-size": "max-height",
    "overflow-inline": "overflow-x",
    "overflow-block": "overflow-y",
}
_LOGICAL_SHORTHANDS = {
    "inset-inline": ("left", "right"),
    "inset-block": ("top", "bottom"),
    "margin-inline": ("margin-left", "margin-right"),
    "margin-block": ("margin-top", "margin-bottom"),
    "padding-inline": ("padding-left", "padding-right"),
    "padding-block": ("padding-top", "padding-bottom"),
}


# CSS-wide keywords are valid for every property and
# read as the inherited/initial value; var()/env() are
# the named honest limit. Both keep their current
# reading in the cascade below.
_CSS_WIDE_KEYWORDS = frozenset((
    "initial", "inherit", "unset", "revert",
    "revert-layer"))


def _numeric_value_is_valid(value, categories,
                            nonnegative=False):
    """A numeric judged value of an allowed type:
    a number/percentage/length/angle or math computing
    one. A garbage token, a value of the wrong type
    (opacity:0px, font-size:min(0,0)), an unknown unit
    (font-size:12quux, even inside calc() arithmetic),
    mixed-type math, or a malformed math expression
    (calc(12px + ), calc(12px+4px)) cannot be a value
    of the property; calc() arithmetic is judged as
    an expression, var()/env() the named limit."""
    function = re.match(r"([a-z][a-z0-9-]*)\(", value)
    if function and function.group(1) not in \
            _CSS_MATH_FUNCTIONS \
            and function.group(1) not in (
                "calc", "var", "env"):
        return False  # a gradient/url/color is no number
    if _has_unknown_unit(value):
        return False
    part = _css_eval(value)
    if part is _CSS_INVALID:
        return False
    if part is None:
        return bool(re.search(
            r"\b(?:var|env)\s*\(", value))
    magnitude, unit = part
    if _css_category(unit) == "length-percentage" \
            and {"length", "percentage"} <= categories:
        return not nonnegative or magnitude >= 0
    if _css_category(unit) not in categories:
        # A plain unitless zero is a length/percentage;
        # a math number (unit "number") is not.
        if not (unit == "" and magnitude == 0
                and categories & {"length", "percentage"}):
            return False
    return not nonnegative or magnitude >= 0


def _function_arg_tokens(args, comma):
    """A function's argument tokens under its separator
    grammar, or None when the shape is wrong: comma
    functions (transform) take comma-separated single
    components -- scale(1 1) is invalid -- and space
    functions (clip-path, filter) take space-separated
    components with no top-level comma."""
    if comma:
        tokens = []
        for part in _split_top_level(args):
            part_tokens = _css_tokens(part)
            if len(part_tokens) != 1:
                return None
            tokens.append(part_tokens[0])
        return tokens
    if len(_split_top_level(args)) > 1:
        return None
    return _css_tokens(args)


def _position_is_valid(tokens):
    """A <position> of one to four tokens: side/center
    keywords and length/percentage offsets, opposing
    sides never together, offsets only after a side in
    the three/four-token forms (circle(1px at left
    10px top)), at most two bare lengths."""
    sides = ("left", "right", "top", "bottom", "center")
    if not 1 <= len(tokens) <= 4:
        return False
    if not all(
            token in sides
            or _numeric_value_is_valid(
                token, {"length", "percentage"})
            for token in tokens):
        return False
    if "left" in tokens and "right" in tokens \
            or "top" in tokens and "bottom" in tokens:
        return False
    if len(tokens) <= 2:
        return sum(
            1 for token in tokens
            if token not in sides) <= 2
    # Three/four tokens: side [offset] side [offset].
    index = 0
    for _ in range(2):
        if index >= len(tokens) \
                or tokens[index] not in sides[:-1]:
            return False
        index += 1
        if index < len(tokens) \
                and tokens[index] not in sides:
            index += 1
    return index == len(tokens)


def _radius_is_valid(tokens):
    """A border-radius clause after round: one to four
    length/percentage radii, optionally a slash and
    one to four more."""
    groups = [[]]
    for token in tokens:
        for piece in token.split("/"):
            if piece:
                groups[-1].append(piece)
            if token.endswith("/") or "/" in token:
                groups.append([])
        if "/" in token and not token.endswith("/"):
            groups.pop()
    groups = [group for group in groups if group]
    if not 1 <= len(groups) <= 2:
        return False
    return all(
        1 <= len(group) <= 4 and all(
            _numeric_value_is_valid(
                token, {"length", "percentage"},
                nonnegative=True)
            for token in group)
        for group in groups)


def _clip_shape_is_valid(name, args):
    """One basic-shape function's grammar shape:
    argument count and component types per shape, so
    circle(1px 2px 3px), ellipse(1px), inset with five
    sides, and a two-point polygon are invalid and a
    browser drops them. path()/shape() geometry fails
    closed downstream, so only path()'s quoted-string
    shape is checked here."""
    length_percent = {"length", "percentage"}
    if name == "path":
        parts = _split_top_level(args)
        if len(parts) == 2 \
                and parts[0] in ("evenodd", "nonzero"):
            parts = parts[1:]
        return len(parts) == 1 and len(parts[0]) >= 2 \
            and parts[0][0] in "\"'" \
            and parts[0][-1] == parts[0][0]
    if name == "shape":
        return bool(args.strip())
    if name == "polygon":
        parts = _split_top_level(args)
        if parts and parts[0] in ("evenodd", "nonzero"):
            parts = parts[1:]
        if len(parts) < 3:
            return False
        for part in parts:
            tokens = _css_tokens(part)
            if len(tokens) != 2 or not all(
                    _numeric_value_is_valid(
                        token, length_percent)
                    for token in tokens):
                return False
        return True
    tokens = _function_arg_tokens(args, comma=False)
    if tokens is None:
        return False
    if name in ("inset", "rect", "xywh"):
        if "round" in tokens:
            split = tokens.index("round")
            sides, radius = tokens[:split], \
                tokens[split + 1:]
            if not radius or not _radius_is_valid(radius):
                return False
        else:
            sides = tokens
        if name == "inset":
            return 1 <= len(sides) <= 4 and all(
                _numeric_value_is_valid(
                    token, length_percent)
                for token in sides)
        if len(sides) != 4:
            return False
        if name == "rect":
            return all(
                token == "auto"
                or _numeric_value_is_valid(
                    token, length_percent)
                for token in sides)
        return all(
            _numeric_value_is_valid(
                token, length_percent,
                nonnegative=index >= 2)
            for index, token in enumerate(sides))
    if name in ("circle", "ellipse"):
        if "at" in tokens:
            split = tokens.index("at")
            radii, position = tokens[:split], \
                tokens[split + 1:]
            if not _position_is_valid(position):
                return False
        else:
            radii = tokens
        if name == "circle":
            return len(radii) <= 1 and all(
                token in ("closest-side", "farthest-side")
                or _numeric_value_is_valid(
                    token, length_percent,
                    nonnegative=True)
                for token in radii)
        return len(radii) in (0, 2) and all(
            token in ("closest-side", "farthest-side")
            or _numeric_value_is_valid(
                token, length_percent, nonnegative=True)
            for token in radii)
    return False



# Properties whose values are judged by rendering
# category; a malformed math expression anywhere in
# one of their values invalidates the declaration.
_JUDGED_PROPS = frozenset((
    "visibility", "content-visibility", "overflow-x",
    "overflow-y", "position", "direction",
    "color-scheme", "display", "opacity", "zoom",
    "color", "background-color", "text-fill-color",
    "fill", "font-size", "width", "height", "min-width",
    "min-height", "max-width", "max-height", "left",
    "top", "right", "bottom", "margin-left",
    "margin-right", "margin-top", "margin-bottom",
    "padding-left", "padding-right", "padding-top",
    "padding-bottom", "line-height", "text-indent",
    "clip-path", "clip", "transform", "filter",
    "backdrop-filter", "scale", "rotate", "translate",
    "background", "background-image", "background-size",
    "background-position", "background-repeat",
    "background-position-x", "background-position-y"))


def _has_invalid_math(value):
    """A malformed calc()/math expression anywhere in a
    judged value -- inside a color channel, a transform
    argument, a clip radius, a gradient stop, a
    background size -- judged as an expression, not by
    the property grammar that carries it: rgb(calc(255
    + ) 0 0) and scale(calc(1 + )) are declarations a
    browser drops, var() elsewhere in the value
    notwithstanding. Quoted stretches and url(...)
    targets are not math. One linear scan; each math
    function is evaluated once, outermost first."""
    index, end, quote = 0, len(value), None
    while index < end:
        ch = value[index]
        if quote:
            if ch == quote:
                quote = None
            index += 1
            continue
        if ch in "\"'":
            quote = ch
            index += 1
            continue
        if ch.isalpha() or ch == "-":
            start = index
            while index < end and (
                    value[index].isalnum()
                    or value[index] in "-_"):
                index += 1
            name = value[start:index]
            if index < end and value[index] == "(" and (
                    name == "calc"
                    or name in _CSS_MATH_FUNCTIONS
                    or name == "url"):
                depth, cursor, inner_quote = 0, index, None
                while cursor < end:
                    inner = value[cursor]
                    if inner_quote:
                        if inner == inner_quote:
                            inner_quote = None
                    elif inner in "\"'":
                        inner_quote = inner
                    elif inner == "(":
                        depth += 1
                    elif inner == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    cursor += 1
                if name != "url" and _css_eval(
                        value[start:cursor + 1]) \
                        is _CSS_INVALID:
                    return True
                index = cursor + 1
            continue
        index += 1
    return False


def _declaration_is_valid(prop, value):
    """Whether a declaration's value can be a value of
    its property, judged by the property's value
    grammar shape -- keyword set and arity, numeric
    type and known units, color function arity and
    component types, transform/clip/filter function
    arity and argument types -- generically, not by
    spelling. A browser drops an invalid declaration,
    so it must not displace an earlier valid one in
    the cascade: opacity:0;opacity:banana stays
    invisible, as do display:none;display:block block
    block, font-size:0;font-size:12quux, and
    transform:scale(0);transform:scale(1,2,3). Only
    judged properties are checked; anything else is
    accepted untouched, and valid CSS-wide keywords
    and var()/env() keep their current reading."""
    if not value:
        return False
    if value in _CSS_WIDE_KEYWORDS:
        return True
    # Unbalanced parentheses cannot be a value (quoted
    # stretches, as in url("..."), do not count).
    depth, quote = 0, None
    for ch in value:
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    if depth or quote:
        return False
    if prop in _JUDGED_PROPS and _has_invalid_math(value):
        return False
    if re.search(r"\b(?:var|env)\s*\(", value):
        return True
    keyword_props = {
        "visibility": ("visible", "hidden", "collapse"),
        "content-visibility": ("visible", "hidden",
                               "auto"),
        "overflow-x": ("visible", "hidden", "clip",
                       "scroll", "auto"),
        "overflow-y": ("visible", "hidden", "clip",
                       "scroll", "auto"),
        "position": ("static", "relative", "absolute",
                     "fixed", "sticky"),
        "direction": ("ltr", "rtl"),
    }
    if prop in keyword_props:
        return value in keyword_props[prop]
    if prop == "color-scheme":
        tokens = value.split()
        if tokens == ["normal"]:
            return True
        schemes = [token for token in tokens
                   if token != "only"]
        return bool(schemes) \
            and tokens.count("only") <= 1 \
            and len(set(schemes)) == len(schemes) \
            and all(re.fullmatch(
                r"--[a-z0-9-]+|[a-z][a-z0-9-]*", token)
                for token in schemes)
    if prop == "display":
        # Keyword arity is the grammar: one keyword, an
        # outside/inside pair, or a list-item triple --
        # never display:block block block.
        tokens = value.split()
        if len(tokens) == 1:
            return tokens[0] in (
                "none", "contents", "block", "inline",
                "run-in", "flow", "flow-root", "flex",
                "grid", "ruby", "table", "list-item",
                "inline-block", "inline-flex",
                "inline-grid", "inline-table",
                "table-row", "table-cell", "table-column",
                "table-row-group", "table-header-group",
                "table-footer-group",
                "table-column-group", "table-caption",
                "ruby-base", "ruby-text",
                "ruby-base-container",
                "ruby-text-container") \
                or tokens[0].startswith("-")
        outside = ("block", "inline", "run-in")
        inside = ("flow", "flow-root", "table", "flex",
                  "grid", "ruby")
        if len(tokens) == 2:
            return tokens[0] in outside \
                and tokens[1] in inside \
                or "list-item" in tokens and all(
                    token in outside + (
                        "flow", "flow-root", "list-item")
                    for token in tokens) \
                and sum(token in outside
                        for token in tokens) <= 1
        if len(tokens) == 3:
            return tokens.count("list-item") == 1 \
                and sum(token in outside
                        for token in tokens) == 1 \
                and sum(token in ("flow", "flow-root")
                        for token in tokens) == 1
        return False
    if prop in ("opacity", "zoom"):
        return value == "normal" and prop == "zoom" \
            or _numeric_value_is_valid(
                value, {"number", "percentage"})
    if prop in ("color", "background-color",
                "text-fill-color"):
        return _is_color_value(value)
    if prop == "fill":
        return value in ("none", "context-fill",
                         "context-stroke") \
            or len(_css_tokens(value)) == 1 \
            and value.startswith("url(") \
            or _is_color_value(value)
    if prop == "font-size":
        return value in (
            "xx-small", "x-small", "small", "medium",
            "large", "x-large", "xx-large", "xxx-large",
            "smaller", "larger", "math") \
            or _numeric_value_is_valid(
                value, {"length", "percentage"},
                nonnegative=True)
    if prop in ("width", "height", "min-width",
                "min-height", "max-width", "max-height"):
        if value in (
                "auto", "none", "min-content",
                "max-content", "fit-content", "stretch"):
            return True
        fit = re.fullmatch(r"fit-content\((.*)\)", value)
        if fit:
            return _numeric_value_is_valid(
                fit.group(1).strip(),
                {"length", "percentage"},
                nonnegative=True)
        return _numeric_value_is_valid(
            value, {"length", "percentage"},
            nonnegative=True)
    if prop in ("left", "top", "right", "bottom",
                "margin-left", "margin-right",
                "margin-top", "margin-bottom",
                "padding-left", "padding-right",
                "padding-top", "padding-bottom"):
        return value == "auto" \
            and not prop.startswith("padding") \
            or _numeric_value_is_valid(
                value, {"length", "percentage"},
                nonnegative=prop.startswith("padding"))
    if prop == "line-height":
        return value == "normal" \
            or _numeric_value_is_valid(
                value, {"number", "length", "percentage"},
                nonnegative=True)
    if prop == "text-indent":
        tokens = value.split()
        lengths = [token for token in tokens
                   if token not in ("hanging", "each-line")]
        return bool(tokens) and len(lengths) == 1 \
            and tokens.count("hanging") <= 1 \
            and tokens.count("each-line") <= 1 \
            and _numeric_value_is_valid(
                lengths[0], {"length", "percentage"})
    if prop == "clip-path":
        if value == "none":
            return True
        tokens = _css_tokens(value)
        if len(tokens) == 1 and tokens[0].startswith(
                "url("):
            return True
        shapes = boxes = 0
        for token in tokens:
            if token in ("content-box", "padding-box",
                         "border-box", "margin-box",
                         "fill-box", "stroke-box",
                         "view-box"):
                boxes += 1
                continue
            functions = _css_functions(token)
            if len(functions) != 1 or functions[0][0] \
                    not in ("inset", "circle", "ellipse",
                            "polygon", "path", "rect",
                            "xywh", "shape") \
                    or not _clip_shape_is_valid(
                        *functions[0]):
                return False
            shapes += 1
        return shapes == 1 and boxes <= 1
    if prop == "clip":
        if value == "auto":
            return True
        functions = _css_functions(value)
        if len(functions) != 1 \
                or functions[0][0] != "rect" \
                or len(_css_tokens(value)) != 1:
            return False
        tokens = _function_arg_tokens(
            functions[0][1], comma=True)
        if tokens is None:
            tokens = _function_arg_tokens(
                functions[0][1], comma=False)
        return tokens is not None and len(tokens) == 4 \
            and all(
                token == "auto"
                or _numeric_value_is_valid(
                    token, {"length", "percentage"})
                for token in tokens)
    if prop == "transform":
        if value == "none":
            return True
        functions = _css_functions(value)
        if not functions or _css_tokens(value) != [
                token for token in _css_tokens(value)
                if "(" in token]:
            return False
        number = {"number"}
        number_percent = {"number", "percentage"}
        length = {"length"}
        length_percent = {"length", "percentage"}
        angle = {"angle"}
        # (minimum arguments, argument types by position)
        specs = {
            "matrix": (6, [number] * 6),
            "matrix3d": (16, [number] * 16),
            "translate": (1, [length_percent] * 2),
            "translatex": (1, [length_percent]),
            "translatey": (1, [length_percent]),
            "translatez": (1, [length]),
            "translate3d": (3, [length_percent,
                                length_percent, length]),
            "scale": (1, [number_percent] * 2),
            "scalex": (1, [number_percent]),
            "scaley": (1, [number_percent]),
            "scalez": (1, [number_percent]),
            "scale3d": (3, [number_percent] * 3),
            "rotate": (1, [angle]),
            "rotatex": (1, [angle]),
            "rotatey": (1, [angle]),
            "rotatez": (1, [angle]),
            "rotate3d": (4, [number, number, number,
                             angle]),
            "skew": (1, [angle] * 2),
            "skewx": (1, [angle]),
            "skewy": (1, [angle]),
            "perspective": (1, [length]),
        }
        for name, args in functions:
            if name not in specs:
                return False
            minimum, types = specs[name]
            tokens = _function_arg_tokens(args, comma=True)
            if tokens is None \
                    or not minimum <= len(tokens) \
                    <= len(types):
                return False
            if name == "perspective" \
                    and tokens == ["none"]:
                continue
            if not all(
                    _numeric_value_is_valid(
                        token, allowed,
                        nonnegative=name == "perspective")
                    for token, allowed in zip(
                        tokens, types)):
                return False
        return True
    if prop in ("filter", "backdrop-filter"):
        if value == "none":
            return True
        functions = _css_functions(value)
        if not functions or _css_tokens(value) != [
                token for token in _css_tokens(value)
                if "(" in token]:
            return False
        for name, args in functions:
            if name == "url":
                continue
            tokens = _function_arg_tokens(
                args, comma=False)
            if tokens is None:
                return False
            if name == "drop-shadow":
                lengths = [token for token in tokens
                            if not _is_color_value(token)]
                colors = len(tokens) - len(lengths)
                if colors > 1 \
                        or not 2 <= len(lengths) <= 3 \
                        or not all(
                            _numeric_value_is_valid(
                                token, {"length"})
                            for token in lengths):
                    return False
                continue
            specs = {
                "blur": ({"length"}, True),
                "brightness": ({"number", "percentage"},
                               True),
                "contrast": ({"number", "percentage"},
                             True),
                "grayscale": ({"number", "percentage"},
                              True),
                "invert": ({"number", "percentage"}, True),
                "opacity": ({"number", "percentage"},
                            True),
                "saturate": ({"number", "percentage"},
                             True),
                "sepia": ({"number", "percentage"}, True),
                "hue-rotate": ({"angle"}, False),
            }
            if name not in specs or len(tokens) != 1:
                return False
            categories, nonnegative = specs[name]
            if not _numeric_value_is_valid(
                    tokens[0], categories,
                    nonnegative=nonnegative):
                return False
        return True
    if prop == "scale":
        return value == "none" or 1 <= len(
            _css_tokens(value)) <= 3 and all(
                _numeric_value_is_valid(
                    token, {"number", "percentage"})
                for token in _css_tokens(value))
    if prop == "rotate":
        tokens = _css_tokens(value)
        if value == "none":
            return True
        if len(tokens) == 1:
            return _numeric_value_is_valid(
                tokens[0], {"angle"})
        if len(tokens) == 2:
            return tokens[0] in ("x", "y", "z") \
                and _numeric_value_is_valid(
                    tokens[1], {"angle"})
        return len(tokens) == 4 and all(
            _numeric_value_is_valid(token, {"number"})
            for token in tokens[:3]) \
            and _numeric_value_is_valid(
                tokens[3], {"angle"})
    if prop == "translate":
        tokens = _css_tokens(value)
        return value == "none" \
            or 1 <= len(tokens) <= 3 and all(
                _numeric_value_is_valid(
                    token,
                    {"length"} if index == 2
                    else {"length", "percentage"})
                for index, token in enumerate(tokens))
    if prop == "background-repeat":
        for layer in _split_top_level(value):
            tokens = _css_tokens(layer)
            if tokens in (["repeat-x"], ["repeat-y"]):
                continue
            if not 1 <= len(tokens) <= 2 or not all(
                    token in ("repeat", "no-repeat",
                               "space", "round")
                    for token in tokens):
                return False
        return True
    if prop == "background-size":
        for layer in _split_top_level(value):
            tokens = _css_tokens(layer)
            if tokens in (["cover"], ["contain"]):
                continue
            if not 1 <= len(tokens) <= 2 or not all(
                    token == "auto"
                    or _numeric_value_is_valid(
                        token, {"length", "percentage"},
                        nonnegative=True)
                    for token in tokens):
                return False
        return True
    if prop == "background-position":
        return all(
            _position_is_valid(_css_tokens(layer))
            for layer in _split_top_level(value))
    if prop in ("background-position-x",
                "background-position-y"):
        sides = ("left", "right") \
            if prop.endswith("-x") else ("top", "bottom")
        for layer in _split_top_level(value):
            tokens = _css_tokens(layer)
            if len(tokens) == 1:
                if tokens[0] not in sides + ("center",) \
                        and not _numeric_value_is_valid(
                            tokens[0],
                            {"length", "percentage"}):
                    return False
            elif len(tokens) == 2:
                if tokens[0] not in sides \
                        or not _numeric_value_is_valid(
                            tokens[1],
                            {"length", "percentage"}):
                    return False
            else:
                return False
        return True
    if prop == "background-image":
        for layer in _split_top_level(value):
            if layer == "none":
                continue
            if len(_css_tokens(layer)) != 1:
                return False
            functions = _css_functions(layer)
            if len(functions) != 1:
                return False
            name = functions[0][0]
            if name in _GRADIENT_FUNCTIONS:
                if _gradient_stops(layer) is None:
                    return False
            elif name not in ("url", "image", "image-set",
                              "cross-fade", "element",
                              "paint"):
                return False
        return True
    if prop == "background":
        layers = _split_top_level(value)
        for layer_index, layer in enumerate(layers):
            colors = images = repeats = attachments = 0
            boxes = slashes = 0
            position_tokens, size_tokens = [], []
            for token in _flatten_background_tokens(layer):
                if token == "/":
                    slashes += 1
                    continue
                target = size_tokens if slashes \
                    else position_tokens
                if _is_color_value(token):
                    colors += 1
                    continue
                if token in ("repeat-x", "repeat-y"):
                    repeats += 2
                    continue
                if token in ("repeat", "no-repeat",
                             "space", "round"):
                    repeats += 1
                    continue
                if token in ("scroll", "fixed", "local"):
                    attachments += 1
                    continue
                if token in ("border-box", "padding-box",
                             "content-box", "text"):
                    boxes += 1
                    continue
                if token in ("center", "top", "bottom",
                             "left", "right"):
                    if slashes:
                        return False
                    position_tokens.append(token)
                    continue
                if token in ("cover", "contain", "auto"):
                    if not slashes:
                        return False
                    size_tokens.append(token)
                    continue
                if token == "none":
                    images += 1
                    continue
                if _numeric_value_is_valid(
                        token, {"length", "percentage"},
                        nonnegative=bool(slashes)):
                    target.append(token)
                    continue
                functions = _css_functions(token)
                if len(functions) == 1 and (
                        functions[0][0] in
                        _GRADIENT_FUNCTIONS
                        and _gradient_stops(token)
                        is not None
                        or functions[0][0] in (
                            "url", "image", "image-set",
                            "cross-fade", "element",
                            "paint")):
                    images += 1
                    continue
                return False
            # One image and (in the final layer) one
            # color per layer, one attachment, at most
            # two repeat/box keywords and one
            # position/size slash, a position before the
            # slash, and a size of cover/contain or one
            # or two nonnegative dimensions:
            # background:blue green, background:none
            # none, and background:blue/cover are invalid.
            if images > 1 or repeats > 2 \
                    or attachments > 1 or boxes > 2 \
                    or slashes > 1 \
                    or colors > (
                        1 if layer_index
                        == len(layers) - 1 else 0) \
                    or len(position_tokens) > 4 \
                    or slashes and not position_tokens \
                    or size_tokens and (
                        size_tokens in (["cover"],
                                        ["contain"])
                        and len(size_tokens) != 1
                        or len(size_tokens) > 2
                        or any(token in ("cover", "contain")
                               for token in size_tokens)
                        and len(size_tokens) != 1):
                return False
        return True
    return True


def _effective_declarations(style, direction=None):
    """Effective inline declarations: comments removed,
    CSS escapes decoded in property and value
    (display:n\\6fne, opacit\\79:0, opacity:\\30),
    vendor prefixes folded to the standard property,
    shorthands that carry a judged longhand expanded in
    order, and the cascade within the block resolved
    (!important -- whitespace between ! and important
    included, as CSS allows -- beats normal, later
    beats earlier), so `opacity:0;opacity:1` reads as
    visible and `opacity:1 ! important;opacity:0` as
    invisible. A declaration whose value cannot be a
    value of its property (or is empty) is dropped as
    a browser drops it and never displaces an earlier
    valid one, !important included; valid CSS-wide
    keywords and var() keep their reading. Logical
    properties fold to physical under the effective
    direction (the style's own, else the inherited
    direction passed in): direction:rtl makes
    margin-inline-start the right margin and
    inset-inline-end the left offset, wherever the
    direction declaration sits in the block."""
    pieces, index = [], 0
    while True:
        start = style.find("/*", index)
        if start == -1:
            pieces.append(style[index:])
            break
        pieces.append(style[index:start])
        close = style.find("*/", start + 2)
        if close == -1:
            break
        index = close + 2
    style = "".join(pieces)
    raw = []
    for declaration in _split_top_level(style, ";"):
        prop, sep, value = declaration.partition(":")
        if not sep:
            continue
        prop = _css_unescape(prop.strip()).lower()
        prop = re.sub(r"^-(?:webkit|moz|ms|o)-", "", prop)
        value = _css_unescape(value.strip()).lower()
        important_match = re.search(
            r"!\s*important\s*$", value)
        is_important = important_match is not None
        if is_important:
            value = value[:important_match.start()].strip()
        raw.append((prop, value, is_important))
    # The effective direction: a valid ltr/rtl value,
    # !important over normal, later over earlier; an
    # invalid direction value is dropped as a browser
    # drops it and does not override a valid one.
    normal_direction = direction \
        if direction in ("ltr", "rtl") else None
    important_direction = None
    for prop, value, is_important in raw:
        if prop == "direction" and value in ("ltr", "rtl"):
            if is_important:
                important_direction = value
            else:
                normal_direction = value
    rtl = (important_direction or normal_direction) \
        == "rtl"
    logical_props = dict(_LOGICAL_PROPS)
    logical_shorthands = dict(_LOGICAL_SHORTHANDS)
    if rtl:
        # Inline start/end swap physical sides; block
        # start/end are direction-independent.
        for start_prop, end_prop in (
                ("inset-inline-start", "inset-inline-end"),
                ("margin-inline-start",
                 "margin-inline-end"),
                ("padding-inline-start",
                 "padding-inline-end")):
            logical_props[start_prop], \
                logical_props[end_prop] = \
                _LOGICAL_PROPS[end_prop], \
                _LOGICAL_PROPS[start_prop]
        for shorthand in ("inset-inline", "margin-inline",
                          "padding-inline"):
            first, second = _LOGICAL_SHORTHANDS[shorthand]
            logical_shorthands[shorthand] = (second, first)
    normal, important = {}, {}

    def declare(prop, value, is_important):
        prop = logical_props.get(prop, prop)
        if not _declaration_is_valid(prop, value):
            return False
        target = important if is_important else normal
        target[prop] = value
        return True

    for prop, value, is_important in raw:
        if prop == "overflow":
            tokens = _css_tokens(value)
            if 1 <= len(tokens) <= 2 and all(
                    _declaration_is_valid(
                        "overflow-x", token)
                    for token in tokens):
                declare("overflow-x", tokens[0], is_important)
                declare("overflow-y",
                        tokens[1] if len(tokens) > 1
                        else tokens[0], is_important)
        elif prop in logical_shorthands:
            tokens = _css_tokens(value)
            start, end = logical_shorthands[prop]
            if 1 <= len(tokens) <= 2 and all(
                    _declaration_is_valid(start, token)
                    for token in tokens):
                declare(start, tokens[0], is_important)
                declare(end,
                        tokens[1] if len(tokens) > 1
                        else tokens[0], is_important)
        elif prop in ("inset", "margin", "padding"):
            tokens = _css_tokens(value)
            probe = "left" if prop == "inset" \
                else f"{prop}-left"
            if 1 <= len(tokens) <= 4 and all(
                    _declaration_is_valid(probe, token)
                    for token in tokens):
                if len(tokens) == 1:
                    tokens = tokens * 4
                elif len(tokens) == 2:
                    tokens = [tokens[0], tokens[1],
                              tokens[0], tokens[1]]
                elif len(tokens) == 3:
                    tokens = [tokens[0], tokens[1],
                              tokens[2], tokens[1]]
                names = ("top", "right", "bottom", "left") \
                    if prop == "inset" else (
                        f"{prop}-top", f"{prop}-right",
                        f"{prop}-bottom", f"{prop}-left")
                for name, token in zip(names, tokens):
                    declare(name, token, is_important)
        elif prop == "background":
            if declare("background", value, is_important):
                # The shorthand resets the longhands:
                # every layer's image (gradient, url, or
                # none, top layer first as the longhand
                # lists them), its position, size, and
                # repeat (initial where the layer does
                # not spell them, so a layer sized or
                # positioned to zero extent is judged by
                # that extent), and the final layer's
                # color (or transparent), so lower layers
                # compose under transparent upper ones.
                layers = _split_top_level(value)
                images, sizes, positions, repeats = \
                    [], [], [], []
                for layer in layers:
                    image, repeat = "none", []
                    position, size = [], []
                    slashes = 0
                    for token in _flatten_background_tokens(
                            layer):
                        if token == "/":
                            slashes += 1
                            continue
                        functions = _css_functions(token)
                        if functions and functions[0][0] \
                                in _GRADIENT_FUNCTIONS \
                                or token.startswith((
                                    "url(", "image(",
                                    "image-set(",
                                    "cross-fade(",
                                    "element(",
                                    "paint(")):
                            image = token
                        elif token in ("repeat-x",
                                       "repeat-y",
                                       "repeat",
                                       "no-repeat",
                                       "space", "round"):
                            repeat.append(token)
                        elif token in (
                                "center", "top", "bottom",
                                "left", "right") \
                                and not slashes:
                            position.append(token)
                        elif token in ("cover", "contain",
                                       "auto") \
                                and slashes:
                            size.append(token)
                        elif _numeric_value_is_valid(
                                token,
                                {"length", "percentage"}):
                            (size if slashes
                             else position).append(token)
                    images.append(image)
                    sizes.append(" ".join(size) or "auto")
                    positions.append(
                        " ".join(position) or "0% 0%")
                    repeats.append(
                        " ".join(repeat) or "repeat")
                color = "transparent"
                for token in _css_tokens(layers[-1]):
                    if _is_color_value(token):
                        color = token
                        break
                declare("background-image",
                        ", ".join(images), is_important)
                declare("background-color", color,
                        is_important)
                declare("background-size",
                        ", ".join(sizes), is_important)
                declare("background-position",
                        ", ".join(positions), is_important)
                declare("background-repeat",
                        ", ".join(repeats), is_important)
                declare("background-position-x", "initial",
                        is_important)
                declare("background-position-y", "initial",
                        is_important)
        elif prop == "background-position":
            # The position longhand resets its axis
            # longhands, as the shorthand does.
            if declare(prop, value, is_important):
                declare("background-position-x", "initial",
                        is_important)
                declare("background-position-y", "initial",
                        is_important)
        elif prop == "font":
            # The size token of the shorthand (size or
            # size/line-height), when it sits where the
            # grammar puts it: after style/variant/
            # weight keywords, before the family.
            tokens = _css_tokens(value)
            for index, token in enumerate(tokens):
                size, slash, line_height = \
                    token.partition("/")
                length = _css_length(size)
                if slash and not _declaration_is_valid(
                        "line-height", line_height):
                    # An invalid line-height invalidates
                    # the whole shorthand; it resets
                    # nothing.
                    break
                if (length is not None and (
                        length[0] == 0 or length[1])
                        or size in (
                            "xx-small", "x-small", "small",
                            "medium", "large", "x-large",
                            "xx-large", "xxx-large",
                            "smaller", "larger")) \
                        and index + 1 < len(tokens) \
                        and all(
                            before in (
                                "normal", "italic",
                                "oblique", "small-caps",
                                "bold", "bolder", "lighter",
                                "ultra-condensed",
                                "extra-condensed",
                                "condensed",
                                "semi-condensed",
                                "semi-expanded", "expanded",
                                "extra-expanded",
                                "ultra-expanded")
                            or before.isdigit()
                            for before in tokens[:index]):
                    declare("font-size", size, is_important)
                    if slash:
                        declare("line-height", line_height,
                                is_important)
                    break
        else:
            declare(prop, value, is_important)
    effective = dict(normal)
    effective.update(important)
    if rtl:
        effective["direction"] = "rtl"
    elif "direction" in effective:
        effective["direction"] = "ltr"
    return effective


def _color_surface_entry(value, scheme=None):
    """A color as a (light-scheme, dark-scheme) pair of
    surface entries: computed RGBA where the color can
    be computed (canvas/canvastext by their scheme
    values), else the branch spelling for identity
    judgement. A declared single color-scheme collapses
    the pair to the branch it selects, so a backdrop
    painted under one scheme keeps that color for a
    descendant that declares the other."""
    value = value.strip().lower()
    values = _color_values(value)
    if values is None:
        values = {
            "canvas": [(255.0, 255.0, 255.0, 1.0),
                       (0.0, 0.0, 0.0, 1.0)],
            "canvastext": [(0.0, 0.0, 0.0, 1.0),
                           (255.0, 255.0, 255.0, 1.0)],
        }.get(value)
    if values is not None:
        pair = _scheme_pair(values, scheme)
        if pair is not None:
            return pair
    function = re.fullmatch(
        r"light-dark\((.*)\)", value, re.S)
    if function:
        parts = _split_top_level(function.group(1))
        if len(parts) == 2:
            entries = tuple(
                _color_surface_entry(part, scheme)[0]
                if scheme in ("light", "dark")
                else ("spelling", part)
                for part in parts)
            if scheme == "light":
                return (entries[0], entries[0])
            if scheme == "dark":
                return (entries[1], entries[1])
            return entries
    return (("spelling", value), ("spelling", value))


def _entry_alpha(entry):
    """A surface entry's alpha when known: computed
    entries carry it, spellings judge it generically."""
    if isinstance(entry[0], str):
        return _color_alpha_value(entry[1])
    return entry[3]


def _composite_entry(foreground, background):
    """One surface entry composited over another:
    computed colors composite by alpha (a transparent
    layer leaves what is beneath, half-alpha red over
    red is red); a spelling layer covers only when its
    alpha is known to be zero or one, else the
    composite cannot be computed and is an unknown
    spelling that fails closed downstream."""
    fore_alpha = _entry_alpha(foreground)
    if fore_alpha is not None and fore_alpha <= 0:
        return background
    if fore_alpha is not None and fore_alpha >= 1:
        return foreground
    if isinstance(foreground[0], str) \
            or isinstance(background[0], str):
        back_alpha = _entry_alpha(background)
        if back_alpha is not None and back_alpha <= 0:
            return foreground
        return ("spelling", "")
    return _composite_over(foreground, background)


def _composite_surface(foreground, background):
    """A foreground surface (a color, or a gradient's
    stops) composited over the surface beneath it, as
    a list of (light, dark) stop pairs. Either side may
    be None (nothing declared beneath/above) or the
    "unknown" image surface, which clears judgement
    unless an opaque layer covers it. Gradient stops
    compose pairwise -- the layers' positions are
    independent, so every pairing can occur where text
    sits -- with duplicates collapsed and a bound past
    which the composite fails closed as unknown rather
    than multiplying out a flood."""
    if foreground is None:
        return background
    if foreground == "unknown":
        return "unknown"
    if background is None:
        return list(dict.fromkeys(foreground))
    foreground = list(dict.fromkeys(foreground))
    if background == "unknown":
        if all(_entry_alpha(entry) is not None
               and _entry_alpha(entry) >= 1
               for stop in foreground for entry in stop):
            return foreground
        return "unknown"
    background = list(dict.fromkeys(background))
    if len(foreground) * len(background) > 8192:
        return [(("spelling", ""), ("spelling", ""))]
    stops = []
    for fore_stop in foreground:
        for back_stop in background:
            stops.append(tuple(
                _composite_entry(fore, back)
                for fore, back in zip(
                    fore_stop, back_stop)))
    return list(dict.fromkeys(stops))


def _resolve_font_size(value, inherited, line_height):
    """A font-size resolved against the inherited size
    it is relative to: em/ex/ch/cap/ic and percentages
    take the inherited font as their basis (lh takes
    the line-height, itself font-relative unless an
    absolute length is declared), so 2em and 200% of
    an inherited zero are zero, in math functions too
    (min(2em, 12px) of zero is zero, max(2em, 12px)
    is 12px). Absolute sizes (12px, 1rem, medium)
    restore visibility over an inherited zero and are
    returned untouched, as is any size over a nonzero
    or unknown inherited basis."""
    if inherited is None \
            or not _is_zero_length(inherited):
        return value
    if value in ("smaller", "larger"):
        return "0px"
    if re.search(r"\b(?:var|env)\s*\(", value):
        return value
    line_basis_absolute = False
    if line_height is not None:
        length = _css_length(line_height)
        line_basis_absolute = length is not None \
            and length[0] != 0 \
            and length[1] not in ("%", "")
    relative = {"em", "ex", "ch", "cap", "ic", "%"}
    if not line_basis_absolute:
        relative.add("lh")

    def substitute(match):
        return "0px" if match.group(2) in relative \
            else match.group(0)

    return re.sub(
        r"([+-]?(?:\d+\.?\d*|\.\d+)"
        r"(?:[eE][+-]?\d+)?)"
        r"(rem|rex|rch|rcap|ric|rlh|em|ex|ch|cap|ic|lh|%)"
        r"(?![a-z])",
        substitute, value)


def _inherited_state():
    """The judged properties that inherit down the
    element stack, plus the backdrop surface showing
    behind the text (an element's own background
    composited over its ancestors', since transparent
    and semi-transparent layers let what is beneath
    show through) and the declared color-scheme.
    _hides caches whether text in this state renders
    invisibly, so the scan does not recompute it per
    text chunk."""
    return {
        "visibility": None, "color": None,
        "text-fill-color": None, "fill": None,
        "font-size": None, "direction": None,
        "text-indent": None, "backdrop": None,
        "color-scheme": None, "line-height": None,
        "_hides": False,
    }


def _entry_spelling(entry):
    """A surface entry as a color spelling for pair
    judgement: its own spelling, or an rgb() spelling
    of its computed color."""
    if isinstance(entry[0], str):
        return entry[1]
    return "rgb({} {} {} / {})".format(*entry)


def _compute_state_hides(state):
    """Whether text carrying this inherited state is
    invisible by an inherited judged property:
    visibility, the painted text color (text-fill
    over color) transparent in its scheme or identical
    to the backdrop surface behind it in some scheme
    a reader could be in, zero font-size, or a far
    text-indent. A child overriding the property
    restores visibility, so this is judged per element
    state, never as an absolute ancestor effect. A
    gradient backdrop shows the text where any stop
    differs in that scheme; an uncomputable stop pair
    cannot be ruled out and fails closed."""
    if state["visibility"] in ("hidden", "collapse"):
        return True
    painted = state["text-fill-color"] or state["color"]
    if painted is not None and _color_alpha_is_zero(
            painted, state["color-scheme"]):
        return True
    if state["fill"] is not None \
            and _color_alpha_is_zero(
                state["fill"], state["color-scheme"]):
        return True
    if state["font-size"] is not None \
            and _is_zero_length(state["font-size"]):
        return True
    if state["text-indent"] is not None and any(
            _is_far_offscreen(token)
            for token in _css_tokens(state["text-indent"])):
        return True
    backdrop = state["backdrop"]
    if isinstance(backdrop, list) and backdrop:
        # No declared color paints in the initial
        # canvastext, judged by its scheme values.
        painted_stop = _color_surface_entry(
            painted or "canvastext",
            state["color-scheme"])
        for index in (0, 1):
            differs = False
            for stop in backdrop:
                text_entry = painted_stop[index]
                back_entry = stop[index]
                if not isinstance(text_entry[0], str) \
                        and not isinstance(
                            back_entry[0], str):
                    judgement = _rgba_close(
                        _composite_over(
                            text_entry, back_entry),
                        back_entry)
                elif text_entry == ("spelling", "") \
                        or back_entry == ("spelling", ""):
                    judgement = None
                else:
                    judgement = _color_pair_judgement(
                        _entry_spelling(text_entry),
                        _entry_spelling(back_entry))
                if judgement is False:
                    differs = True
                    break
            if not differs:
                return True
    return False


def _state_hides(state):
    return state.get("_hides", False)


def _style_judgement(style, direction, inherited):
    """Judge an inline style by rendering category over
    its effective declarations, not by enumerating
    spellings. Returns (absolute, state): absolute is
    invisibility no child can override (removal,
    opacity, zero clipped box, degenerate transform,
    far displacement, content-visibility), and state
    is the inherited judged properties after this
    element's declarations -- visibility, color/
    text-fill, font-size, direction, text-indent, and
    the backdrop its background paints -- so a child
    overriding an inherited property is judged by its
    own value and an inherited direction folds logical
    properties on descendants. Values are parsed
    generically (numbers, percentages, lengths, alpha
    channels, function geometry, computed color), so a
    same-class neighbour spelling is judged with its
    class."""
    decl = _effective_declarations(style, direction)
    state = dict(inherited)
    state["direction"] = decl.get(
        "direction", direction or inherited["direction"])
    # A declared single color-scheme selects the
    # light-dark() branch this element paints; both
    # schemes listed, a custom scheme, or normal leaves
    # either branch possible. color-scheme inherits, so
    # an ancestor's declaration stands until overridden.
    if "color-scheme" in decl:
        scheme = decl["color-scheme"]
        if scheme in ("inherit", "unset", "revert",
                      "revert-layer"):
            pass  # the inherited scheme stands
        elif scheme in ("initial", "normal"):
            state["color-scheme"] = None
        else:
            schemes = [token for token in scheme.split()
                       if token != "only"]
            state["color-scheme"] = schemes[0] \
                if schemes in (["light"], ["dark"]) \
                else None
    for prop in ("visibility", "color",
                 "text-fill-color", "fill", "font-size",
                 "text-indent", "line-height"):
        if prop not in decl:
            continue
        value = decl[prop]
        if value in ("inherit", "unset", "revert",
                      "revert-layer"):
            continue  # the inherited value stands
        if value == "initial":
            state[prop] = None
        elif prop == "font-size":
            # Relative sizes resolve against the
            # inherited size (and line-height for lh),
            # so a relative override of an inherited
            # zero stays zero.
            state[prop] = _resolve_font_size(
                value, inherited["font-size"],
                decl.get("line-height",
                         inherited["line-height"]))
        else:
            state[prop] = value
    if state["color"] is not None \
            and _is_currentcolor_identity(state["color"]):
        # color:currentcolor computes to the inherited
        # color.
        state["color"] = inherited["color"]
    if state["text-fill-color"] is not None \
            and _is_currentcolor_identity(
                state["text-fill-color"]):
        # A currentcolor fill paints in the color.
        state["text-fill-color"] = None
    # The backdrop surface behind this element's text:
    # its own background layers composited over the
    # ancestor surface -- background-color beneath the
    # image layers (listed top first, painted bottom
    # first) whatever order they were declared in, so
    # a transparent or semi-transparent gradient over a
    # matching background color or lower layer composes
    # to that color instead of reading as a differing
    # backdrop. A non-gradient image is unjudged and
    # clears the surface unless an opaque layer covers
    # it; a var() background is the named limit and
    # clears it rather than guessing its value.
    if any(re.search(r"\b(?:var|env)\s*\(",
                     decl.get(prop, ""))
           for prop in ("background", "background-color",
                        "background-image")):
        state["backdrop"] = None
    else:
        surface = inherited["backdrop"]
        if "background-color" in decl \
                and decl["background-color"] \
                not in _CSS_WIDE_KEYWORDS:
            color = decl["background-color"]
            if _is_currentcolor_identity(color):
                # A currentcolor background is this
                # element's color, resolved here so
                # descendants compare against the color
                # it actually paints.
                color = state["color"] or "canvastext"
            surface = _composite_surface(
                [_color_surface_entry(
                    color, state["color-scheme"])],
                surface)
        if "background-image" in decl \
                and decl["background-image"] \
                not in _CSS_WIDE_KEYWORDS:
            # Image layers listed top first, painted
            # bottom first, each judged by its extent:
            # a differing layer sized, positioned, or
            # stopped to zero extent paints nothing over
            # what is beneath, so it contributes no
            # backdrop however differing its color.
            # Size/position/repeat lists cycle over the
            # image layers as CSS list matching does.
            def layer_values(prop):
                if prop not in decl or decl[prop] in \
                        _CSS_WIDE_KEYWORDS:
                    return [None]
                return _split_top_level(decl[prop])

            sizes = layer_values("background-size")
            positions = layer_values("background-position")
            repeats = layer_values("background-repeat")
            positions_x = layer_values(
                "background-position-x")
            positions_y = layer_values(
                "background-position-y")
            images = _split_top_level(
                decl["background-image"])
            for index in range(len(images) - 1, -1, -1):
                layer = images[index]
                if layer == "none":
                    continue
                if not _background_layer_covers(
                        sizes[index % len(sizes)],
                        positions[index % len(positions)],
                        repeats[index % len(repeats)],
                        positions_x[
                            index % len(positions_x)],
                        positions_y[
                            index % len(positions_y)]):
                    continue
                stops = _gradient_surface_colors(layer)
                if stops is None:
                    surface = _composite_surface(
                        "unknown", surface)
                elif stops:
                    surface = _composite_surface(
                        [_color_surface_entry(
                            stop, state["color-scheme"])
                         for stop in stops],
                        surface)
        state["backdrop"] = surface
    state["_hides"] = _compute_state_hides(state)
    if decl.get("display") == "none":
        return True, state
    if decl.get("content-visibility") == "hidden":
        return True, state
    for prop in ("opacity", "zoom"):
        number = _css_number(decl[prop]) \
            if prop in decl else None
        if number is not None and number <= 0:
            return True, state
    for prop in ("filter", "backdrop-filter"):
        for name, args in _css_functions(decl.get(prop, "")):
            if name == "opacity":
                number = _css_number(args.strip())
                if number is not None and number <= 0:
                    return True, state
    # Zero box with clipped overflow on the same axis:
    # either dimension alone lets text spill visibly, so
    # the combination is the category.
    for size_props, overflow_prop in (
            (("width", "max-width"), "overflow-x"),
            (("height", "max-height"), "overflow-y")):
        if decl.get(overflow_prop) in ("hidden", "clip") \
                and any(prop in decl
                        and _is_zero_length(decl[prop])
                        for prop in size_props):
            return True, state
    if "clip-path" in decl \
            and _clip_path_is_empty(decl["clip-path"]):
        return True, state
    if "clip" in decl:
        for name, args in _css_functions(decl["clip"]):
            tokens = _css_tokens(args)
            if name == "rect" and len(tokens) >= 4:
                parsed = [_css_length(token)
                          for token in tokens[:4]]
                if _rect_is_empty(parsed):
                    return True, state
    if "transform" in decl \
            and _transform_is_degenerate(decl["transform"]):
        return True, state
    if "scale" in decl:
        factors = [_css_number(token)
                   for token in _css_tokens(decl["scale"])[:2]]
        if any(factor == 0 for factor in factors):
            return True, state
    if "rotate" in decl:
        tokens = _css_tokens(decl["rotate"])
        if len(tokens) >= 2 and tokens[0] in ("x", "y") \
                and _angle_is_edge_on(tokens[1]):
            return True, state
    if "translate" in decl and any(
            _is_far_offscreen(token)
            for token in _css_tokens(decl["translate"])[:2]):
        return True, state
    # Far off-screen displacement: positioned offsets
    # (only when positioned) and margins. A far
    # negative left margin pulls the box off the left
    # edge; a right margin only widens it and the text
    # stays. Logical margins fold first, so
    # margin-inline-start hides in LTR and
    # margin-inline-end hides under an inherited or
    # declared direction:rtl.
    if decl.get("position") in (
            "absolute", "fixed", "relative", "sticky"):
        for prop in ("left", "top", "right", "bottom"):
            if prop in decl \
                    and _is_far_offscreen(decl[prop]):
                return True, state
    for prop in ("margin-left", "margin-top"):
        if prop in decl and _is_far_offscreen(decl[prop]):
            return True, state
    return False, state


def _style_invisible(style, direction=None,
                     inherited=None):
    absolute, state = _style_judgement(
        style, direction,
        inherited if inherited is not None
        else _inherited_state())
    return absolute or _state_hides(state)


_ATTR_PATTERNS = {}


def _has_attribute(attrs, name):
    """A boolean attribute present outside quoted values,
    so title="hidden" and class=open do not count."""
    unquoted = re.sub(r"\"[^\"]*\"|'[^']*'", "", attrs)
    pattern = _ATTR_PATTERNS.get(("has", name))
    if pattern is None:
        pattern = _ATTR_PATTERNS[("has", name)] = \
            re.compile(
                rf"(?:^|\s){name}(?=\s|=|/|$)", re.I)
    return bool(pattern.search(unquoted))


def _attr_value(attrs, name):
    """An attribute's value with HTML entities decoded,
    as the browser reads it: style="opacity&#58;0" is
    the declaration opacity:0 and aria-hidden="tr&#117;e"
    is true. Attribute names are not entity-decoded in
    HTML, so only the value is. None when absent."""
    pattern = _ATTR_PATTERNS.get(("value", name))
    if pattern is None:
        pattern = _ATTR_PATTERNS[("value", name)] = \
            re.compile(
                rf"(?<![-\w]){name}\s*=\s*"
                r"(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))",
                re.I)
    match = pattern.search(attrs)
    if not match:
        return None
    return html.unescape(next(
        group for group in match.groups()
        if group is not None))


def _element_judgement(name, attrs, inherited):
    """(absolute, state) for one element: absolute
    invisibility no child can override (aria-hidden,
    hidden, an unshown popover, a closed dialog, or an
    absolute invisible-by-style reason), and the
    inherited judged state after this element -- its
    dir attribute or style direction over the
    inherited direction, its inherited-property
    declarations over the inherited values. An element
    hidden only by an inherited property (visibility,
    color, font-size) is not absolute: a child
    overriding that property renders."""
    dir_value = _attr_value(attrs, "dir")
    dir_value = dir_value.strip().lower() \
        if dir_value is not None else None
    if dir_value == "auto":
        direction = "ltr"
    elif dir_value in ("ltr", "rtl"):
        direction = dir_value
    else:
        direction = inherited["direction"]
    absolute = False
    aria_hidden = _attr_value(attrs, "aria-hidden")
    if aria_hidden is not None \
            and aria_hidden.strip().lower() == "true":
        absolute = True
    if _has_attribute(attrs, "hidden"):
        absolute = True
    if _has_attribute(attrs, "popover") and not (
            name == "dialog"
            and _has_attribute(attrs, "open")):
        # A popover is not rendered until shown, the
        # same not-rendered state as a closed dialog.
        absolute = True
    if name == "dialog" \
            and not _has_attribute(attrs, "open"):
        absolute = True
    style = _attr_value(attrs, "style")
    if style is not None:
        style_absolute, state = _style_judgement(
            style, direction, inherited)
        absolute = absolute or style_absolute
    else:
        state = dict(inherited)
        state["direction"] = direction
    return absolute, state


def _self_invisible(name, attrs, inherited):
    """Whether an element hides itself by attribute or
    inline style, whatever its tag tier -- used for
    carrier elements (select, iframe) whose tag alone
    is invisible-tier but whose rendered attribute
    text is judged when they do render. Judged against
    the inherited state, so a carrier overriding an
    inherited hiding property renders."""
    absolute, state = _element_judgement(
        name, attrs, inherited)
    return absolute or _state_hides(state)


def _tag_effect(name, attrs, inherited):
    """(tier, state) for an opening tag: "invisible"
    (never rendered as the doc's text, and no child
    override restores it), "details-closed" (only its
    first summary child renders), or "none", with the
    inherited judged state descendants carry. Judged
    by element state and category: non-rendered,
    retracted, and fallback-content tags, aria-hidden/
    hidden (entity-decoded values), absolute
    invisible-by-style, a dialog without open, a
    popover not shown, and details without open.
    Hiding by an inherited property alone stays tier
    "none" with a hiding state, so a child override
    renders."""
    absolute, state = _element_judgement(
        name, attrs, inherited)
    if name in _INVISIBLE_TAGS or absolute:
        return "invisible", state
    if name == "details" \
            and not _has_attribute(attrs, "open"):
        return "details-closed", state
    return "none", state


def _strip_html_tags(content):
    """Remove tag-like spans from literal element content
    (a reader sees the text, not the inner markup), in
    one linear pass."""
    pieces, index, next_close = [], 0, -2
    while index < len(content):
        start = content.find("<", index)
        if start == -1:
            pieces.append(content[index:])
            break
        if next_close < start:
            next_close = content.find(">", start + 1)
            if next_close == -1:
                pieces.append(content[index:])
                break
        if re.match(r"</?[a-zA-Z]", content[start:start + 3]):
            pieces.append(content[index:start])
            index = next_close + 1
        else:
            pieces.append(content[index:start + 1])
            index = start + 1
    return "".join(pieces)


def _find_tag_end(text, index):
    """The index of the > closing the tag at index, or
    None when the tag never closes. Attributes are
    parsed as HTML parses them, so a > inside a quoted
    attribute value does not close the tag, and an
    unterminated quoted value swallows everything to
    its closing quote -- or to EOF, in which case the
    tag and everything after it never renders and the
    caller fails closed on the remainder instead of
    reading the swallowed text as the doc's claim.
    One left-to-right pass over the tag."""
    cursor = index + 1
    end = len(text)
    if cursor < end and text[cursor] == "/":
        cursor += 1
    while cursor < end and (text[cursor].isalnum()
                            or text[cursor] == "-"):
        cursor += 1
    while cursor < end:
        while cursor < end and text[cursor].isspace():
            cursor += 1
        if cursor >= end:
            return None
        if text[cursor] == ">":
            return cursor
        if text[cursor] == "/":
            if cursor + 1 < end and text[cursor + 1] == ">":
                return cursor + 1
            cursor += 1
            continue
        # Attribute name, to whitespace, =, /, or >.
        while cursor < end and not text[cursor].isspace() \
                and text[cursor] not in "=/>":
            cursor += 1
        while cursor < end and text[cursor].isspace():
            cursor += 1
        if cursor < end and text[cursor] == "=":
            cursor += 1
            while cursor < end and text[cursor].isspace():
                cursor += 1
            if cursor < end and text[cursor] in "\"'":
                close = text.find(text[cursor], cursor + 1)
                if close == -1:
                    return None
                cursor = close + 1
            else:
                while cursor < end \
                        and not text[cursor].isspace() \
                        and text[cursor] != ">":
                    cursor += 1
    return None


def _classify_contexts(text, _depth=0):
    """Split ARCHITECTURE markdown into ordered chunks by
    rendering tier: ("assert", text) for the doc's own
    assertion, ("nonassert-inline"/"nonassert-block",
    text) for visible-but-non-asserting prose (image alt,
    blockquote, footnote definition), and
    ("literal-inline"/"literal-block",
    "literal-html-inline"/"literal-html-block", text) for
    visible literal content (code spans/blocks, pre/code/
    textarea elements). Rendered form-control/attribute
    text (a select's shown option, option/optgroup
    labels, an input's shown value/placeholder, an
    iframe's srcdoc) is emitted as non-asserting like
    image alt: judged for contradictions, never able to
    satisfy the claim. Truly invisible contexts (HTML
    comments, non-rendered/retracted/hidden/invisible-
    by-style elements, closed dialog, closed details
    except its first summary child, link destinations/
    titles, link-reference definitions) are dropped.
    Non-asserting and literal chunks cannot satisfy the
    claim but are judged for contradictions; invisible
    chunks neither satisfy nor contradict.

    Line contexts (fence, indented code, blockquote,
    footnote definition) are wrapped in sentinel markers
    the inline scanner consumes, so HTML element state
    and markdown constructs keep their document order.
    Single left-to-right pass: each construct is consumed
    once, closer searches are window-bounded, and a flood
    of unclosed constructs fails closed (ValueError)
    past a small count instead of rescanning to EOF from
    every opener."""
    for sentinel in "\x01\x02\x03\x04":
        text = text.replace(sentinel, " ")
    items = []
    fence = None
    fence_lines = []
    quote_lines = None
    footnote_lines = None
    indented_lines = None
    prev_blank = True

    def flush_block():
        nonlocal quote_lines, footnote_lines, indented_lines
        if quote_lines is not None:
            items.append("\x01" + "\n".join(quote_lines)
                         + "\x02")
            quote_lines = None
        if footnote_lines is not None:
            items.append("\x01" + "\n".join(footnote_lines)
                         + "\x02")
            footnote_lines = None
        if indented_lines is not None:
            items.append("\x03" + "\n".join(indented_lines)
                         + "\x04")
            indented_lines = None

    for line in text.splitlines():
        stripped = line.lstrip()
        fence_match = re.match(r"(`{3,}|~{3,})", stripped)
        if fence is not None:
            if fence_match \
                    and fence_match.group(1)[0] == fence[0] \
                    and len(fence_match.group(1)) >= len(fence):
                items.append("\x03" + "\n".join(fence_lines)
                             + "\x04")
                fence, fence_lines = None, []
            else:
                fence_lines.append(line)
            prev_blank = False
            continue
        if fence_match:
            flush_block()
            fence = fence_match.group(1)
            prev_blank = False
            continue
        footnote = re.match(
            r"\s{0,3}\[\^[^\]]+\]:[ \t]?(.*)", line)
        if footnote:
            flush_block()
            footnote_lines = [footnote.group(1)]
            prev_blank = False
            continue
        if footnote_lines is not None and (
                line.startswith("    ")
                or line.startswith("\t")):
            # Footnote continuation, indented under the
            # definition (also after a blank line).
            footnote_lines.append(
                line[4:] if line.startswith("    ")
                else line[1:])
            prev_blank = False
            continue
        if stripped.startswith(">"):
            if quote_lines is None:
                flush_block()
                quote_lines = []
            quote_lines.append(re.sub(
                r"\s{0,3}(?:>\s?)+", "", line, count=1))
            prev_blank = False
            continue
        if re.match(r"\s{0,3}\[[^\]]+\]:", line):
            # Link-reference definition: not rendered.
            # (Footnote definitions matched above, before
            # this pattern could swallow them.)
            flush_block()
            prev_blank = False
            continue
        if (line.startswith("    ")
                or line.startswith("\t")) \
                and (prev_blank or indented_lines is not None):
            if indented_lines is None:
                flush_block()
                indented_lines = []
            indented_lines.append(
                line[4:] if line.startswith("    ")
                else line[1:])
            prev_blank = False
            continue
        if not line.strip():
            if footnote_lines is not None:
                # Tentative footnote paragraph break; a
                # following indented line continues it, any
                # other line flushes it above/below.
                footnote_lines.append("")
            else:
                flush_block()
                items.append("")
            prev_blank = True
            continue
        flush_block()
        items.append(line)
        prev_blank = False
    if fence is not None:
        items.append("\x03" + "\n".join(fence_lines) + "\x04")
    flush_block()
    text = "\n".join(items)

    chunks = []
    # [name, effect, summary_used, inherited state],
    # outermost first; the state carries the inherited
    # judged properties (visibility, color, font-size,
    # direction, backdrop) descendants are judged by.
    stack = []
    root_state = _inherited_state()
    select_stack = []  # open <select> carrier contexts
    option_capture = None  # option being read, if any
    name_counts = {}
    invisible_count = 0
    details_pending = 0
    block_depth = 0
    unclosed = 0

    def append_chunk(kind, chunk):
        if not chunk:
            return
        if chunks and chunks[-1][0] == kind:
            chunks[-1][1].append(chunk)
        else:
            chunks.append((kind, [chunk]))

    def current_state():
        return stack[-1][3] if stack else root_state

    def absolute_invisible():
        # Invisibility no child override restores: an
        # invisible-tier or absolutely-hidden ancestor,
        # or closed-details content outside its summary.
        return invisible_count > 0 or details_pending > 0

    def text_invisible():
        # Absolute invisibility, or the current
        # inherited state hiding the text (a child
        # overriding the inherited property renders, so
        # this is read from the innermost element's
        # state, not accumulated from ancestors).
        return absolute_invisible() \
            or _state_hides(current_state())

    def emit_text(chunk):
        if option_capture is not None:
            option_capture["parts"].append(chunk)
            return
        if text_invisible():
            return
        if block_depth:
            append_chunk("nonassert-block", chunk)
        else:
            append_chunk("assert", chunk)

    def emit_base_space():
        # Word separator in the surrounding stream, even
        # when the construct itself is invisible, so words
        # either side do not merge into one token.
        if option_capture is not None:
            option_capture["parts"].append(" ")
            return
        if block_depth:
            append_chunk("nonassert-block", " ")
        else:
            append_chunk("assert", " ")

    def emit_nonasserting(chunk, literal_kind=None,
                          judged_visible=False):
        """Visible-but-non-asserting inline content (code
        span, image alt, code element): its own chunk in
        asserting prose, merged into the block text inside
        a blockquote/footnote. judged_visible is for
        carrier text whose element was already judged
        visible against the inherited state (it may
        override an ancestor's inherited hiding), so the
        surrounding-state check must not re-suppress it."""
        if option_capture is not None:
            option_capture["parts"].append(chunk)
            return
        if not judged_visible and text_invisible():
            emit_base_space()
            return
        if block_depth:
            append_chunk("nonassert-block",
                         " " + chunk + " ")
        else:
            append_chunk("assert", " ")
            append_chunk(literal_kind or "nonassert-inline",
                         chunk)
            append_chunk("assert", " ")

    def count_unclosed():
        nonlocal unclosed
        unclosed += 1
        if unclosed > _MAX_UNCLOSED_CONSTRUCTS:
            raise ValueError(
                "more than "
                f"{_MAX_UNCLOSED_CONSTRUCTS} unclosed "
                "markdown/HTML constructs; failing closed")

    def finish_option():
        nonlocal option_capture
        if option_capture is not None:
            context = option_capture["context"]
            context["options"].append((
                "".join(option_capture["parts"]),
                option_capture["label"],
                option_capture["selected"]))
            option_capture = None

    def flush_select(context):
        # Emit what a reader sees of the select, as
        # non-asserting carrier text like image alt:
        # optgroup labels and every option label (shown
        # in the dropdown), plus the shown option text --
        # every option of a listbox (multiple or size
        # over 1), the selected options, or the first
        # option a closed select shows by default. An
        # unshown option's text is not rendered and is
        # not emitted. A select inside an absolutely
        # invisible ancestor, or hiding itself against
        # the inherited state, emits nothing (suppressed
        # is judged when the select opens).
        if context["suppressed"]:
            return
        options = context["options"]
        if context["show_all"]:
            shown = options
        else:
            shown = [option for option in options
                     if option[2]]
            if not shown and options:
                shown = options[:1]
        carriers = list(context["labels"])
        carriers.extend(label for _, label, _ in options
                        if label is not None)
        carriers.extend(text for text, label, _ in shown
                        if label is None)
        for carrier in carriers:
            if carrier.strip():
                emit_nonasserting(
                    carrier, judged_visible=True)

    def finish_select():
        finish_option()
        if select_stack:
            flush_select(select_stack.pop())

    index = 0
    end_of_text = len(text)
    while index < end_of_text:
        match = _SPECIAL_CONSTRUCT.search(text, index)
        if match is None:
            emit_text(text[index:])
            break
        emit_text(text[index:match.start()])
        index = match.start()
        token = match.group(0)
        if token == "\x01":
            if not text_invisible() and not block_depth:
                append_chunk("assert", "\n\n")
            block_depth += 1
            index += 1
        elif token == "\x02":
            block_depth = max(0, block_depth - 1)
            if not text_invisible() and not block_depth:
                append_chunk("assert", "\n\n")
            index += 1
        elif token == "\x03":
            close = text.find("\x04", index + 1)
            content = text[index + 1:
                           end_of_text if close == -1
                           else close]
            index = end_of_text if close == -1 else close + 1
            if not text_invisible():
                append_chunk("assert", "\n\n")
                append_chunk("literal-block", content)
                append_chunk("assert", "\n\n")
        elif token == "\x04":
            index += 1
        elif token == "<!--":
            close = text.find("-->", index + 4)
            # An unclosed comment hides everything to EOF.
            index = end_of_text if close == -1 else close + 3
            emit_base_space()
        elif token == "~~":
            close = text.find(
                "~~", index + 2, index + 2 + _MAX_INLINE_SPAN)
            if close == -1:
                count_unclosed()
                emit_text(token)
                index += 2
            else:
                # Retracted text neither satisfies nor
                # contradicts.
                emit_base_space()
                index = close + 2
        elif token.startswith("`"):
            run = len(token)
            close = text.find(
                "`" * run, index + run,
                index + run + _MAX_INLINE_SPAN)
            if close == -1:
                # Unclosed backtick: code to end of line.
                newline = text.find("\n", index)
                stop = end_of_text if newline == -1 \
                    else newline
                content = text[index + run:stop]
                index = stop
            else:
                content = text[index + run:close]
                index = close + run
            emit_nonasserting(content, "literal-inline")
        elif token in ("![", "["):
            image = token == "!["
            start = index + len(token)
            close = text.find(
                "]", start, start + _MAX_BRACKET_SPAN)
            if close == -1:
                count_unclosed()
                emit_text(token)
                index = start
                continue
            inner = text[start:close]
            after = close + 1
            if after < end_of_text and text[after] == "(":
                dest_end = text.find(
                    ")", after + 1,
                    after + 1 + _MAX_BRACKET_SPAN)
                if dest_end == -1:
                    count_unclosed()
                    if image:
                        emit_nonasserting(inner)
                    else:
                        emit_text(inner)
                    index = after
                    continue
                after = dest_end + 1
            elif after < end_of_text and text[after] == "[":
                ref_end = text.find(
                    "]", after + 1,
                    after + 1 + _MAX_BRACKET_SPAN)
                if ref_end == -1:
                    count_unclosed()
                    if image:
                        emit_nonasserting(inner)
                    else:
                        emit_text(inner)
                    index = after
                    continue
                after = ref_end + 1
            index = after
            if image:
                # Alt text is what a reader without the
                # image sees: judged, never asserting.
                emit_nonasserting(inner)
            elif inner.startswith("^"):
                # Footnote reference marker, not text.
                emit_base_space()
            else:
                # Link text stays; destination/title go.
                emit_text(inner)
        else:  # an HTML tag, opening or closing
            close = _find_tag_end(text, index)
            if close is None:
                # The tag never closes: an unterminated
                # quoted attribute value swallows the
                # remainder as rendered, so a claim
                # parked there is not the doc's text.
                # Malformed markup fails closed, like the
                # other unclosed constructs.
                raise ValueError(
                    "unterminated HTML tag or quoted "
                    "attribute value; failing closed")
            raw = text[index + 1:close]
            index = close + 1
            closing = raw.startswith("/")
            body = raw[1:] if closing else raw
            name_match = re.match(r"[a-zA-Z][\w-]*", body)
            name = name_match.group(0).lower()
            attrs = body[name_match.end():]
            if closing:
                if name == "option":
                    finish_option()
                elif name == "optgroup":
                    finish_option()
                elif name == "select":
                    finish_select()
                if name_counts.get(name):
                    # Pop up to and including the match, so
                    # a mismatched inner element cannot keep
                    # later text suppressed, and an inner
                    # close cannot unsuppress the outer.
                    while stack:
                        entry = stack.pop()
                        name_counts[entry[0]] -= 1
                        if entry[1] == "invisible":
                            invisible_count -= 1
                        elif entry[1] == "details-closed":
                            details_pending -= 1
                        elif entry[1] == "summary":
                            details_pending += 1
                        if entry[0] == name:
                            break
                if name in _BLOCK_TAGS and not block_depth \
                        and (not text_invisible()
                             or name == "summary"):
                    append_chunk("assert", "\n\n")
                continue
            if name in _LITERAL_TAGS:
                # Literal content to the matching close
                # tag (or EOF): visible, non-asserting,
                # never scanned as markdown/HTML, so a
                # ~~ or <!-- inside code stays visible
                # text instead of retracting/hiding it.
                close_match = re.search(
                    rf"</{name}\s*>", text[index:],
                    re.I)
                if close_match:
                    content = text[index:
                                   index + close_match.start()]
                    index += close_match.end()
                else:
                    content = text[index:]
                    index = end_of_text
                content = _strip_html_tags(content)
                effect, state = _tag_effect(
                    name, attrs, current_state())
                if effect == "invisible" \
                        or absolute_invisible() \
                        or _state_hides(state):
                    emit_base_space()
                elif block_depth:
                    append_chunk("nonassert-block",
                                 " " + content + " ")
                elif name == "code":
                    emit_nonasserting(
                        content, "literal-html-inline",
                        judged_visible=True)
                else:
                    append_chunk("assert", "\n\n")
                    append_chunk("literal-html-block",
                                 content)
                    append_chunk("assert", "\n\n")
                continue
            effect, state = _tag_effect(
                name, attrs, current_state())
            if name == "summary" and stack \
                    and stack[-1][0] == "details" \
                    and stack[-1][1] == "details-closed":
                if not stack[-1][2]:
                    # The first summary child is the one
                    # part of a closed details that renders.
                    stack[-1][2] = True
                    if effect == "none":
                        effect = "summary"
                elif effect == "none":
                    effect = "invisible"
            if name == "select":
                finish_option()
                size_value = _attr_value(attrs, "size")
                try:
                    size = int(size_value) \
                        if size_value is not None else 1
                except ValueError:
                    size = 1
                select_stack.append({
                    "options": [], "labels": [],
                    "show_all": size > 1 or _has_attribute(
                        attrs, "multiple"),
                    "suppressed": absolute_invisible()
                    or _self_invisible(
                        name, attrs, current_state())})
            elif name == "optgroup":
                finish_option()
                if select_stack:
                    label = _attr_value(attrs, "label")
                    if label is not None:
                        select_stack[-1]["labels"].append(
                            label)
            elif name == "option":
                finish_option()
                if select_stack:
                    option_capture = {
                        "context": select_stack[-1],
                        "parts": [],
                        "label": _attr_value(attrs, "label"),
                        "selected": _has_attribute(
                            attrs, "selected")}
            elif name == "iframe" \
                    and not absolute_invisible() \
                    and not _self_invisible(
                        name, attrs, current_state()):
                # The srcdoc document is what renders; its
                # text (nested carriers included, depth
                # bounded) is judged like alt text, while
                # the iframe's fallback children stay
                # invisible-tier.
                srcdoc = _attr_value(attrs, "srcdoc")
                if srcdoc is not None and srcdoc.strip():
                    if _depth < 3:
                        carrier = " ".join(
                            chunk for _, chunk in
                            _classify_contexts(
                                srcdoc, _depth + 1))
                    else:
                        carrier = _strip_html_tags(srcdoc)
                    if carrier.strip():
                        emit_nonasserting(
                            carrier, judged_visible=True)
            elif name == "input" and effect == "none" \
                    and not absolute_invisible() \
                    and not _state_hides(state):
                # An input shows its value (button labels
                # included; hidden/password/checkbox/radio/
                # range/color/file values are not shown as
                # text), or its placeholder while empty.
                input_type = (_attr_value(attrs, "type")
                              or "text").strip().lower()
                input_value = _attr_value(attrs, "value")
                if input_value is not None \
                        and input_value.strip() \
                        and input_type not in (
                            "hidden", "password", "checkbox",
                            "radio", "range", "color",
                            "file", "image"):
                    emit_nonasserting(
                        input_value, judged_visible=True)
                elif not (input_value or "").strip() \
                        and input_type in (
                            "text", "search", "tel", "url",
                            "email", "password", "number"):
                    placeholder = _attr_value(
                        attrs, "placeholder")
                    if placeholder is not None \
                            and placeholder.strip():
                        emit_nonasserting(
                            placeholder,
                            judged_visible=True)
            if name in ("img", "area", "input") \
                    and effect == "none" \
                    and not absolute_invisible() \
                    and not _state_hides(state):
                alt = _attr_value(attrs, "alt")
                if alt is not None:
                    emit_nonasserting(
                        alt, judged_visible=True)
            if name in _VOID_TAGS:
                if effect == "invisible":
                    emit_base_space()
                continue
            if name in _BLOCK_TAGS and not block_depth \
                    and effect != "invisible" \
                    and (not absolute_invisible()
                         and not _state_hides(state)
                         or effect == "summary"):
                append_chunk("assert", "\n\n")
            stack.append([name, effect, False, state])
            name_counts[name] = name_counts.get(name, 0) + 1
            if effect == "invisible":
                invisible_count += 1
                emit_base_space()
            elif effect == "details-closed":
                details_pending += 1
                emit_base_space()
            elif effect == "summary":
                details_pending -= 1
            # A visible tag is dropped with no replacement,
            # so devel<b>op</b>ment reads as one word.
    while select_stack:
        finish_select()
    finish_option()
    return [(kind, "".join(pieces))
            for kind, pieces in chunks]


def _normalize_segment_text(text, literal_markdown=False):
    """Rendered-text normalization: HTML entities decoded
    (except in markdown code, where an entity is literal
    characters), NFKC-folded, format (Cf) and combining-
    mark/variation-selector (Mn/Me) characters stripped
    outright rather than rejoined pairwise, so any number
    of marks inside a word still reads as that word."""
    if not literal_markdown:
        text = html.unescape(html.unescape(text))
    text = unicodedata.normalize("NFKC", text).casefold()
    text = text.translate(_CONFUSABLES)
    text = "".join(
        ch for ch in text
        if unicodedata.category(ch) not in ("Cf", "Mn", "Me"))
    text = text.replace("n't", " not")
    text = re.sub(r"(?<=\d)\.(?=\d)", "\x00", text)
    text = re.sub(r"\b(?:[a-z]\.){2,}",
                  lambda m: m.group(0).replace(".", "\x00"),
                  text)
    return text


def _segments_of(text, literal=False):
    """Token-tuple segments of normalized text. Segments
    split on sentence/clause ends (. ! ? ;) only; dots
    between digits (versions, decimals) and inside
    initialisms (e.g., i.e.) do not split -- merging
    segments only makes the exact pin stricter -- and no
    abbreviation list is consulted: "cf." ends its
    segment like any dot, which is safe because
    judgement is per segment. Literal code splits only
    where a terminator is followed by whitespace or a
    line end, so a path like docs/TRACKER.md stays one
    segment while "It was yanked. It is signed." in a
    code block still splits into its sentences."""
    if literal:
        parts = []
        for line in text.splitlines():
            parts.extend(re.split(r"[.!?;]+(?=\s|$)", line))
    else:
        parts = re.split(r"[.!?;]+", text)
    segments = []
    for part in parts:
        tokens = tuple(
            tok.replace("\x00", ".")
            for tok in re.findall(
                r"[a-z0-9]+(?:\x00[0-9]+)*", part))
        if tokens:
            segments.append(tokens)
    return segments


def _rendered_blocks(text):
    """(is_heading, [(segment, asserting), ...]) blocks
    (paragraphs, headings, table rows, list items, and
    visible-but-non-asserting blocks) in document order,
    as rendered. Inline non-asserting segments (code
    spans, image alt) are interleaved at the segment
    position they occupy in their paragraph, so a code
    span after the claim is judged after it and one
    before it in its section is judged there, without
    splitting the asserting segment around it."""
    chunks = _classify_contexts(text)
    blocks = []
    paragraph = []
    queued = []  # [insert_at, segment, defer]
    line_buffer = ""
    # Running sentence-terminator counts (paragraph lines
    # and the current partial line) and the partial
    # line's stripped head, maintained incrementally so
    # positioning an inline non-asserting segment is O(1)
    # in paragraph size -- rescanning the paragraph per
    # code span was quadratic on a code-span flood.
    paragraph_terms = 0
    line_terms = 0
    line_head = ""

    def flush(is_heading=False, defer_queued=False):
        nonlocal paragraph_terms
        segments = [(segment, True) for segment in
                    _segments_of(" ".join(paragraph))]
        ready = [entry for entry in queued
                 if not (defer_queued and entry[2])]
        queued[:] = [entry for entry in queued
                     if defer_queued and entry[2]]
        merged = []
        ready_index = 0
        for position, segment in enumerate(segments):
            while ready_index < len(ready) \
                    and ready[ready_index][0] <= position:
                merged.append((ready[ready_index][1], False))
                ready_index += 1
            merged.append(segment)
        while ready_index < len(ready):
            merged.append((ready[ready_index][1], False))
            ready_index += 1
        if merged:
            blocks.append((is_heading, merged))
        paragraph.clear()
        paragraph_terms = 0

    def append_paragraph_line(line):
        nonlocal paragraph_terms
        paragraph.append(line)
        paragraph_terms += len(re.findall(r"[.!?;]+", line))

    def process_line(line):
        stripped = line.strip()
        if not stripped:
            flush()
        elif stripped.startswith(("#", "|")) or re.match(
                r"(?:[-*+]|\d+[.)])\s", stripped):
            # Queued segments from this line itself (a code
            # span in the heading/row/item) wait for the
            # line's own flush; earlier ones flush with
            # the paragraph before it.
            flush(defer_queued=True)
            append_paragraph_line(line)
            flush(is_heading=bool(
                re.match(r"#{1,6}(?:\s|$)", stripped)))
        else:
            append_paragraph_line(line)

    for kind, chunk in chunks:
        if kind == "assert":
            normalized = _normalize_segment_text(chunk)
            if not normalized.strip() \
                    and "\n" not in normalized \
                    and line_buffer.endswith(" "):
                continue  # collapse separator spaces
            if "\n" in normalized:
                lines = (line_buffer + normalized).split(
                    "\n")
                for line in lines[:-1]:
                    process_line(line)
                line_buffer = lines[-1]
                line_terms = len(
                    re.findall(r"[.!?;]+", line_buffer))
                line_head = line_buffer.strip()[:16]
            else:
                if line_buffer[-1:] in ".!?;" \
                        and normalized[:1] in ".!?;":
                    line_terms -= 1  # one terminator group
                line_terms += len(
                    re.findall(r"[.!?;]+", normalized))
                if len(line_head) < 16:
                    line_head = (
                        line_head + normalized
                        if line_head
                        else normalized.lstrip())[:16]
                line_buffer += normalized
        elif kind in ("nonassert-inline", "literal-inline",
                      "literal-html-inline"):
            normalized = _normalize_segment_text(
                chunk, literal_markdown=kind == "literal-inline")
            # Segment position inside the current
            # paragraph: sentence terminators already
            # seen in it (in the line itself, for a
            # heading/row/item line).
            defer = bool(
                line_head.startswith(("#", "|"))
                or re.match(r"(?:[-*+]|\d+[.)])\s",
                            line_head))
            insert_at = line_terms if defer \
                else paragraph_terms + line_terms
            for segment in _segments_of(
                    normalized,
                    literal=kind != "nonassert-inline"):
                queued.append([insert_at, segment, defer])
        else:  # a visible-but-non-asserting block
            if line_buffer:
                process_line(line_buffer)
                line_buffer = ""
            flush()
            normalized = _normalize_segment_text(
                chunk,
                literal_markdown=kind == "literal-block")
            literal = kind in ("literal-block",
                               "literal-html-block")
            for part in re.split(r"\n\s*\n", normalized):
                segments = [(segment, False) for segment in
                            _segments_of(part, literal=literal)]
                if segments:
                    blocks.append((False, segments))
    if line_buffer:
        process_line(line_buffer)
    flush()
    return blocks


def latest_release_problems(root):
    """ARCHITECTURE latest-published-release claim vs the
    published record (see _PINNED_SEGMENT_TEXTS). Single
    pass over segments, each judged once, whole, against
    the pin set when its position or trigger calls for
    judgement; work is linear in doc size and reported
    problems are capped, so a flood cannot stall or
    flood the checker. Only an asserting segment can be
    the canonical claim; visible-but-non-asserting
    segments are judged for contradictions on the same
    rules. A missing canonical claim fails; when
    offending segments already explain the absence they
    are the report (one problem per segment)."""
    path = root / "docs/ARCHITECTURE.md"
    if not path.exists():
        return []
    try:
        blocks = _rendered_blocks(read_md_bounded(path))
    except (ValueError, RecursionError) as error:
        return [f"ARCHITECTURE latest-release guard: {error}"]
    flat = [(is_heading, segment, asserting)
            for is_heading, segments in blocks
            for segment, asserting in segments]
    canonical_at = next(
        (i for i, (_, segment, asserting) in enumerate(flat)
         if asserting and segment == _CANONICAL_SEGMENT),
        None)
    # The claim's section starts at the nearest preceding
    # heading (inclusive), or at the doc start when the
    # claim precedes every heading.
    section_start = 0
    if canonical_at is not None:
        for i in range(canonical_at, -1, -1):
            if flat[i][0]:
                section_start = i
                break
    problems = []
    offending = 0
    for i, (is_heading, segment, asserting) in enumerate(flat):
        if segment in _PINNED_SEGMENTS or (
                not asserting
                and segment in _PINNED_NONASSERTING_SEGMENTS):
            continue
        if canonical_at is not None and i > canonical_at:
            where = "after the latest-release claim"
        elif canonical_at is not None \
                and section_start <= i < canonical_at:
            where = "before the latest-release claim " \
                    "in its section"
        elif is_heading:
            where = "heading"
        elif _segment_triggered(segment):
            where = "release/version/build/unsigned/arch/" \
                    "develop segment"
        else:
            continue
        if not asserting:
            where += " (visible non-asserting context)"
        offending += 1
        if len(problems) < 20:
            problems.append(
                f"ARCHITECTURE {where} is not pinned: "
                + repr(" ".join(segment)[:100]))
    if offending > len(problems):
        problems.append(
            f"ARCHITECTURE has {offending} unpinned "
            "release segments in total (first 20 shown)")
    if canonical_at is None and not offending:
        problems.append(
            "ARCHITECTURE makes no latest published "
            "release claim (expected the v0.2.0 unsigned "
            "pre-release published 2026-12-19, macOS "
            "arm64 + x86_64)")
    return problems


def _suite_data_rows(root):
    """Validated suite-apps.tsv data rows. A short/duplicate/
    whitespace row used to count toward the row total and then
    crash suite_group_counts with an IndexError traceback;
    malformed input is now a clean OSError (exit 1)."""
    lines = read_text_bounded(
        root / "packaging/suite-apps.tsv").splitlines()
    rows = []
    header = None
    seen_ids = set()
    for line in lines:
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if header is None:
            header = fields
            if len(fields) < 4 or fields[0] != "id" \
                    or fields[3] != "group":
                raise OSError(
                    "packaging/suite-apps.tsv header is not "
                    "id/.../group columns")
            continue
        if len(fields) != len(header):
            raise OSError(
                f"packaging/suite-apps.tsv row {fields[0]!r} has "
                f"{len(fields)} fields, header has {len(header)}")
        if not fields[0] or fields[0] != fields[0].strip() \
                or not fields[3] or fields[3] != fields[3].strip():
            raise OSError(
                "packaging/suite-apps.tsv row has a blank or "
                f"whitespace-padded id/group: {line[:60]!r}")
        if fields[0] in seen_ids:
            raise OSError(
                f"packaging/suite-apps.tsv duplicate id {fields[0]!r}")
        seen_ids.add(fields[0])
        rows.append(fields)
    if header is None:
        raise OSError("packaging/suite-apps.tsv has no header row")
    return rows


def suite_rows(root):
    return len(_suite_data_rows(root))


MAX_SCREENSHOTS = 50000
MAX_CRATES = 10000


# 1x1 PNG for self-test fixtures (valid signature/IHDR/IEND).
_MINIMAL_PNG = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108020000"
    "00907753de0000000c49444154789c6360000000020001e221bc3300"
    "00000049454e44ae426082")


def _check_png(path):
    """Signature + IHDR + IEND, head/tail only. An empty or
    truncated .png counted as a screenshot and satisfied the
    gallery index while rendering as a broken image."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
                 | getattr(os, "O_NOFOLLOW", 0))
    try:
        size = os.fstat(fd).st_size
        head = os.read(fd, 33)
        if size < 45 or len(head) < 33 \
                or head[:8] != b"\x89PNG\r\n\x1a\n" \
                or head[12:16] != b"IHDR" \
                or int.from_bytes(head[16:20], "big") == 0 \
                or int.from_bytes(head[20:24], "big") == 0:
            raise OSError(
                f"screenshots/{path.name} is not a valid PNG "
                "(signature/IHDR)")
        os.lseek(fd, -12, os.SEEK_END)
        if os.read(fd, 12)[4:8] != b"IEND":
            raise OSError(
                f"screenshots/{path.name} is a truncated PNG "
                "(no IEND)")
    finally:
        os.close(fd)


def _screenshot_paths(root):
    """PNG paths under screenshots/, capped: an unbounded rglob
    over a planted tree of millions of entries hung the checker
    and built an unbounded dict before any claim was compared."""
    paths = []
    # Case-insensitive extension: a .PNG shot used to be
    # invisible to the count and the gallery index alike.
    for path in (root / "screenshots").rglob("*.[pP][nN][gG]"):
        if not stat.S_ISREG(path.lstat().st_mode):
            raise OSError(
                f"screenshots/{path.name} is not a regular file "
                "(symlink/fifo/directory named *.png does not "
                "count as a screenshot)")
        _check_png(path)
        paths.append(path)
        if len(paths) > MAX_SCREENSHOTS:
            raise OSError(
                f"screenshots/ has more than {MAX_SCREENSHOTS} "
                "PNGs; refusing an unbounded gallery scan")
    return paths


def screenshot_count(root):
    return len(_screenshot_paths(root))


def gallery_index_problems(root, gallery):
    """Gallery index completeness: every PNG on disk is indexed
    exactly once (<img src> refs == disk, no duplicates, no
    dangling refs) and each TOC entry's shot count equals the
    PNG count in that directory. A screenshot landing unindexed
    (or a TOC count left stale by a trio add) fails here instead
    of only drifting the header total."""
    problems = []
    base = root / "screenshots"
    disk = {}
    for p in _screenshot_paths(root):
        rel = p.relative_to(base).as_posix()
        disk[rel] = disk.get(rel, 0) + 1
    refs = re.findall(
        r"""<img src=["']([^"']+\.[pP][nN][gG])["']""", gallery)
    refs += re.findall(r"!\[[^\]]*\]\(([^)\s]+\.[pP][nN][gG])\)",
                       gallery)
    seen = {}
    for ref in refs:
        seen[ref] = seen.get(ref, 0) + 1
    for ref in sorted(disk):
        if ref not in seen:
            problems.append(f"gallery does not index screenshots/{ref}")
    for ref in sorted(seen):
        if ref not in disk:
            problems.append(f"gallery indexes missing screenshots/{ref}")
        elif seen[ref] > 1:
            problems.append(
                f"gallery indexes screenshots/{ref} {seen[ref]} times")
    per_dir = {}
    for rel in disk:
        parent = rel.rpartition("/")[0] or "."
        per_dir[parent] = per_dir.get(parent, 0) + 1
    toc = {}
    for name, n in re.findall(
            r"^- \[([^\]]+)\]\(#[^)]+\) — (\d+) shots\.", gallery, re.M):
        if name in toc:
            # A stacked duplicate TOC entry used to overwrite
            # the stale count with the correct one silently.
            problems.append(
                f"gallery TOC lists screenshots/{name} twice")
            continue
        toc[name] = _num(n)
    for name in sorted(set(toc) | set(per_dir)):
        if toc.get(name) != per_dir.get(name):
            problems.append(
                f"gallery TOC claims {toc.get(name)} shots for "
                f"screenshots/{name}, disk has {per_dir.get(name)}")
    return problems


def crate_count(root):
    # A crate is a non-symlink directory carrying a manifest;
    # an empty or symlinked directory used to inflate the
    # count (and escape the per-crate license pin).
    entries = dirs = 0
    for p in (root / "crates").iterdir():
        entries += 1
        if entries > MAX_CRATES:
            raise OSError(
                f"crates/ has more than {MAX_CRATES} entries; "
                "refusing an unbounded scan")
        if p.is_dir() and not p.is_symlink() \
                and (p / "Cargo.toml").is_file() \
                and not (p / "Cargo.toml").is_symlink():
            dirs += 1
    return dirs


def check(root):
    problems = []
    size = catalog_size(root)
    if size is None:
        problems.append(
            "catalog size assert missing or contradictory in bus.rs")
    else:
        readme = read_md_bounded((root / "README.md"))
        claims = [_num(n) for n in re.findall(r"\*\*([0-9,]+) typed actions\*\*", readme)]
        if not claims:
            # Honest unreconciled framing is allowed instead of a
            # settled bold claim, but only when it names the
            # source catalog size it is unreconciled against;
            # silently dropping the count still fails.
            unreconciled = "unreconciled" in readme.lower() and \
                re.search(rf"\b{size:,}\b|\b{size}\b", readme)
            if not unreconciled:
                problems.append("README makes no typed-actions claim")
        for n in claims:
            if n != size:
                problems.append(f"README claims {n} typed actions, source catalog is {size}")
    readme = read_md_bounded((root / "README.md"))
    shots = screenshot_count(root)
    claims = [_num(n) for n in re.findall(
        r"([0-9,]+) screenshots organized", readme)]
    problems.extend(_exactly_one(
        "README screenshots-organized", claims, shots, "screenshots"))
    gallery = read_md_bounded((root / "screenshots/README.md"))
    problems.extend(gallery_header_problems(gallery, shots))
    problems.extend(gallery_first_paragraph_problems(gallery, shots))
    problems.extend(gallery_index_problems(root, gallery))
    crates = crate_count(root)
    claims = [_num(n) for n in re.findall(r"\*\*(\d+) crates\*\*", readme)]
    if not claims:
        problems.append("README makes no crate-count claim")
    for n in claims:
        if n != crates:
            problems.append(f"README claims {n} crates, crates/ has {crates}")
    rows = suite_rows(root)
    draft = read_md_bounded((root / "docs/releases/v0.2.0-draft-notes.md"))
    claims = re.findall(r"suite-apps\.tsv`, (\d+) rows", draft)
    if not claims:
        problems.append("draft notes make no suite-apps.tsv row claim")
    for n in claims:
        if _num(n) != rows:
            problems.append(f"draft notes claim {n} suite rows, tsv has {rows}")
    if "DRAFT release notes (not published)" not in draft:
        problems.append("draft notes lost their DRAFT/not-published label")
    if "no `v0.2.0` tag" not in draft:
        problems.append("draft notes no longer state no v0.2.0 tag exists")
    problems.extend(secondary_count_problems(root, size, shots, crates, rows))
    problems.extend(version_problems(root, size, shots, crates, rows))
    problems.extend(changelog_problems(root))
    problems.extend(doc_path_problems(root))
    problems.extend(relative_link_problems(root))
    problems.extend(github_template_problems(root))
    problems.extend(github_url_problems(root))
    problems.extend(license_security_problems(root))
    problems.extend(duplicate_adjacent_problems(root))
    problems.extend(architecture_claim_problems(root, size, crates))
    problems.extend(registry_honesty_problems(root, size))
    problems.extend(latest_release_problems(root))
    problems.extend(readme_claim_problems(root, shots, crates))
    problems.extend(download_problems(root))
    return problems


def gallery_header_problems(gallery, shots):
    """Every stacked line-start "**N screenshots.**" header
    paragraph in the gallery must equal disk; checking only the
    first (re.search) left the second current header free to
    stale. Inline historical counts deeper in the changelog
    paragraphs are snapshots, not header claims, and exempt."""
    claims = [_num(n) for n in re.findall(
        r"^\*\*([0-9,]+) screenshots\.\*\*", gallery, re.M)]
    if not claims:
        return ["gallery header makes no screenshot-count claim"]
    return [f"gallery header claims {n} screenshots, disk has {shots}"
            for n in claims if n != shots]


def _exactly_one(site, claims, actual, unit):
    """One current claim per site: zero is a missing pin, two
    or more is the union-merge stacked-pair artifact and
    fails even when one claim matches the source."""
    problems = []
    if not claims:
        problems.append(f"{site} makes no {unit} count claim")
    elif len(claims) > 1:
        problems.append(
            f"{site} makes {len(claims)} {unit} count claims "
            f"{claims}, expected exactly one")
    for n in claims:
        if actual is not None and n != actual:
            problems.append(
                f"{site} claims {n} {unit}, source is {actual}")
    return problems


def gallery_first_paragraph_problems(gallery, shots):
    """The gallery header paragraph carries one current
    "**N screenshots" claim. Stacked recounts appended by
    union merges present stale totals as current; a later
    claim in the same paragraph is allowed only when marked
    historical/Previously immediately before it. Reported as
    one problem naming the stacked values, not one per
    historical recount in the paragraph."""
    for para in gallery.split("\n\n"):
        claims = list(re.finditer(r"\*\*([0-9,]+) screenshots", para))
        if not claims:
            continue
        stacked = []
        for m in claims[1:]:
            prefix = para[max(0, m.start() - 60):m.start()].lower()
            if "historical" not in prefix and "previously" not in prefix:
                stacked.append(_num(m.group(1)))
        if stacked:
            shown = ", ".join(str(n) for n in stacked[:5])
            return [
                f"gallery header paragraph stacks {len(stacked)} "
                f"further screenshot claims ({shown}"
                f"{', ...' if len(stacked) > 5 else ''}) after the "
                f"current {_num(claims[0].group(1))} (disk {shots}); "
                "mark historical recounts Previously/historical "
                "or move them out of the header paragraph"]
        return []
    return []


_DUP_DOCS = (
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/RELEASE_CHECKLIST.md",
    "docs/releases/v0.2.0-draft-notes.md",
)


def _duplicate_adjacent(text, label):
    problems = []
    lines = text.splitlines()
    for i, (a, b) in enumerate(zip(lines, lines[1:]), 1):
        stripped = a.strip()
        if (stripped and stripped == b.strip()
                and len(stripped) > 25
                and set(stripped) - set("-|:= ")):
            problems.append(
                f"{label}:{i}-{i + 1} duplicate adjacent line: "
                f"{stripped[:80]}")
    return problems


def duplicate_adjacent_problems(root):
    """Identical adjacent long lines are the union-merge
    artifact that stacked the screenshot claims; short or
    separator lines (table rules, blanks) repeat legitimately
    and are exempt."""
    problems = []
    for rel in _DUP_DOCS:
        path = root / rel
        if not path.exists():
            problems.append(f"{rel} is missing")
            continue
        problems.extend(
            _duplicate_adjacent(read_md_bounded(path), rel))
    return problems


def workspace_members(root):
    text = read_text_bounded(root / "Cargo.toml")
    blocks = re.findall(r"^members = \[(.*?)\]", text, re.M | re.S)
    if len(blocks) != 1:
        raise OSError(
            "Cargo.toml must have exactly one workspace members "
            f"list, found {len(blocks)}")
    members = re.findall(r'"([^"]+)"', blocks[0])
    if len(members) != len(set(members)):
        raise OSError("Cargo.toml workspace members contain duplicates")
    for member in members:
        parts = pathlib.PurePosixPath(member).parts
        if pathlib.PurePosixPath(member).is_absolute() \
                or ".." in parts or not parts:
            raise OSError(
                f"Cargo.toml workspace member escapes the repo: "
                f"{member!r}")
    return members


def _manifest_external_deps(text):
    """Direct non-path dependency names in [dependencies]
    (including target-cfg dependency tables; dev/build tables
    are not shipped direct deps)."""
    names = set()
    section = None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"\[([^\]]+)\]", line)
        if m:
            section = m.group(1)
            # Table form [dependencies.evil] (or a target-cfg
            # variant) is the same direct dependency; it was
            # invisible to the [dependencies] entry scan, so
            # the ARCHITECTURE direct count went stale-green.
            table = re.fullmatch(
                r"(?:target\..+\.)?dependencies\.([A-Za-z0-9_-]+)",
                section)
            if table:
                body = []
                j = i + 1
                while j < len(lines) and \
                        not re.match(r"\[", lines[j]):
                    body.append(lines[j])
                    j += 1
                if not re.search(r"(?m)^\s*path\s*=",
                                 "\n".join(body)):
                    names.add(table.group(1))
            i += 1
            continue
        if section == "dependencies" or (
                section is not None
                and section.endswith(".dependencies")
                and "dev-dependencies" not in section
                and "build-dependencies" not in section):
            m = re.match(r"([A-Za-z0-9_-]+)\s*=\s*(.*)", line)
            if m:
                chunk = m.group(2)
                while chunk.count("{") > chunk.count("}") \
                        and i + 1 < len(lines):
                    i += 1
                    chunk += lines[i]
                if not re.search(r"\bpath\s*=", chunk):
                    names.add(m.group(1))
        i += 1
    return names


def dependency_counts(root):
    """(direct, foundation_direct, external): direct external
    crates named by workspace-member manifests (foundation's
    crypto set plus crabby-security's argon2 today), and
    external packages in Cargo.lock (entries with a registry
    source; workspace packages have none)."""
    direct = set()
    for member in workspace_members(root):
        manifest = root / member / "Cargo.toml"
        if not manifest.is_file() or manifest.is_symlink():
            raise OSError(
                f"workspace member {member} has no regular "
                "Cargo.toml manifest")
        direct |= _manifest_external_deps(
            read_text_bounded(manifest))
    foundation = _manifest_external_deps(read_text_bounded(
        root / "crates/foundation/Cargo.toml"))
    lock = read_text_bounded(root / "Cargo.lock")
    external = len(re.findall(
        r'\[\[package\]\]\nname = "[^"]+"\nversion = "[^"]+"\n'
        r'source = "', lock))
    return len(direct), len(foundation), external


def app_manifest_slugs(root):
    slugs = []
    for manifest in sorted((root / "apps").glob("*/app.toml")):
        if len(slugs) > MAX_CRATES:
            raise OSError(
                "apps/ has too many app.toml manifests; "
                "refusing an unbounded scan")
        matches = re.findall(r'^slug = "([^"]+)"',
                             read_text_bounded(manifest), re.M)
        if len(matches) > 1:
            raise OSError(
                f"{manifest} declares slug more than once")
        slugs.append(matches[0] if matches else manifest.parent.name)
    if len(slugs) != len(set(slugs)):
        raise OSError("apps/*/app.toml contain duplicate slugs")
    return slugs


def architecture_claim_problems(root, size, crates):
    """ARCHITECTURE restates the catalog, standalone-app, and
    dependency counts in prose forms the bold-claim pins do
    not see ("(339 actions", "Registry 311 actions",
    "17 standalone apps", "10 direct, 56 external"): every
    such claim must equal source, derived not hardcoded."""
    path = root / "docs/ARCHITECTURE.md"
    if not path.exists():
        return ["docs/ARCHITECTURE.md is missing"]
    arch = read_md_bounded(path)
    problems = []
    if size is not None:
        for label, pattern in (
                ("parenthesised",
                 r"\(([0-9,]+) (?:typed )?actions\b"),
                ("Registry",
                 r"Registry ([0-9,]+) (?:typed )?actions\b")):
            for n in re.findall(pattern, arch):
                if _num(n) != size:
                    problems.append(
                        f"ARCHITECTURE {label} claim {n} actions,"
                        f" source catalog is {size}")
    slugs = app_manifest_slugs(root)
    # Standalone suite apps = app manifests minus the core
    # Files app, which is the flagship, not a standalone
    # suite download.
    standalone = len(slugs) - (1 if "files" in slugs else 0)
    claims = re.findall(r"([0-9,]+) standalone apps\b", arch)
    if not claims:
        problems.append(
            "ARCHITECTURE makes no standalone-apps count claim")
    for n in claims:
        if _num(n) != standalone:
            problems.append(
                f"ARCHITECTURE claims {n} standalone apps, "
                f"apps/*/app.toml minus core Files is {standalone}")
    direct, foundation, external = dependency_counts(root)
    direct_claims = 0
    for m in re.finditer(r"([0-9,]+) direct\b", arch):
        direct_claims += 1
        # "N direct crates in foundation" / "N direct there"
        # (foundation named just before) pins foundation's own
        # set; every other direct claim is the workspace total
        # (foundation + crabby-security's argon2).
        in_foundation = re.match(
            r"\s+(?:crates in\s+`?foundation`?|there\b)",
            arch[m.end():m.end() + 40]) and \
            "foundation" in arch[max(0, m.start() - 120):m.end() + 40]
        expected = foundation if in_foundation else direct
        scope = "foundation" if in_foundation else "workspace"
        if _num(m.group(1)) != expected:
            problems.append(
                f"ARCHITECTURE claims {m.group(1)} direct "
                f"({scope}), manifests have {expected}")
    if not direct_claims:
        problems.append(
            "ARCHITECTURE makes no direct-dependency count claim")
    external_claims = []
    for pattern in (r"([0-9,]+)\s+external\b",
                    r"transitive,\s*([0-9,]+) total\b",
                    r"\(([0-9,]+) with transitive\)"):
        external_claims += re.findall(pattern, arch)
    if not external_claims:
        problems.append(
            "ARCHITECTURE makes no external-dependency count claim")
    for n in external_claims:
        if _num(n) != external:
            problems.append(
                f"ARCHITECTURE claims {n} external crates, "
                f"Cargo.lock has {external} sourced packages")
    members = len(workspace_members(root))
    for n, workspace in re.findall(
            r"([0-9,]+) (workspace )?crates\b", arch):
        expected = members if workspace else crates
        if _num(n) != expected:
            problems.append(
                f"ARCHITECTURE claims {n} "
                f"{'workspace ' if workspace else ''}crates, "
                f"source is {expected}")
    return problems


def settings_page_counts(root):
    """(core, launch) from settings_core.rs: core is the
    asserted CORE_PAGES length cross-checked against the
    page entries in the array; launch is the catalog doc
    comment's launch subset of that core set."""
    text = read_text_bounded(
        root / "crates/crabby-shell/src/settings_core.rs")
    asserts = _assert_values(
        text, r"assert_eq!\(CORE_PAGES\.len\(\), (\d+)\)")
    docs = {(_num(a), _num(b)) for a, b in re.findall(
        r"The (\d+) core pages \((\d+) launch", text)}
    if len(asserts) != 1 or len(docs) != 1:
        return None
    core = asserts.pop()
    doc_core, launch = docs.pop()
    if doc_core != core:
        return None
    array = text.split("pub const CORE_PAGES", 1)[-1] \
        .split("\n];", 1)[0]
    entries = len(re.findall(
        r"^\s+(?:page|sibling_page)\(", array, re.M))
    if entries != core:
        return None
    return core, launch


def readme_claim_problems(root, shots, crates):
    """README prose counts beyond the bold pins: Settings
    pages, core apps, every crate count (total vs workspace
    framing), and screenshot claims, which must be exact --
    a floor "1,900+ screenshots" hides drift by design."""
    readme = read_md_bounded(root / "README.md")
    problems = []
    counts = settings_page_counts(root)
    if counts is None:
        problems.append(
            "settings_core.rs core/launch page counts not derivable")
    else:
        core_pages, launch_pages = counts
        core_claims = re.findall(r"([0-9,]+) core pages\b", readme)
        core_claims += re.findall(
            r"([0-9,]+)-page Settings core\b", readme)
        if not core_claims:
            problems.append(
                "README makes no Settings core-pages claim")
        for n in core_claims:
            if _num(n) != core_pages:
                problems.append(
                    f"README claims {n} Settings core pages, "
                    f"settings_core.rs has {core_pages}")
        launch_claims = re.findall(
            r"([0-9,]+)(?:-page Settings(?! core\b)"
            r"| launch(?:-page| pages)\b"
            r"| pages in launch scope\b)",
            readme)
        if not launch_claims:
            problems.append(
                "README makes no Settings launch-pages claim")
        for n in launch_claims:
            if _num(n) != launch_pages:
                problems.append(
                    f"README claims {n} Settings launch pages, "
                    f"settings_core.rs has {launch_pages}")
    apps = len(app_manifest_slugs(root))
    claims = re.findall(r"([0-9,]+) core(?: suite)? apps\b", readme)
    if not claims:
        problems.append("README makes no core-apps count claim")
    for n in claims:
        if _num(n) != apps:
            problems.append(
                f"README claims {n} core apps, "
                f"apps/*/app.toml has {apps}")
    members = len(workspace_members(root))
    workspace_framing = False
    for n, workspace in re.findall(
            r"([0-9,]+) (workspace )?crates\b", readme):
        if workspace:
            workspace_framing = True
        expected = members if workspace else crates
        if _num(n) != expected:
            problems.append(
                f"README claims {n} "
                f"{'workspace ' if workspace else ''}crates, "
                f"source is {expected}")
    if not workspace_framing:
        problems.append(
            f"README lost the {members} workspace crates framing")
    for n, plus, organized in re.findall(
            r"([0-9,]+)(\+)? screenshots( organized)?\b", readme):
        if plus:
            problems.append(
                f"README floor claim {n}+ screenshots, "
                f"exact count is {shots}")
        elif not organized and _num(n) != shots:
            problems.append(
                f"README claims {n} screenshots, disk has {shots}")
    return problems


def _sections(text, heading):
    """Every section with this heading: a stacked second
    Download section used to escape because only the first
    was checked."""
    sections = []
    for m in re.finditer(rf"^(#{{1,3}}) {heading}\b.*$", text, re.M):
        rest = text[m.start():]
        nxt = re.search(
            rf"\n#{{1,{len(m.group(1))}}} ", rest[len(m.group(0)):])
        sections.append(
            rest[:len(m.group(0)) + nxt.start()] if nxt else rest)
    return sections


def _section(text, heading):
    sections = _sections(text, heading)
    return sections[0] if sections else None


# Published naming since v0.2.0 is crabby-suite-<ver>-<os>.zip
# (plus per-app crabby-<slug>-<ver>-<os>.zip); the older
# single-binary crabbyfiles-<os>.zip naming stays accepted.
# macOS was not in v0.2.0, so an explicit absence statement
# also satisfies the macos-arm64 pin (see below).
_ASSETS = (
    ("windows-x64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-windows-x64"
     r"\.zip(?![A-Za-z0-9_.-])"),
    ("linux-x86_64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-linux-x86_64"
     r"\.zip(?![A-Za-z0-9_.-])"),
    ("macos-arm64",
     r"(?<![A-Za-z0-9_-])(?:crabbyfiles|crabby-suite)"
     r"(?:-([0-9.]+))?-macos-arm64"
     r"\.zip(?![A-Za-z0-9_.-])"),
)
_MACOS_ABSENT_RE = re.compile(
    r"macOS is not in v?[0-9]+\.[0-9]+\.[0-9]+", re.I)
_VERIFY_RE = re.compile(r"\b(?:sha256sum|Get-FileHash|shasum)\b")
_UNSIGNED_RE = re.compile(r"unsigned|not signed|no signed", re.I)
_SUMS_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])SHA256SUMS\.txt(?![A-Za-z0-9_.-])")


def _has_unsigned_warning(text):
    """An unsigned warning that is not negated: "builds are
    not unsigned, they are signed" must not satisfy the pin
    by substring."""
    for m in _UNSIGNED_RE.finditer(text):
        if m.group(0).lower() == "unsigned":
            prefix = text[max(0, m.start() - 30):m.start()].lower()
            if re.search(r"(?:\b(?:not|never|no longer)|n't)\s+"
                         r"(?:\w+\s+){0,2}$", prefix):
                continue
        return True
    return False


def _download_section_problems(label, section, version):
    if section is None:
        return [f"{label} section is missing"]
    problems = []
    if not _SUMS_RE.search(section):
        problems.append(f"{label} does not name SHA256SUMS.txt")
    if not _VERIFY_RE.search(section):
        problems.append(
            f"{label} gives no checksum verify command "
            "(sha256sum/Get-FileHash/shasum)")
    if not _has_unsigned_warning(section):
        problems.append(f"{label} has no unsigned warning")
    for asset, pattern in _ASSETS:
        versions = re.findall(pattern, section)
        if not versions and not (
                asset == "macos-arm64"
                and _MACOS_ABSENT_RE.search(section)):
            problems.append(
                f"{label} does not name the {asset} zip asset")
        for found in versions:
            if found and version and found != version:
                problems.append(
                    f"{label} {asset} asset version {found}, "
                    f"crates/app is {version}")
    return problems


def _all_section_problems(label, text, heading, version):
    sections = _sections(text, heading)
    if not sections:
        return [f"{label} section is missing"]
    problems = []
    for section in sections:
        problems.extend(
            _download_section_problems(label, section, version))
    return problems


def suite_group_counts(root):
    counts = {}
    for fields in _suite_data_rows(root):
        counts[fields[3]] = counts.get(fields[3], 0) + 1
    return counts


def download_problems(root):
    """A downloader must be able to verify what they got from
    each download surface, and PACKAGING must restate the
    suite breakdown and current version truthfully."""
    problems = []
    version = app_version(root)
    readme = read_md_bounded(root / "README.md")
    problems.extend(_all_section_problems(
        "README Download", readme, "Download", version))
    guide_path = root / "docs/USER_GUIDE.md"
    if not guide_path.exists():
        problems.append("docs/USER_GUIDE.md is missing")
    else:
        guide = read_md_bounded(guide_path)
        problems.extend(_all_section_problems(
            "USER_GUIDE Install", guide, "Install", version))
        claims = re.findall(
            r"pre-release ([0-9]+\.[0-9]+\.[0-9]+)", guide)
        if not claims:
            problems.append(
                "USER_GUIDE makes no pre-release version claim")
        for found in claims:
            if version and found != version:
                problems.append(
                    f"USER_GUIDE pre-release {found}, "
                    f"crates/app is {version}")
        if not _has_unsigned_warning(guide):
            problems.append("USER_GUIDE has no unsigned warning")
    draft = read_md_bounded(
        root / "docs/releases/v0.2.0-draft-notes.md")
    problems.extend(_all_section_problems(
        "draft notes Downloads", draft, "Downloads", version))
    packaging_path = root / "docs/PACKAGING.md"
    if not packaging_path.exists():
        problems.append("docs/PACKAGING.md is missing")
        return problems
    packaging = read_md_bounded(packaging_path)
    if not _SUMS_RE.search(packaging) \
            or not _VERIFY_RE.search(packaging):
        problems.append(
            "PACKAGING gives no SHA256SUMS.txt verify instruction "
            "(sha256sum/Get-FileHash/shasum)")
    groups = suite_group_counts(root)
    for label, pattern, group in (
            ("everyday apps", r"([0-9,]+) everyday apps\b", "apps"),
            ("system tools", r"([0-9,]+) system tools\b", "tools"),
            ("shell layer", r"([0-9,]+)(?:-row)? shell\b", "shell")):
        claims = re.findall(pattern, packaging)
        if not claims:
            problems.append(
                f"PACKAGING makes no suite {label} count claim")
        for n in claims:
            if _num(n) != groups.get(group):
                problems.append(
                    f"PACKAGING claims {n} suite {label}, "
                    f"suite-apps.tsv {group} group has "
                    f"{groups.get(group)}")
    # Bare semvers in PACKAGING are current-version claims
    # (draft/pkgver/tag); historical releases are v-prefixed.
    claims = re.findall(
        r"(?<![\w.])([0-9]+\.[0-9]+\.[0-9]+)", packaging)
    if not claims:
        problems.append("PACKAGING makes no version claim")
    for found in claims:
        if version and found != version:
            problems.append(
                f"PACKAGING version claim {found}, "
                f"crates/app is {version}")
    if not _has_unsigned_warning(packaging):
        problems.append("PACKAGING has no unsigned warning")
    return problems


def secondary_count_problems(root, size, shots, crates, rows):
    """ARCHITECTURE current-status and draft-notes re-measure
    counts restate the README pins; unpinned, a catalog/gallery
    landing updated README+checklist and left these stale."""
    problems = []
    arch_path = root / "docs/ARCHITECTURE.md"
    if not arch_path.exists():
        problems.append("docs/ARCHITECTURE.md is missing")
    else:
        arch = read_md_bounded(arch_path)
        for label, pattern, actual in (
            ("crate", r"\*\*([0-9,]+) crates\*\*", crates),
            ("catalog", r"\*\*([0-9,]+) typed actions\*\*", size),
        ):
            claims = re.findall(pattern, arch)
            if not claims:
                problems.append(
                    f"ARCHITECTURE makes no {label} count claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"ARCHITECTURE claims {n} {label},"
                        f" source is {actual}")
        # The bold screenshot claim is a single current-status
        # site: a stacked pair (union merge) fails even if one
        # of the pair matches disk.
        problems.extend(_exactly_one(
            "ARCHITECTURE bold screenshot",
            [_num(n) for n in re.findall(
                r"\*\*([0-9,]+) screenshots\*\*", arch)],
            shots, "screenshots"))
    draft_path = root / "docs/releases/v0.2.0-draft-notes.md"
    if draft_path.exists():
        draft = read_md_bounded(draft_path)
        problems.extend(_exactly_one(
            "draft notes re-measure screenshot",
            [_num(n) for n in re.findall(
                r"\(([0-9,]+) PNGs on `main`", draft)],
            shots, "screenshots"))
        for label, pattern, actual in (
            ("catalog", r"catalog ([0-9,]+) typed actions", size),
            ("suite-row", r"suite ([0-9,]+) rows", rows),
            ("crate", r"suite [0-9,]+ rows, ([0-9,]+) crates", crates),
        ):
            claims = re.findall(pattern, draft)
            if not claims:
                problems.append(
                    f"draft notes re-measure makes no {label} claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"draft notes re-measure claims {n}"
                        f" {label}, source is {actual}")
    return problems


def _package_field(text, field):
    """The single `field = "..."` in [package], or None. A
    version/license under [dependencies.*] (or a duplicate
    key) used to be laundered as the package's own."""
    section = None
    values = []
    for line in text.splitlines():
        m = re.match(r"\[([^\]]+)\]", line)
        if m:
            section = m.group(1).strip()
            continue
        if section == "package":
            m = re.match(rf'{field} = "([^"]+)"', line)
            if m:
                values.append(m.group(1))
    return values[0] if len(values) == 1 else None


def app_version(root):
    text = read_text_bounded((root / "crates/app/Cargo.toml"))
    return _package_field(text, "version")


def _num(text):
    # A several-thousand-digit claim must be a listed drift
    # (never equal to a real count), not a ValueError from
    # int()'s digit-conversion limit crashing the checker.
    digits = text.replace(",", "").replace("_", "")
    return int(digits) if len(digits) <= 12 else -1


def version_problems(root, size, shots, crates, rows):
    problems = []
    version = app_version(root)
    if version is None:
        return ["crates/app/Cargo.toml version not found"]
    # Every claim, not the first: a union-merge stacked stale
    # second claim used to pass behind the current first one.
    readme = read_md_bounded((root / "README.md"))
    claims = re.findall(r"Pre-release \*\*([0-9.]+)\*\*", readme) \
        + re.findall(r"\*\*v([0-9.]+) pre-release\b", readme)
    if not claims:
        problems.append("README makes no pre-release version claim")
    for found in claims:
        if found != version:
            problems.append(
                f"README pre-release {found}, crates/app is {version}")
    changelog = read_md_bounded((root / "CHANGELOG.md"))
    claims = re.findall(r"\(currently ([0-9.]+),", changelog)
    if not claims:
        problems.append("CHANGELOG header makes no current-version claim")
    for found in claims:
        if found != version:
            problems.append(
                f"CHANGELOG currently {found}, crates/app is {version}")
    checklist = read_md_bounded((root / "docs/RELEASE_CHECKLIST.md"))
    headings = list(re.finditer(
        r"^## v([0-9.]+) status snapshot.*$", checklist, re.M))
    if not headings:
        problems.append("RELEASE_CHECKLIST has no version status snapshot")
    for heading in headings:
        if heading.group(1) != version:
            problems.append(
                f"RELEASE_CHECKLIST snapshot is v{heading.group(1)},"
                f" crates/app is {version}")
        snap = checklist[heading.end():].split("\n## ", 1)[0]
        problems.extend(_exactly_one(
            "RELEASE_CHECKLIST snapshot screenshot",
            [_num(n) for n in re.findall(
                r"\(([0-9,]+) PNGs on `main`", snap)],
            shots, "screenshots"))
        for label, pattern, actual in (
            ("catalog", r"\(([0-9,]+) typed actions\)", size),
            ("crate-manifest", r"all ([0-9,]+) crate manifests", crates),
            ("suite-row", r"suite catalog ([0-9,]+) rows", rows),
        ):
            claims = re.findall(pattern, snap)
            if not claims:
                problems.append(
                    f"RELEASE_CHECKLIST snapshot makes no {label}"
                    " count claim")
            for n in claims:
                if actual is not None and _num(n) != actual:
                    problems.append(
                        f"RELEASE_CHECKLIST snapshot claims {n} {label},"
                        f" source is {actual}"
                    )
    return problems


def changelog_problems(root):
    """CHANGELOG structure: [Unreleased] first, version headings
    unique, dated releases semver- and date-descending with valid
    ISO dates, and a section for the current crate version. A
    duplicated heading or out-of-order release silently corrupts
    the release record the checklist and draft notes point at.
    Non-version sections (e.g. [Pre-0.1.0 development notes]) are
    allowed anywhere after [Unreleased]."""
    import datetime

    problems = []
    text = read_md_bounded((root / "CHANGELOG.md"))
    headings = re.findall(r"^## \[([^\]]+)\](?: - (.+?))?\s*$", text, re.M)
    if not headings:
        return ["CHANGELOG has no ## [..] section headings"]
    if headings[0][0] != "Unreleased":
        problems.append(
            f"CHANGELOG first section is [{headings[0][0]}], not [Unreleased]"
        )
    seen = set()
    for label, _ in headings:
        if label in seen:
            problems.append(f"CHANGELOG has duplicate section [{label}]")
        seen.add(label)
    dated = []  # (semver tuple, date, label) in file order
    unreleased_versions = []
    for label, suffix in headings:
        if not re.fullmatch(r"\d+\.\d+\.\d+", label):
            continue
        semver = tuple(_num(p) for p in label.split("."))
        if suffix == "unreleased":
            unreleased_versions.append((semver, label))
            continue
        try:
            day = datetime.date.fromisoformat(suffix or "")
        except ValueError:
            problems.append(
                f"CHANGELOG [{label}] suffix {suffix!r} is neither"
                " 'unreleased' nor a valid ISO date"
            )
            continue
        dated.append((semver, day, label))
    for (v1, d1, l1), (v2, d2, l2) in zip(dated, dated[1:]):
        if v2 >= v1:
            problems.append(
                f"CHANGELOG dated releases out of order: [{l1}]"
                f" before [{l2}]"
            )
        if d2 > d1:
            problems.append(
                f"CHANGELOG release dates out of order: [{l1}] {d1}"
                f" before [{l2}] {d2}"
            )
    for semver, label in unreleased_versions:
        for dated_semver, _, dated_label in dated:
            if semver <= dated_semver:
                problems.append(
                    f"CHANGELOG unreleased [{label}] is not newer than"
                    f" dated [{dated_label}]"
                )
    version = app_version(root)
    if version is not None and version not in seen:
        problems.append(
            f"CHANGELOG has no section for current version {version}"
        )
    return problems


# Backticked repo-relative paths in the public docs. Globs
# (crates/*/Cargo.toml, draft-*/) and placeholders (<version>) are
# patterns, not paths, and are skipped. Bare script names
# (`check-macos.py`) must exist under packaging/ or tools/; other
# bare names (INSTALL-MACOS.md, SHA256SUMS.txt) are generated
# artifacts, not repo files, and are not pinned. Relative markdown
# links must resolve against the doc's own directory.
_PATH_RE = re.compile(
    r"^(?:packaging|tools|docs|crates|screenshots|android|assets|apps)/"
    r"[A-Za-z0-9_./-]+$"
)
_BARE_SCRIPT_RE = re.compile(r"^[A-Za-z0-9_-]+\.(?:py|sh|ps1)$")
_ROOT_FILES = ("CHANGELOG.md", "Cargo.lock", "LICENSE")
_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "docs/PACKAGING.md",
    "docs/DISTRO.md",
    "docs/RELEASE_CHECKLIST.md",
)


def _exists_in_root(root, rel):
    """Existence confined to the repo: a referenced path that
    traverses out (../../etc/passwd) or symlinks out must not
    pass just because it exists on this machine."""
    pure = pathlib.PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        return False
    dest = root / rel
    return dest.exists() and dest.resolve().is_relative_to(
        root.resolve())


def doc_path_problems(root):
    problems = []
    script_names = None
    for rel in _DOCS:
        doc = root / rel
        if not doc.exists():
            problems.append(f"{rel} is missing")
            continue
        text = read_md_bounded(doc)
        seen = set()
        for span in re.findall(r"`([^`]+)`", text):
            for token in span.replace("\\", "/").split():
                # Quoted/bracketed/./-prefixed spellings are the
                # same path reference; they used to escape the
                # anchored path regex entirely.
                token = token.strip("(),:;\"'[]")
                if token.startswith("./"):
                    token = token[2:]
                if token in seen or "*" in token or "<" in token:
                    continue
                seen.add(token)
                if _PATH_RE.match(token):
                    if not _exists_in_root(root, token):
                        problems.append(
                            f"{rel} references missing path {token}"
                        )
                elif _BARE_SCRIPT_RE.match(token):
                    # One capped scan, cached: rglob per token
                    # rescanned packaging/+tools/ for every bare
                    # script name in every doc (quadratic).
                    if script_names is None:
                        script_names = set()
                        entries = 0
                        for d in ("packaging", "tools"):
                            for p in (root / d).rglob("*"):
                                # Cap entries scanned, not unique
                                # names: millions of same-named
                                # entries used to scan unbounded.
                                # Only regular files are scripts;
                                # a directory named x.py is not.
                                entries += 1
                                if entries > 50000:
                                    raise OSError(
                                        "packaging/+tools/ has "
                                        "more than 50000 entries; "
                                        "refusing unbounded scan")
                                if p.is_file() and not p.is_symlink():
                                    script_names.add(p.name)
                    found = token in script_names
                    if not found:
                        problems.append(
                            f"{rel} references missing script {token}"
                        )
                elif token in _ROOT_FILES and not (root / token).exists():
                    problems.append(
                        f"{rel} references missing root file {token}"
                    )
    return problems


_LINK_DOCS = (
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CONTRIBUTORS.md",
    "CHANGELOG.md",
)


def _strip_fences(text):
    return re.sub(r"```.*?```", "", text, flags=re.S)


def _heading_anchors(path):
    anchors = set()
    seen = {}
    for line in _strip_fences(read_md_bounded(path)).splitlines():
        m = re.match(r"#{1,6}\s+(.*)", line)
        if not m:
            continue
        slug = m.group(1).strip().lower()
        slug = re.sub(r"<[^>]+>", "", slug)
        slug = re.sub(r"[`*_]", "", slug)
        slug = "".join(c for c in slug if c.isalnum() or c in " -")
        slug = re.sub(r"\s+", "-", slug.strip())
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        anchors.add(slug if n == 0 else f"{slug}-{n}")
    return anchors


def relative_link_problems(root):
    import urllib.parse

    problems = []
    docs = [root / rel for rel in _LINK_DOCS]
    # docs/**/*.md, not just docs/*.md: docs/releases/ draft
    # notes links used to escape entirely. Capped scan.
    for doc in sorted((root / "docs").rglob("*.md")):
        docs.append(doc)
        if len(docs) > 5000:
            raise OSError(
                "docs/ has more than 5000 markdown files; "
                "refusing an unbounded link scan")
    root_resolved = root.resolve()
    anchor_cache = {}
    for doc in docs:
        if not doc.exists():
            continue
        rel = doc.relative_to(root)
        if doc.is_symlink():
            problems.append(f"{rel} is a symlink, not a regular doc")
            continue
        text = _strip_fences(read_md_bounded(doc))
        # Inline links with a title -- [x](docs/GONE.md "t")
        # -- escaped the bare ](target) regex entirely, as
        # did angle-bracket targets.
        targets = re.findall(
            r"\]\(\s*(<[^>\s]+>|[^\s)]+)"
            r"(?:\s+[\"'][^\"']*[\"'])?\s*\)", text)
        # Reference-style definitions and HTML href/src are
        # links too; only inline ](target) used to be checked.
        targets += [
            t for label, t in re.findall(
                r"(?m)^ {0,3}\[([^\]]+)\]:\s*(\S+)", text)
            if not label.startswith("^")]
        targets += re.findall(
            r"""<(?:a|img)\b[^>]*\b(?:href|src)=["']([^"']+)["']""",
            text)
        targets += re.findall(
            r"""<(?:a|img)\b[^>]*\b(?:href|src)=([^\s>"']+)""",
            text)
        for target in targets:
            target = target.strip("<>")
            if target.startswith(("http://", "https://", "mailto:",
                                  "data:", "tel:")):
                continue
            local, _, frag = target.partition("#")
            local = urllib.parse.unquote(local.partition("?")[0])
            frag = urllib.parse.unquote(frag)
            if local.startswith("/"):
                problems.append(
                    f"{rel} links outside the repo {target}")
                continue
            dest = doc.parent / local if local else doc
            if local and not dest.resolve().is_relative_to(
                    root_resolved):
                problems.append(
                    f"{rel} links outside the repo {target}")
                continue
            if local and not dest.exists():
                problems.append(f"{rel} links to missing {target}")
                continue
            if frag and dest.suffix == ".md":
                anchors = anchor_cache.setdefault(
                    dest, _heading_anchors(dest)
                )
                # Exact: GitHub heading ids are lowercase and
                # fragment matching is case-sensitive.
                if frag not in anchors:
                    problems.append(
                        f"{rel} links to missing anchor {target}"
                    )
    return problems


# The repo moved owners once; issue-template contact links kept
# pointing at the old owner because nothing pinned them. Any
# github.com/<owner>/crabbyfiles URL in a template must use the
# current owner, blob/main targets must exist in the tree, issue
# forms need name+description and unique field ids (GitHub
# silently drops/misrenders forms that break these), and doc
# paths named in the PR template must exist.
# Owner/repo are case-insensitive on GitHub and the SSH form
# (git@github.com:owner/repo) is the same repo reference; both
# spellings of a stale owner used to escape.
_REPO_URL_RE = re.compile(
    r"github\.com[/:]([A-Za-z0-9-]+)/crabbyfiles\b", re.I)
_BLOB_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/blob/main/([A-Za-z0-9_./-]+)",
    re.I)


def github_template_problems(root):
    problems = []
    template_dir = root / ".github/ISSUE_TEMPLATE"
    templates = sorted(template_dir.glob("*.yml")) \
        + sorted(template_dir.glob("*.yaml"))
    if len(templates) > 1000:
        raise OSError(
            ".github/ISSUE_TEMPLATE has too many templates; "
            "refusing an unbounded scan")
    pr_template = root / ".github/pull_request_template.md"
    if not templates:
        problems.append(".github/ISSUE_TEMPLATE has no templates")
    if not pr_template.exists():
        problems.append(".github/pull_request_template.md is missing")
    for path in templates + ([pr_template] if pr_template.exists() else []):
        rel = path.relative_to(root)
        text = read_md_bounded(path) if path.suffix == ".md" \
            else read_text_bounded(path)
        for owner in _REPO_URL_RE.findall(text):
            if owner.lower() != "crabbyfiles":
                problems.append(
                    f"{rel} links to stale owner {owner}/crabbyfiles"
                )
        for target in _BLOB_RE.findall(text):
            if not _exists_in_root(root, target.rstrip(".,")):
                problems.append(f"{rel} links to missing {target}")
        if path.name in ("config.yml", "config.yaml"):
            if "contact_links:" not in text:
                problems.append(f"{rel} has no contact_links")
            continue
        if path.suffix in (".yml", ".yaml"):
            for key in ("name:", "description:", "body:"):
                if not re.search(rf"^{key}", text, re.M):
                    problems.append(f"{rel} issue form missing {key}")
            ids = re.findall(
                r"""^\s+id:\s*["']?([A-Za-z0-9_-]+)["']?\s*(?:#.*)?$""",
                text, re.M)
            if len(ids) != len(set(ids)):
                problems.append(f"{rel} issue form has duplicate ids {ids}")
        if path == pr_template:
            for token in re.findall(r"docs/[A-Za-z0-9_./-]+\.md", text):
                if not _exists_in_root(root, token):
                    problems.append(
                        f"{rel} references missing doc {token}"
                    )
    return problems


# Same stale-owner risk in the public docs themselves: the
# README CI badge, clone URL, and releases link, plus any
# blob/tree deep link or workflow badge, must name the current
# owner and a target that exists. Personal profile links
# (github.com/<user> with no /crabbyfiles) are not repo URLs
# and are left alone.
_URL_DOCS = _DOCS + ("SECURITY.md", "CONTRIBUTORS.md")
_TREE_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/(?:blob|tree)/main/"
    r"([A-Za-z0-9_./-]+)", re.I)
_WORKFLOW_RE = re.compile(
    r"github\.com/crabbyfiles/crabbyfiles/actions/workflows/"
    r"([A-Za-z0-9_.-]+\.ya?ml)\b", re.I)


def github_url_problems(root):
    problems = []
    for rel in _URL_DOCS:
        doc = root / rel
        if not doc.exists():
            problems.append(f"{rel} is missing")
            continue
        text = read_md_bounded(doc)
        for owner in _REPO_URL_RE.findall(text):
            if owner.lower() != "crabbyfiles":
                problems.append(
                    f"{rel} links to stale owner {owner}/crabbyfiles"
                )
        for target in _TREE_RE.findall(text):
            target = target.rstrip(".,")
            if not _exists_in_root(root, target):
                problems.append(f"{rel} links to missing {target}")
        for name in _WORKFLOW_RE.findall(text):
            if not (root / ".github/workflows" / name).exists():
                problems.append(
                    f"{rel} links to missing workflow {name}"
                )
    return problems


# LICENSE and SECURITY.md are the two files GitHub surfaces
# before any code: a truncated license, a crate quietly
# relicensed away from the README badge, a copyright holder
# that disagrees between LICENSE and README, or a SECURITY.md
# that loses its private reporting route / no-telemetry claim
# would all ship silently. Pin them to each other.
def license_security_problems(root):
    problems = []
    license_path = root / "LICENSE"
    if not license_path.exists():
        return ["LICENSE is missing"]
    text = read_text_bounded(license_path)
    flat = " ".join(text.split())  # clauses wrap across lines
    if not text.startswith("MIT License"):
        problems.append("LICENSE does not start with 'MIT License'")
    for clause in (
        "Permission is hereby granted, free of charge",
        'THE SOFTWARE IS PROVIDED "AS IS"',
        "IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE",
    ):
        if clause not in flat:
            problems.append(f"LICENSE is missing clause: {clause[:40]}...")
    m = re.search(r"^Copyright \(c\) \d{4} (.+)$", text, re.M)
    holder = m.group(1).strip() if m else None
    if holder is None:
        problems.append("LICENSE has no Copyright (c) holder line")
    readme = read_md_bounded((root / "README.md")) \
        if (root / "README.md").exists() else ""
    if "License: MIT" not in readme:
        problems.append("README license badge does not claim MIT")
    if "MIT — see [LICENSE](LICENSE)" not in readme:
        problems.append("README license section does not point at LICENSE")
    if holder is not None and not re.search(
            rf"Copyright © \d{{4}} {re.escape(holder)}\b", readme):
        problems.append(
            f"README copyright holder disagrees with LICENSE ({holder})"
        )
    contributing = read_md_bounded((root / "CONTRIBUTING.md")) \
        if (root / "CONTRIBUTING.md").exists() else ""
    if "MIT-licensed (see `LICENSE`)" not in contributing:
        problems.append("CONTRIBUTING does not claim MIT via LICENSE")
    manifests = sorted((root / "crates").glob("*/Cargo.toml"))
    if len(manifests) > MAX_CRATES:
        raise OSError(
            "crates/ has too many manifests; refusing an "
            "unbounded scan")
    for manifest in manifests:
        license_value = _package_field(
            read_text_bounded(manifest), "license")
        if license_value != "MIT":
            problems.append(
                f"{manifest.relative_to(root)} license is "
                f"{license_value or 'missing'}, LICENSE is MIT"
            )
    security_path = root / "SECURITY.md"
    if not security_path.exists():
        problems.append("SECURITY.md is missing")
        return problems
    security = read_md_bounded(security_path)
    for needle, what in (
        ("private vulnerability reporting", "private reporting route"),
        ("**Scope:**", "scope section"),
        ("No telemetry is collected", "no-telemetry claim"),
    ):
        if needle not in security:
            problems.append(f"SECURITY.md lost its {what}")
    for token in re.findall(r"`(docs/[A-Za-z0-9_./-]+\.md)`", security):
        if not _exists_in_root(root, token):
            problems.append(f"SECURITY.md references missing {token}")
    return problems


def self_test():
    # Wrong-count detection on synthetic text via check() pieces.
    assert re.findall(r"\*\*(\d+) typed actions\*\*", "**1 typed actions**") == ["1"]
    # Doc path/link pin: existing paths pass, renamed/missing fail,
    # globs and generated-artifact names are not pinned.
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "docs").mkdir()
        (root / "packaging").mkdir()
        (root / "packaging/real.py").write_text("")
        for rel in _DOCS:
            (root / rel).write_text("")
        (root / "README.md").write_text(
            "run `python3 packaging/real.py`, see `crates/*/Cargo.toml`,"
            " ship `SHA256SUMS.txt`, [packaging](docs/PACKAGING.md)\n"
        )
        assert doc_path_problems(root) == []
        (root / "README.md").write_text(
            "run `packaging/renamed-away.py` and `check-gone.py`,"
            " [gone](docs/GONE.md)\n"
        )
        problems = doc_path_problems(root)
        assert len(problems) == 2, problems
        # Relative-link/anchor pin: resolving links and anchors
        # pass (fenced draft snippets exempt); a missing target
        # and a reworded-heading anchor each fail.
        (root / "docs/GUIDE.md").write_text("# Guide\n\n## Getting Started\n")
        (root / "README.md").write_text(
            "[guide](docs/GUIDE.md#getting-started) [top](#readme)\n"
            "# README\n\n```markdown\n[draft](docs/GONE.md)\n```\n"
        )
        assert relative_link_problems(root) == []
        (root / "README.md").write_text(
            "[gone](docs/GONE.md) [bad](docs/GUIDE.md#renamed)\n"
        )
        problems = relative_link_problems(root)
        assert len(problems) == 2, problems
        (root / "README.md").write_text("")
        # GitHub template pin: current owner + existing targets
        # pass; stale owner, missing blob target, duplicate form
        # ids, and a missing PR-template doc each fail.
        tpl = root / ".github/ISSUE_TEMPLATE"
        tpl.mkdir(parents=True)
        (root / "docs/GUIDE.md").write_text("")
        (tpl / "config.yml").write_text(
            "contact_links:\n  - name: Guide\n    url: https://"
            "github.com/crabbyfiles/crabbyfiles/blob/main/"
            "docs/GUIDE.md\n"
        )
        (tpl / "bug.yml").write_text(
            "name: Bug\ndescription: Broken\nbody:\n"
            "  - type: input\n    id: version\n"
            "  - type: textarea\n    id: what\n"
        )
        (root / ".github/pull_request_template.md").write_text(
            "Update docs/GUIDE.md\n"
        )
        assert github_template_problems(root) == []
        (tpl / "config.yml").write_text(
            "contact_links:\n  - name: Guide\n    url: https://"
            "github.com/oldowner/crabbyfiles/blob/main/"
            "docs/GONE.md\n"
        )
        (tpl / "bug.yml").write_text(
            "name: Bug\ndescription: Broken\nbody:\n"
            "  - type: input\n    id: version\n"
            "  - type: textarea\n    id: version\n"
        )
        (root / ".github/pull_request_template.md").write_text(
            "Update docs/GONE.md\n"
        )
        problems = github_template_problems(root)
        assert len(problems) == 3, problems
        # GitHub doc-URL pin: current owner, existing blob
        # target and workflow pass (personal profile links are
        # not repo URLs); stale owner, missing blob target,
        # and missing workflow each fail.
        (root / "SECURITY.md").write_text("")
        (root / "CONTRIBUTORS.md").write_text(
            "[Roshan](https://github.com/roshan1595)\n"
        )
        workflows = root / ".github/workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text("")
        (root / "README.md").write_text(
            "[![CI](https://github.com/crabbyfiles/crabbyfiles/"
            "actions/workflows/ci.yml/badge.svg)](https://"
            "github.com/crabbyfiles/crabbyfiles/actions/"
            "workflows/ci.yml) [guide](https://github.com/"
            "crabbyfiles/crabbyfiles/blob/main/docs/GUIDE.md)\n"
        )
        assert github_url_problems(root) == []
        (root / "README.md").write_text(
            "https://github.com/oldowner/crabbyfiles/releases "
            "https://github.com/crabbyfiles/crabbyfiles/blob/"
            "main/docs/GONE.md https://github.com/crabbyfiles/"
            "crabbyfiles/actions/workflows/gone.yml\n"
        )
        problems = github_url_problems(root)
        assert len(problems) == 3, problems
        # Version/snapshot pin: matching claims pass, stale fail.
        (root / "crates/app").mkdir(parents=True)
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\n')
        (root / "README.md").write_text("Pre-release **0.2.0** in development\n")
        (root / "CHANGELOG.md").write_text("(currently 0.2.0, pre-release)\n")
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- Version 0.2.0 consistent across all 51 crate manifests\n"
            "- gallery (1,979 PNGs on `main` at refresh)\n"
            "- catalog matches source (451 typed actions),"
            " suite catalog 40 rows\n"
        )
        assert version_problems(root, 451, 1979, 51, 40) == []
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- Version 0.2.0 consistent across all 51 crate manifests\n"
            "- gallery (1,970 PNGs on `main` at refresh)\n"
            "- catalog matches source (449 typed actions),"
            " suite catalog 40 rows\n"
        )
        problems = version_problems(root, 451, 1979, 51, 40)
        assert len(problems) == 2, problems
        # Changelog structure pin: ordered unique sections pass;
        # duplicate, out-of-order, bad-date, and missing-current
        # each fail.
        (root / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - unreleased\n\n"
            "## [0.1.3] - 2026-12-14\n\n## [Pre-0.1.0 notes]\n\n"
            "## [0.1.0] - 2026-12-13\n"
        )
        assert changelog_problems(root) == []
        (root / "CHANGELOG.md").write_text(
            "# Changelog\n\n## [0.1.0] - 2026-12-13\n\n"
            "## [0.1.3] - 2026-13-40\n\n## [0.1.3] - 2026-12-14\n"
        )
        problems = changelog_problems(root)
        # not-Unreleased-first, duplicate [0.1.3], bad date,
        # version+date out of order (0.1.0 before 0.1.3),
        # missing [0.2.0]
        assert len(problems) == 6, problems
        # License/security pin: full MIT + matching claims pass;
        # truncated license, relicensed crate, holder mismatch,
        # and a SECURITY.md without its reporting route fail.
        (root / "LICENSE").write_text(
            "MIT License\n\nCopyright (c) 2026 A Holder\n\n"
            "Permission is hereby granted, free of charge, to any\n"
            'person. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT\n'
            "WARRANTY. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT\n"
            "HOLDERS BE LIABLE.\n"
        )
        (root / "README.md").write_text(
            "![License: MIT](x)\nMIT — see [LICENSE](LICENSE). "
            "Copyright © 2026 A Holder.\n"
        )
        (root / "CONTRIBUTING.md").write_text(
            "CrabbyFiles is MIT-licensed (see `LICENSE`).\n"
        )
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nlicense = "MIT"\n'
        )
        (root / "docs/DEPENDENCY_AUDIT.md").write_text("")
        (root / "SECURITY.md").write_text(
            "Use private vulnerability reporting. **Scope:** parsers. "
            "See `docs/DEPENDENCY_AUDIT.md`. "
            "No telemetry is collected.\n"
        )
        assert license_security_problems(root) == []
        (root / "LICENSE").write_text(
            "MIT License\n\nCopyright (c) 2026 A Holder\n"
        )
        (root / "README.md").write_text(
            "![License: MIT](x)\nMIT — see [LICENSE](LICENSE). "
            "Copyright © 2026 Someone Else.\n"
        )
        (root / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nlicense = "Apache-2.0"\n'
        )
        (root / "SECURITY.md").write_text(
            "**Scope:** parsers. See `docs/GONE.md`.\n"
        )
        problems = license_security_problems(root)
        # 3 missing clauses, holder mismatch, relicensed crate,
        # missing reporting route, missing no-telemetry claim,
        # missing referenced doc
        assert len(problems) == 8, problems
        # Gallery index pin: refs == disk + TOC counts pass;
        # an unindexed shot, a dangling ref, a duplicate ref,
        # and a stale TOC count each fail.
        shots_dir = root / "screenshots/apps/demo"
        shots_dir.mkdir(parents=True)
        (shots_dir / "demo-light.png").write_bytes(_MINIMAL_PNG)
        (shots_dir / "demo-dark.png").write_bytes(_MINIMAL_PNG)
        gallery = (
            "- [apps/demo](#appsdemo) — 2 shots. Demo\n"
            '<img src="apps/demo/demo-light.png">\n'
            '<img src="apps/demo/demo-dark.png">\n'
        )
        assert gallery_index_problems(root, gallery) == []
        (shots_dir / "demo-glass.png").write_bytes(_MINIMAL_PNG)
        problems = gallery_index_problems(
            root, gallery + '<img src="apps/demo/demo-light.png">\n'
            '<img src="apps/demo/demo-gone.png">\n')
        # unindexed glass, duplicate light, dangling gone,
        # TOC 2 vs disk 3
        assert len(problems) == 4, problems
        # Secondary-count + stacked-header pin: matching
        # ARCHITECTURE/draft claims and every gallery header
        # pass; a stale second header, ARCHITECTURE count, and
        # draft re-measure count each fail.
        assert gallery_header_problems(
            "**3 screenshots.** a\n**3 screenshots.** b\n", 3) == []
        assert len(gallery_header_problems(
            "**3 screenshots.** a\n**2 screenshots.** b\n", 3)) == 1
        assert len(gallery_header_problems("no claim\n", 3)) == 1
        (root / "docs/releases").mkdir(parents=True, exist_ok=True)
        (root / "docs/ARCHITECTURE.md").write_text(
            "**51 crates**, **2,127 screenshots**,"
            " **691 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,127 PNGs on `main` at re-measure; catalog 691"
            " typed actions, suite 40 rows, 51 crates)\n")
        assert secondary_count_problems(
            root, 691, 2127, 51, 40) == []
        (root / "docs/ARCHITECTURE.md").write_text(
            "**50 crates**, **2,120 screenshots**,"
            " **690 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,120 PNGs on `main`; catalog 690 typed actions,"
            " suite 39 rows, 50 crates)\n")
        problems = secondary_count_problems(root, 691, 2127, 51, 40)
        assert len(problems) == 7, problems
        # Exactly-one screenshot sites: a stacked pair fails
        # even when one claim matches disk.
        assert _exactly_one("site", [2127], 2127, "screenshots") == []
        problems = _exactly_one(
            "site", [2127, 2100], 2127, "screenshots")
        assert len(problems) == 2, problems
        assert len(_exactly_one("site", [], 2127, "screenshots")) == 1
        (root / "docs/ARCHITECTURE.md").write_text(
            "**51 crates**, **2,127 screenshots**,"
            " **2,100 screenshots**, **691 typed actions**\n")
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "(2,127 PNGs on `main`; (2,100 PNGs on `main`;"
            " catalog 691 typed actions, suite 40 rows,"
            " 51 crates)\n")
        problems = secondary_count_problems(root, 691, 2127, 51, 40)
        assert len(problems) == 4, problems
        assert sum("exactly one" in p for p in problems) == 2
        (root / "README.md").write_text("Pre-release **0.2.0**\n")
        (root / "CHANGELOG.md").write_text("(currently 0.2.0, x)\n")
        (root / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- all 51 crate manifests\n"
            "- gallery (1,979 PNGs on `main`; (1,970 PNGs on `main`)\n"
            "- catalog (451 typed actions), suite catalog 40 rows\n")
        problems = version_problems(root, 451, 1979, 51, 40)
        assert len(problems) == 2, problems
        # Duplicate adjacent long lines: union artifact fails,
        # short/separator repeats pass.
        assert _duplicate_adjacent(
            "short\nshort\n|---|---|\n|---|---|\n", "x") == []
        problems = _duplicate_adjacent(
            "- a long duplicated claim line here\n"
            "- a long duplicated claim line here\n", "x")
        assert len(problems) == 1, problems
        # Gallery header paragraph: stacked current claims
        # fail; Previously/historical-marked recounts pass.
        assert gallery_first_paragraph_problems(
            "**100 screenshots.** current. Previously"
            " **90 screenshots.** old.\n", 100) == []
        assert gallery_first_paragraph_problems(
            "**100 screenshots.** current (historical"
            " **90 screenshots.**).\n", 100) == []
        problems = gallery_first_paragraph_problems(
            "**100 screenshots.** current. **90 screenshots.**"
            " stacked.\n", 100)
        assert len(problems) == 1, problems
        # Architecture/README/download pins on a synthetic
        # source tree: derived counts pass, drifted fail.
        (root / "Cargo.toml").write_text(
            '[workspace]\nmembers = [\n    "crates/foundation",\n'
            '    "crates/crabby-security",\n]\n')
        (root / "crates/foundation").mkdir(exist_ok=True)
        (root / "crates/foundation/Cargo.toml").write_text(
            '[package]\nname = "foundation"\n[dependencies]\n'
            'sha2 = { version = "=1" }\naes = { version = "=1" }\n')
        (root / "crates/crabby-security").mkdir(exist_ok=True)
        (root / "crates/crabby-security/Cargo.toml").write_text(
            '[package]\nname = "crabby-security"\n[dependencies]\n'
            'foundation = { path = "../foundation" }\n'
            'argon2 = { version = "=1" }\n')
        (root / "Cargo.lock").write_text("".join(
            f'[[package]]\nname = "ext{i}"\nversion = "1"\n'
            'source = "registry+x"\n' for i in range(4))
            + '[[package]]\nname = "foundation"\nversion = "1"\n')
        for slug in ("files", "paint", "notes"):
            app = root / "apps" / slug
            app.mkdir(parents=True, exist_ok=True)
            (app / "app.toml").write_text(f'slug = "{slug}"\n')
        shell_src = root / "crates/crabby-shell/src"
        shell_src.mkdir(parents=True, exist_ok=True)
        (shell_src / "settings_core.rs").write_text(
            "/// The 3 core pages (2 launch + 1 later pages).\n"
            "pub const CORE_PAGES: &[CorePage] = &[\n"
            '    page("a"),\n    page("b"),\n'
            '    sibling_page("c"),\n];\n'
            "assert_eq!(CORE_PAGES.len(), 3);\n")
        (root / "packaging/suite-apps.tsv").write_text(
            "id\tbinary\tdisplay\tgroup\n"
            "files\tf\tFiles\tcore\npaint\tp\tPaint\tapps\n"
            "notes\tn\tNotes\tapps\nstore\ts\tStore\ttools\n"
            "shell\tsh\tShell\tshell\n")
        (root / "docs/ARCHITECTURE.md").write_text(
            "registry (3 actions), Registry 3 actions,"
            " 2 standalone apps, **3 crates**"
            " (2 workspace crates); foundation (2 direct there,"
            " plus argon2 — 3 direct, 4 external crates);"
            " 2 direct crates in `foundation`;"
            " (direct + transitive, 4 total);"
            " 3 direct (4 with transitive)\n")
        assert architecture_claim_problems(root, 3, 3) == []
        (root / "docs/ARCHITECTURE.md").write_text(
            "registry (2 actions), Registry 2 actions,"
            " 3 standalone apps, 9 crates (9 workspace crates);"
            " foundation (9 direct there — 9 direct,"
            " 9 external crates)\n")
        problems = architecture_claim_problems(root, 3, 3)
        # 2 action forms, standalone, total+workspace crates,
        # foundation+workspace direct, external
        assert len(problems) == 8, problems
        # Registry honesty: divergent facade pin must be
        # stated unreconciled with both numbers in README
        # and ARCHITECTURE; stale facade claims and an ISO
        # boot-tested claim fail.
        honesty = root / "honesty"
        (honesty / "docs").mkdir(parents=True)
        agent_src = honesty / "crates/crabby-agent/src"
        agent_src.mkdir(parents=True)
        (agent_src / "apps.rs").write_text(
            "const CATALOG_PIN: usize = 9;\n")
        (honesty / "README.md").write_text(
            "count unreconciled: 9 facade descriptors vs "
            "3 in the bus\n")
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "facade pin 9 descriptors, bus asserts 3 typed "
            "actions, unreconciled\n")
        assert registry_honesty_problems(honesty, 3) == []
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "Registry 3 typed actions; ISO boot-tested\n")
        problems = registry_honesty_problems(honesty, 3)
        assert len(problems) == 2, problems
        (honesty / "README.md").write_text(
            "count unreconciled: 8 facade descriptors vs "
            "3 in the bus\n")
        problems = registry_honesty_problems(honesty, 3)
        assert len(problems) == 4, problems
        # Missing or contradictory pin in an existing apps.rs
        # fails closed instead of skipping the pin checks;
        # the underscore literal form still parses.
        (honesty / "README.md").write_text(
            "count unreconciled: 9 facade descriptors vs "
            "3 in the bus\n")
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "facade pin 9 descriptors, bus asserts 3 typed "
            "actions, unreconciled\n")
        (agent_src / "apps.rs").write_text("// pin removed\n")
        problems = registry_honesty_problems(honesty, 3)
        assert len(problems) == 1, problems
        (agent_src / "apps.rs").write_text(
            "const CATALOG_PIN: usize = 9;\n"
            "const CATALOG_PIN: usize = 8;\n")
        problems = registry_honesty_problems(honesty, 3)
        assert len(problems) == 1, problems
        (agent_src / "apps.rs").write_text(
            "const CATALOG_PIN: usize = 0_9;\n")
        assert registry_honesty_problems(honesty, 3) == []
        # Latest-release claim: the current claim passes
        # (even line-wrapped); stale version plus
        # in-development wording, a missing claim, a claim
        # missing the unsigned/date/arch pieces, and a
        # stacked contradictory second claim each fail
        # closed instead of passing silently.
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "latest published\nrelease is the v0.2.0 "
            "unsigned pre-release published\n2026-12-19 "
            "(macOS arm64 + x86_64; unsigned/unnotarized)\n")
        assert latest_release_problems(honesty) == []
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "latest published\nrelease is still v0.1.3, "
            "v0.2.0 in development\n")
        problems = latest_release_problems(honesty)
        # One offending segment, one problem: judgement is
        # per segment now, not per wording category.
        assert len(problems) == 1, problems
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "no release claim here\n")
        problems = latest_release_problems(honesty)
        assert len(problems) == 1, problems
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "latest published release is v0.2.0\n")
        problems = latest_release_problems(honesty)
        assert len(problems) == 1, problems
        (honesty / "docs/ARCHITECTURE.md").write_text(
            "latest published release is the v0.2.0 "
            "unsigned pre-release published 2026-12-19 "
            "(macOS arm64 + x86_64). Latest published "
            "release is still v0.1.3.\n")
        problems = latest_release_problems(honesty)
        assert len(problems) == 1, problems
        # In-development wording variants stacked after a
        # correct claim, and negated claims/pieces carrying
        # every required substring, each fail closed.
        correct_claim = (
            "latest published release is the v0.2.0 unsigned "
            "pre-release published 2026-12-19 (macOS arm64 + "
            "x86_64; unsigned/unnotarized)")
        for mutation in (
                correct_claim + ". v0.2.0 in Development.\n",
                correct_claim + ". v0.2.0 in-development.\n",
                correct_claim + ". v0.2.0 is in development.\n",
                correct_claim
                + ". v0.2.0 is still in development.\n",
                # Joiner-generative probes: any verb/adverb/
                # preposition or bare punctuation between
                # v0.2.0 and "development" is the same claim.
                correct_claim
                + ". v0.2.0 remains in development.\n",
                correct_claim
                + ". v0.2.0 is currently in development.\n",
                correct_claim
                + ". v0.2.0 is now in development.\n",
                correct_claim + ". v0.2.0 under development.\n",
                correct_claim
                + ". v0.2.0 in active development.\n",
                correct_claim + ". v0.2.0 — in development.\n",
                correct_claim + ". v0.2.0: in development.\n",
                correct_claim + ". v0.2.0 (in development).\n",
                "latest published release is not the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64 + x86_64)\n",
                "latest published release is the v0.2.0 not "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64 + x86_64)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release not published "
                "2026-12-19 (macOS arm64 + x86_64)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS not arm64 + x86_64)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64, no x86_64)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64 without x86_64)\n",
                # Negation neighbours: "no longer" before the
                # version, and negating/excluding tails after
                # ";" (the claim is judged through the end
                # of its sentence, not stopped at ";").
                "latest published release is no longer the "
                "v0.2.0 unsigned pre-release published "
                "2026-12-19 (macOS arm64 + x86_64)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64 + x86_64; not unsigned)\n",
                "latest published release is the v0.2.0 "
                "unsigned pre-release published 2026-12-19 "
                "(macOS arm64 + x86_64; x86_64 excluded)\n",
                # Category neighbours: filler-shielded and
                # reversed develop wording, any negation
                # token in the clause however paired or
                # distant, following-sentence negation,
                # rendered-text forms, synonym stacked
                # claims, pieces not asserted of v0.2.0.
                correct_claim + ". v0.2.0 is at this point "
                "in time still very much in development.\n",
                correct_claim + ". v0.2.0 remains, e.g., "
                "in development.\n",
                correct_claim + ". In development: "
                "v0.2.0.\n",
                correct_claim + ". Still developing "
                "v0.2.0.\n",
                correct_claim + ". v0.2.0 is being "
                "developed.\n",
                correct_claim + ". v0.2.0 is unreleased.\n",
                correct_claim + ". v0.2.0 not yet "
                "released.\n",
                "latest published release is anything but "
                "the v0.2.0 unsigned pre-release published "
                "2026-12-19 (macOS arm64 + x86_64)\n",
                "latest published release cannot be the "
                "v0.2.0 unsigned pre-release published "
                "2026-12-19 (macOS arm64 + x86_64)\n",
                correct_claim[:-1]
                + "; not in any way unsigned)\n",
                correct_claim[:-1]
                + "; without any x86_64)\n",
                correct_claim[:-1]
                + "; x86_64 unavailable)\n",
                correct_claim[:-1]
                + "; arm64 only shipped)\n",
                correct_claim[:-1]
                + "; actually signed and notarized)\n",
                correct_claim[:-1]
                + "; superseded by v0.1.3)\n",
                correct_claim + ". It is not unsigned.\n",
                correct_claim
                + ". The x86_64 build was excluded.\n",
                correct_claim + ". v0.2.0 in "
                "devel-opment.\n",
                correct_claim + ". v0.2.0 in "
                "develop&#109;ent.\n",
                correct_claim + ". v0.2.0_in_development.\n",
                correct_claim
                + ". **Latest** published release is "
                "v0.1.3.\n",
                correct_claim
                + ". Latest-published release is v0.1.3.\n",
                correct_claim
                + ". Latest&nbsp;published release is "
                "v0.1.3.\n",
                correct_claim
                + ". Latest release is v0.1.3.\n",
                correct_claim
                + ". The newest published release is "
                "v0.1.3.\n",
                correct_claim
                + ". Current published release is "
                "v0.1.3.\n",
                "latest published release is the v0.2.0 "
                "build; the unsigned pre-release published "
                "2026-12-19 was a different product "
                "(macOS arm64 + x86_64 planned).\n",
                "```\n" + correct_claim + "\n```\n"
                "Latest release is v0.1.3.\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(mutation)
            problems = latest_release_problems(honesty)
            # Segment granularity: a mutation spanning two
            # offending segments reports both.
            assert problems, (mutation, problems)
        # Structural-inversion neighbours (review round 5):
        # same-class shapes the finite vocabularies leaked.
        # None of these words is added to any list; each
        # segment simply is not a pinned segment, or the
        # claim is parked where a reader does not see it
        # as the doc's assertion.
        for mutation in (
                # Develop synonyms / segment-split shields.
                correct_claim + ". v0.2.0 is unpublished.\n",
                correct_claim + ". v0.2.0 is forthcoming.\n",
                correct_claim
                + ". v0.2.0 is a work in progress.\n",
                correct_claim + ". v0.2.0 is in dev.\n",
                correct_claim + ". v0.2.0 is unfinished.\n",
                correct_claim + ". v0.2.0 has yet to ship.\n",
                correct_claim + ". v0.2.0. In development.\n",
                correct_claim
                + "\n\n## v0.2.0\n\nIn development.\n",
                correct_claim + ". v0.2.0 remains, cf. the "
                "roadmap, in development.\n",
                # Negation before the trigger, except-tails,
                # and following-sentence negation.
                "It is false that " + correct_claim + ".\n",
                "Not true: " + correct_claim + ".\n",
                "The claim that " + correct_claim
                + " is false.\n",
                "latest published release is anything except "
                "the v0.2.0 unsigned pre-release published "
                "2026-12-19 (macOS arm64 + x86_64)\n",
                correct_claim[:-1] + "; x86_64-free)\n",
                correct_claim[:-1] + "; lacks x86_64)\n",
                correct_claim[:-1] + "; minus x86_64)\n",
                correct_claim[:-1] + "; except x86_64)\n",
                correct_claim[:-1] + "; solely arm64)\n",
                correct_claim[:-1]
                + "; actually notarised)\n",
                correct_claim[:-1] + "; revoked)\n",
                correct_claim[:-1]
                + " and has since been replaced by an "
                "older build)\n",
                correct_claim + ". It was yanked.\n",
                correct_claim
                + ". Correction: the download is v0.1.3.\n",
                # Rendered forms: inline HTML, stacked
                # combining marks / variation selectors,
                # a confusable outside the old map.
                correct_claim
                + ". v0.2.0 in devel<b>op</b>ment.\n",
                correct_claim
                + ". Lat<b>est</b> published release is "
                "v0.1.3.\n",
                correct_claim + ". v0.2.0 in de\u0301ve\u0301"
                "lopment.\n",
                correct_claim + ". v0.2.0 in de\ufe0fve\ufe0f"
                "lopment.\n",
                correct_claim + ". v0.2.0 in devel\u0585"
                "pment.\n",
                # Stacked-claim synonyms and filler shields.
                correct_claim + ". Latest version is "
                "v0.1.3.\n",
                correct_claim + ". Current version is "
                "v0.1.3.\n",
                correct_claim + ". The present release is "
                "v0.1.3.\n",
                correct_claim + ". The recent release is "
                "v0.1.3.\n",
                correct_claim + ". The stable release is "
                "v0.1.3.\n",
                correct_claim + ". Latest published build "
                "is v0.1.3.\n",
                correct_claim + ". v0.1.3 is the latest.\n",
                correct_claim + ". Latest: v0.1.3.\n",
                correct_claim + ". Latest, as of today, "
                "published release is v0.1.3.\n",
                correct_claim + ". Release, latest "
                "published, is v0.1.3.\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                mutation)
            problems = latest_release_problems(honesty)
            assert problems, mutation
        # A correct claim parked in a non-visible context
        # is not the doc's claim, however exact its text.
        for parked in (
                "~~~\n" + correct_claim + "\n~~~\n",
                "```\n" + correct_claim + "\n",
                "    " + correct_claim + "\n",
                "<pre>" + correct_claim + "</pre>\n",
                "<span hidden>" + correct_claim
                + "</span>\n",
                "[notes](https://example.invalid \""
                + correct_claim + "\")\n",
                "> " + correct_claim + "\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        # Positional neighbours (review round 6): the
        # tail judgement does not stop at a block
        # boundary, negation framing before the claim is
        # judged, and a bare version-like token triggers
        # judgement whatever noun carries it. The bare-
        # version cases sit in an earlier section under
        # a pinned heading, so the trigger -- not the
        # position -- is what fails them.
        for mutation in (
                correct_claim + ".\n\nIt was yanked.\n",
                correct_claim + ".\n\n- It was yanked.\n",
                correct_claim + ".\n\n## It was yanked\n",
                correct_claim
                + ".\n\nIt is signed and notarized.\n",
                correct_claim + ".\n\nApple Silicon only; "
                "Intel Macs are not supported.\n",
                correct_claim + ".\n\nIt is forthcoming "
                "and not yet available.\n",
                "The following statement is false.\n\n"
                + correct_claim + ".\n",
                "The following statement is false. "
                + correct_claim + ".\n",
                "## Do not believe this\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nLatest download is 0.1.3.\n\n"
                "## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nCurrent package is 0.1.3.\n\n"
                "## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nNewest installer is 0.1.3.\n\n"
                "## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nLatest offering is 0.1.3.\n\n"
                "## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nThe current distribution is "
                "0.1.3.\n\n## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nLatest binary is 0.1.3.\n\n"
                "## Current status (honest)\n\n"
                + correct_claim + ".\n",
                "## Budgets\n\nLatest download is "
                "v0-1-3.\n\n## Current status (honest)\n\n"
                + correct_claim + ".\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                mutation)
            problems = latest_release_problems(honesty)
            assert problems, mutation
        # Parked/retracted neighbours: an unclosed
        # comment, reference/collapsed/shortcut image
        # alt, a nested hidden element, invisible-by-
        # style spans, and struck-through claims are not
        # the doc's assertion.
        for parked in (
                "<!-- " + correct_claim + "\n",
                "![" + correct_claim + "][img]\n\n"
                "[img]: x.png\n",
                "![" + correct_claim + "][]\n",
                "![" + correct_claim + "]\n",
                "<div hidden><div>note</div>"
                + correct_claim + "</div>\n",
                '<span style="color:transparent">'
                + correct_claim + "</span>\n",
                '<span style="font-size:0">'
                + correct_claim + "</span>\n",
                '<span style="opacity:0">'
                + correct_claim + "</span>\n",
                "~~" + correct_claim + "~~\n",
                "<del>" + correct_claim + "</del>\n",
                "<s>" + correct_claim + "</s>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        # Visible-but-non-asserting contexts (review
        # round 7): footnote definitions, blockquotes,
        # fenced/indented/inline code, pre/code elements,
        # and image alt text cannot satisfy the claim, but
        # a contradiction a reader sees there after the
        # claim is judged like any other tail segment.
        for tail in (
                "\n\n[^1]: It was yanked.\n",
                "[^1]\n\n[^1]: It was yanked.\n",
                "\n\n> It was yanked.\n",
                "\n\n```\nIt was yanked.\n```\n",
                "\n\n~~~\nIt was yanked.\n~~~\n",
                "\n\n    It was yanked.\n",
                "\n\n`It was yanked.`\n",
                " `It was yanked.`\n",
                "\n\n![It was yanked](x.png)\n",
                "\n\n![It was yanked][img]\n\n[img]: x.png\n",
                '\n\n<img src="x.png" alt="It was yanked">\n',
                "\n\n<pre>It was yanked.</pre>\n",
                "\n\n<code>It was yanked.</code>\n",
                # Literal code content is not re-scanned:
                # ~~ inside pre is visible text, not a
                # retraction of it.
                "\n\n<pre>~~It was yanked.~~</pre>\n",
                "\n\n[^1]: Note.\n\n    It was yanked.\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + "." + tail)
            problems = latest_release_problems(honesty)
            assert problems, tail
        for parked in (
                "[^1]: " + correct_claim + "\n",
                "> " + correct_claim + "\n",
                "```\n" + correct_claim + "\n```\n",
                "    " + correct_claim + "\n",
                "`" + correct_claim + "`\n",
                "![" + correct_claim + "](x.png)\n",
                "<pre>" + correct_claim + "</pre>\n",
                "<code>" + correct_claim + "</code>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        # Truly invisible contradictions still pass: HTML
        # comments, strikethrough/del, hidden elements,
        # and the non-rendered content of a closed
        # dialog/details and noscript.
        for tail in (
                "\n\n<!-- It was yanked. -->\n",
                "\n\n~~It was yanked.~~\n",
                "\n\n<del>It was yanked.</del>\n",
                "\n\n<span hidden>It was yanked.</span>\n",
                "\n\n<dialog>It was yanked.</dialog>\n",
                "\n\n<details><summary>Live detail</summary>"
                "It was yanked.</details>\n",
                "\n\n<noscript>It was yanked.</noscript>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + "." + tail)
            assert latest_release_problems(honesty) == [], tail
        # Element-state judgement: a closed dialog, a
        # closed details (summary only renders), and
        # noscript cannot park the claim; the summary of
        # a closed details is visible text, judged as a
        # contradiction and able to carry the claim; an
        # open dialog/details claim counts.
        for parked in (
                "<dialog>" + correct_claim + "</dialog>\n",
                "<details><summary>Notes</summary>"
                + correct_claim + "</details>\n",
                "<noscript>" + correct_claim
                + "</noscript>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        (honesty / "docs/ARCHITECTURE.md").write_text(
            correct_claim
            + ".\n\n<details><summary>It was yanked"
            "</summary>hidden</details>\n")
        assert latest_release_problems(honesty)
        for visible in (
                correct_claim + ".\n",
                "<details><summary>" + correct_claim
                + "</summary>hidden</details>\n",
                "<dialog open>" + correct_claim
                + "</dialog>\n",
                "<details open><summary>Current status "
                "(honest)</summary>" + correct_claim
                + ".</details>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                visible)
            assert latest_release_problems(honesty) == [], \
                visible
        # Invisible-by-style judged by rendering category
        # over effective declarations, not by spelling:
        # alpha channels in any color function/hex
        # length, degenerate transforms, filter opacity,
        # zero-area clipping, zero box with clipped
        # overflow, far off-screen displacement, zero
        # scale/zoom/font-size, and text color identical
        # to the background in the same style.
        for style in (
                "color:hsla(0,0%,0%,0)",
                "color:#0000",
                "color:#00000000",
                "color:rgb(0 0 0 / 0%)",
                "color:hsl(0 0% 0% / 0)",
                "color:lab(0% 0 0 / 0)",
                "transform:scale(0)",
                "transform:scale(1,0)",
                "transform:scaleX(0)",
                "transform:matrix(0,0,0,0,0,0)",
                "transform:rotateX(90deg)",
                "transform:rotateY(0.25turn)",
                "transform:translateX(-9999px)",
                "filter:opacity(0)",
                "filter:blur(2px) opacity(0%)",
                "clip-path:inset(100%)",
                "clip-path:inset(50% 0 50% 0)",
                "clip-path:circle(0)",
                "clip-path:polygon(0 0, 0 0, 0 0)",
                "width:0;height:0;overflow:hidden",
                "height:0;overflow-y:hidden",
                "max-width:0;overflow-x:clip",
                "position:absolute;left:-9999px",
                "position:fixed;top:-999em",
                "text-indent:-9999px",
                "margin-left:-9999px",
                "scale:0",
                "scale:1 0",
                "zoom:0",
                "opacity:calc(0)",
                "opacity:0!important;opacity:1",
                "font-size:0px",
                "font:0/0 sans-serif",
                "color:#fff;background-color:#fff",
                "color:white;background:white",
                "-webkit-transform:scale(0)",
                "clip:rect(0,0,0,0);position:absolute",
                "inset:-9999px;position:absolute",
                "translate:-9999px 0",
                "fill:transparent",
                "color:/*x*/transparent"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        # Benign visible styles still carry the claim,
        # including cascade neighbours: a later or
        # !important visible declaration wins, a zero box
        # without clipped overflow spills visibly, and an
        # offset without positioning does not move text.
        for style in (
                "color:#000",
                "color:hsla(0,0%,0%,1)",
                "color:#000f",
                "opacity:1",
                "opacity:0;opacity:1",
                "opacity:1!important;opacity:0",
                "opacity:0;opacity:1!important",
                "transform:scale(1)",
                "transform:rotateX(0deg)",
                "width:0;overflow:visible",
                "height:0",
                "position:absolute;left:0",
                "left:-9999px",
                "clip-path:inset(10%)",
                "font-size:12px",
                "color:#000;background-color:#fff",
                "display:block",
                "text-indent:0",
                "filter:opacity(1)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        # Category neighbours (review round 8): judged
        # values computed by CSS math functions are judged
        # by magnitude, attribute values are judged
        # entity-decoded as the browser reads them,
        # not-rendered element states (unshown popover,
        # fallback content) park like a closed dialog,
        # logical properties fold to physical, and clip
        # geometry compares zero unit-insensitively.
        for style in (
                "opacity:min(0,1)",
                "opacity:min(-1,1)",
                "opacity:max(0,0)",
                "opacity:clamp(0,0,1)",
                "opacity:min(0%,100%)",
                "opacity:clamp(0,1,0)",
                "opacity:calc(min(0,1))",
                "font-size:min(0px,12px)",
                "width:min(0px,10px);overflow:hidden",
                "transform:scale(min(0,1))",
                "color:rgb(0 0 0 / min(0,1))",
                "color:color-mix(in srgb, red 0%, "
                "transparent)",
                "color:color-mix(in srgb, transparent, "
                "transparent)",
                "position:absolute;"
                "inset-inline-start:-9999px",
                "position:absolute;"
                "inset-block-start:-9999px",
                "position:absolute;inset-inline:-9999px",
                "margin-inline-start:-9999px",
                "margin-block-start:-9999px",
                "clip-path:rect(0 0 10px 0)",
                "clip-path:rect(0px 10px 0 0px)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                "opacity:min(1,1)",
                "opacity:0.5",
                "opacity:max(0,1)",
                "font-size:min(12px,14px)",
                "color:color-mix(in srgb, red 100%, "
                "transparent)",
                "transform:scale(min(1,2))",
                "transform:scale(-1)",
                "position:absolute;inset-inline-start:0",
                "margin-inline-start:0",
                "clip-path:rect(0 10px 10px 0)",
                "clip:rect(0,1in,10px,50px)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        for parked in (
                '<span style="opacity&#58;0">'
                + correct_claim + "</span>\n",
                '<span style="display&colon;none">'
                + correct_claim + "</span>\n",
                '<span style="opacity:&#48;">'
                + correct_claim + "</span>\n",
                '<span aria-hidden="tr&#117;e">'
                + correct_claim + "</span>\n",
                "<div popover>" + correct_claim
                + "</div>\n",
                "<canvas>" + correct_claim + "</canvas>\n",
                "<iframe>" + correct_claim + "</iframe>\n",
                "<video>" + correct_claim + "</video>\n",
                "<object>" + correct_claim + "</object>\n",
                "<datalist>" + correct_claim
                + "</datalist>\n",
                "<svg><desc>" + correct_claim
                + "</desc></svg>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        for visible in (
                '<span style="opacity&#58;1">'
                + correct_claim + "</span>\n",
                '<span aria-hidden="fals&#101;">'
                + correct_claim + "</span>\n",
                "<svg><text>" + correct_claim
                + "</text></svg>\n",
                "<canvas>fallback</canvas>\n\n"
                + correct_claim + ".\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                visible)
            assert latest_release_problems(honesty) == [], \
                visible
        # Category neighbours (review round 9): CSS
        # escapes and !important whitespace are decoded/
        # parsed as CSS does, logical folding follows the
        # same style's direction, color judgement is by
        # computed color (light-dark branches, named/hex/
        # rgb/hsl/color-mix equality across background
        # spellings), clip geometry covers either ellipse
        # radius and collinear polygons and fails closed
        # on unjudged clip functions, rendered form-
        # control/attribute text is judged like alt, and
        # mixed-type math is an invalid declaration that
        # never hides (length-percentage mixes stay
        # valid). Each category carries benign controls.
        for style in (
                r"display:n\6fne",
                r"opacit\79:0",
                r"opacity:\30",
                r"visibility:\68idden",
                "opacity:0 ! important;opacity:1",
                "opacity:0 !/**/important;opacity:1",
                "direction:rtl;margin-inline-end:-9999px",
                "margin-inline-end:-9999px;direction:rtl",
                "direction:rtl;margin-inline:0 -9999px",
                "direction:rtl;position:absolute;"
                "inset-inline-start:-9999px",
                "color:light-dark(transparent,transparent)",
                "color:light-dark(#0000,#00000000)",
                "color:red;background:#ff0000",
                "color:#f00;background-color:rgb(255,0,0)",
                "color:hsl(0,100%,50%);background:red",
                "color:rgb(255 0 0);background-color:"
                "hsl(0 100% 50%)",
                "color:color-mix(in srgb, red 50%, "
                "blue 50%);background-color:rgb(128,0,128)",
                "color:rebeccapurple;background:#663399",
                "color:light-dark(red,blue);"
                "background:light-dark(#f00,#00f)",
                "clip-path:ellipse(50% 0)",
                "clip-path:ellipse(0 50%)",
                "clip-path:polygon(0 0, 10px 10px, "
                "20px 20px)",
                "clip-path:polygon(0% 0%, 50% 50%, "
                "100% 100%)",
                "clip-path:polygon(evenodd, 0 0, 5px 0, "
                "10px 0)",
                "clip-path:path('M0 0 L10 10 L20 0 Z')",
                "clip-path:url(#clip)",
                "font-size:min(0%,12px)",
                "width:min(0%,10px);overflow:hidden",
                "opacity:min(0%,100%)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                r"display:\62 lock",
                r"opacity:\31",
                r"color:\72 ed;background:blue",
                "opacity:1 ! important;opacity:0",
                "opacity:0;opacity:1 ! important",
                "direction:rtl;margin-inline-start:-9999px",
                "direction:ltr;margin-inline-end:-9999px",
                "direction:rtl;margin-inline-start:0",
                "color:light-dark(red,blue);"
                "background:white",
                "color:light-dark(transparent,red)",
                "color:red;background:blue",
                "color:#f00;background-color:#00f",
                "color:hsl(0,100%,50%);background:blue",
                "color:color-mix(in srgb, red 50%, "
                "blue 50%);background:green",
                "clip-path:ellipse(50% 50%)",
                "clip-path:polygon(0 0, 10px 0, 0 10px)",
                "clip-path:polygon(0 0, 10px 10px, "
                "10px 0, 0 10px)",
                "opacity:min(0px,1)",
                "opacity:min(0%,1)",
                "font-size:min(0,12px)",
                "font-size:min(0,0)",
                "width:min(0,10px);overflow:hidden",
                "transform:scale(min(0px,1))",
                "color:rgb(0 0 0 / min(0px,1))",
                "opacity:min(0,1px)",
                "font-size:calc(0)",
                "opacity:sqrt(0px)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        # Rendered form-control/attribute carriers: a
        # contradiction there after the claim is judged
        # like alt text, and the claim parked there does
        # not satisfy the guard.
        for tail in (
                "<select><option selected>It was yanked."
                "</option></select>",
                "<select><option>It was yanked.</option>"
                "</select>",
                "<select multiple><option>Live detail"
                "</option><option>It was yanked.</option>"
                "</select>",
                "<select><optgroup label='It was yanked'>"
                "<option selected>Live detail</option>"
                "</optgroup></select>",
                "<select><option selected>Live detail"
                "</option><option label='It was yanked'>"
                "x</option></select>",
                "<input value='It was yanked.'>",
                "<input placeholder='It was yanked.'>",
                "<iframe srcdoc='It was yanked.'></iframe>",
                "<iframe srcdoc='<p>It was yanked.</p>'>"
                "</iframe>"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + ". " + tail + "\n")
            problems = latest_release_problems(honesty)
            assert problems, tail
        for parked in (
                "<select><option selected>"
                + correct_claim + "</option></select>\n",
                "<select><optgroup label='"
                + correct_claim
                + "'><option>x</option></optgroup>"
                "</select>\n",
                "<input value='" + correct_claim + "'>\n",
                "<input placeholder='" + correct_claim
                + "'>\n",
                "<iframe srcdoc='" + correct_claim
                + "'></iframe>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        # Benign carriers: an unshown option's text, a
        # placeholder behind a value, a hidden input's
        # value, iframe fallback behind srcdoc, and a
        # carrier inside a hidden ancestor are not
        # rendered contradictions.
        for tail in (
                "<select><option selected>Live detail"
                "</option><option>It was yanked.</option>"
                "</select>",
                "<input value='Live detail' "
                "placeholder='It was yanked.'>",
                "<input type='hidden' "
                "value='It was yanked.'>",
                "<iframe srcdoc='Live detail'>"
                "It was yanked.</iframe>",
                "<span hidden><select><option selected>"
                "It was yanked.</option></select></span>",
                "<select style='opacity:0'>"
                "<option selected>It was yanked.</option>"
                "</select>"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + ". " + tail + "\n")
            assert latest_release_problems(honesty) == [], \
                tail
        # The dir attribute sets the same direction a
        # direction declaration does for logical folding.
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span dir="rtl" '
            'style="margin-inline-start:-9999px">'
            + correct_claim + "</span>\n")
        assert latest_release_problems(honesty) == []
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span dir="rtl" '
            'style="margin-inline-end:-9999px">'
            + correct_claim + "</span>\n")
        assert latest_release_problems(honesty)
        # Cascade validity, inheritance, malformed
        # quoting, and computed-color equality (review
        # round 10): an invalid later declaration is
        # dropped as a browser drops it and never
        # restores visibility, a child overriding an
        # inherited judged property renders (display/
        # opacity ancestors stay absolute), an inherited
        # direction folds logical properties, an
        # unterminated quoted attribute swallowing the
        # claim fails closed, and text/background color
        # equality is judged generically -- currentColor,
        # identical normalized spellings in any space,
        # cross-space equivalents, an all-matching
        # gradient, and uncomputable present pairs
        # failing closed. Each category carries benign
        # controls in the other direction.
        for style in (
                "opacity:0;opacity:banana",
                "display:none;display:banana",
                "opacity:0;opacity:",
                "visibility:hidden;visibility:banana",
                "color:transparent;color:banana",
                "font-size:0;font-size:banana",
                "clip-path:ellipse(0 0);clip-path:banana",
                "transform:scale(0);transform:banana",
                "color:red;background-color:red;"
                "background-color:banana",
                "opacity:0 !important;"
                "opacity:banana !important",
                "opacity:0;opacity:0px",
                "margin-left:-9999px;margin:banana",
                "color:red;background-color:red;"
                "background:banana",
                "color:red;background-image:"
                "linear-gradient(red,red);"
                "background-image:banana",
                "width:0;overflow:hidden;width:banana",
                "filter:opacity(0);filter:banana"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                "opacity:0;opacity:initial",
                "opacity:0;opacity:inherit",
                "opacity:0;opacity:unset",
                "opacity:0;opacity:var(--x)",
                "display:none;display:block",
                "color:transparent;color:red",
                "font-size:0;font-size:12px",
                "visibility:hidden;visibility:visible"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        # A contradiction a child override renders is
        # judged; the same contradiction with no
        # override, or under a display/opacity ancestor,
        # is not rendered and passes.
        for tail in (
                '<div style="visibility:hidden">'
                '<span style="visibility:visible">'
                "It was yanked.</span></div>",
                '<div style="color:transparent">'
                '<span style="color:red">'
                "It was yanked.</span></div>",
                '<div style="font-size:0">'
                '<span style="font-size:12px">'
                "It was yanked.</span></div>",
                '<div style="-webkit-text-fill-color:'
                'transparent"><span style='
                '"-webkit-text-fill-color:red">'
                "It was yanked.</span></div>",
                '<div dir="rtl"><span style='
                '"margin-inline-start:-9999px">'
                "It was yanked.</span></div>",
                '<div style="direction:rtl"><span style='
                '"margin-inline-start:-9999px">'
                "It was yanked.</span></div>"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + ". " + tail + "\n")
            problems = latest_release_problems(honesty)
            assert problems, tail
        for tail in (
                '<div style="visibility:hidden">'
                "It was yanked.</div>",
                '<div style="color:transparent">'
                "It was yanked.</div>",
                '<div style="display:none">'
                '<span style="visibility:visible">'
                "It was yanked.</span></div>",
                '<div style="opacity:0">'
                '<span style="opacity:1">'
                "It was yanked.</span></div>",
                '<div dir="rtl"><span style='
                '"margin-inline-end:-9999px">'
                "It was yanked.</span></div>"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + ". " + tail + "\n")
            assert latest_release_problems(honesty) == [], \
                tail
        # The claim itself under an inherited direction
        # or an un-overridden inherited hiding property
        # is parked; a child override carries it.
        for parked in (
                '<div dir="rtl"><span style='
                '"margin-inline-end:-9999px">'
                + correct_claim + "</span></div>\n",
                '<div style="direction:rtl"><span style='
                '"margin-inline-end:-9999px">'
                + correct_claim + "</span></div>\n",
                '<div style="visibility:hidden">'
                + correct_claim + "</div>\n",
                '<div style="color:transparent"><span>'
                + correct_claim + "</span></div>\n",
                '<div style="background-color:red">'
                '<span style="color:red">'
                + correct_claim + "</span></div>\n",
                '<div style="color:red">'
                '<span style="background-color:red">'
                + correct_claim + "</span></div>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<div style="visibility:hidden">'
            '<span style="visibility:visible">'
            + correct_claim + "</span></div>\n")
        assert latest_release_problems(honesty) == []
        # An unterminated quoted attribute value
        # swallows the claim as rendered and fails
        # closed, in either quote; a quote closing later
        # still swallows what it spans, and a > inside a
        # quoted value does not close the tag.
        for parked in (
                "<span style='opacity:0>"
                + correct_claim + "</span>\n",
                '<span style="opacity:0>'
                + correct_claim + "</span>\n",
                '<span title="a>b" style="opacity:0">'
                + correct_claim + "</span>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        (honesty / "docs/ARCHITECTURE.md").write_text(
            correct_claim
            + ". <span style='opacity:0>hidden</span> ' >"
            "It was yanked.\n")
        assert latest_release_problems(honesty)
        # Computed-color equality beyond computed
        # spellings: currentColor, identical normalized
        # spellings, cross-space equivalents, a gradient
        # whose stops all match, and an uncomputable
        # present pair failing closed.
        for style in (
                "color:red;background-color:currentColor",
                "color:currentColor;"
                "background-color:currentColor",
                "color:lab(50% 10 10);"
                "background:lab(50% 10 10)",
                "color:oklch(50% 0.1 10);"
                "background:oklch(50% 0.1 10)",
                "color:color(srgb 0.5 0.1 0.1);"
                "background:color(srgb 0.5 0.1 0.1)",
                "color:canvas;background:canvas",
                "color:color(srgb 1 0 0);background:red",
                "color:lab(53.24% 80.09 67.20);"
                "background:red",
                "color:oklch(62.8% 0.2577 29.23);"
                "background:red",
                "color:rgb(from red r g b);"
                "background:red",
                "color:red;background:"
                "linear-gradient(red,red)",
                "color:#f00;background-image:"
                "linear-gradient(#f00,#f00)",
                "color:red;background-image:"
                "linear-gradient(to right, red 0%, "
                "#ff0000 100%)",
                "color:device-cmyk(0 1 1 0);"
                "background:red"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                "color:red;background:blue",
                "color:lab(50% 10 10);"
                "background:lab(60% 10 10)",
                "color:red;background:"
                "linear-gradient(red,blue)",
                "color:blue;background:"
                "linear-gradient(red,red)",
                "color:canvastext;background:canvas",
                "color:linktext;background:canvas",
                "color:red;background:url(x.png)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        # Grammar shape, relative font-size, and color
        # composition (review round 11): a declaration
        # malformed in shape -- function arity, missing
        # required percentages, unknown units, keyword
        # count -- is dropped as a browser drops it and
        # never restores visibility; a relative font-size
        # resolves against the inherited size, so 2em of
        # an inherited zero is zero while an absolute
        # override restores; and background layers compose
        # by alpha (a transparent gradient over a matching
        # background color or lower layer is that color),
        # with light-dark() judged by scheme -- a declared
        # color-scheme selects its branch, undeclared
        # either branch matching fails closed. Each
        # category carries benign controls.
        for style in (
                "color:transparent;color:rgb(1,2)",
                "color:transparent;color:rgb(255,0,0,0,0)",
                "color:transparent;color:hsl(0,100,50)",
                "color:transparent;color:hsl(0 100 50%)",
                "color:transparent;color:rgb(255,0 0)",
                "color:transparent;color:hwb(0,0%,0%)",
                "color:transparent;color:lab(50% 10)",
                "color:transparent;color:color(banana 1 0 0)",
                "color:transparent;color:color-mix("
                "in srgb, red, blue, green)",
                "color:transparent;color:color-mix("
                "in srgb, red 50, blue)",
                "color:transparent;color:rgb(255px,0,0)",
                "color:transparent;color:light-dark(red)",
                "transform:scale(0);transform:scale(1,2,3)",
                "transform:scale(0);"
                "transform:translate(0,0,0,0)",
                "transform:scale(0);transform:scale(1 1)",
                "transform:scale(0);transform:rotate(0)",
                "clip-path:circle(0);"
                "clip-path:circle(1px 2px 3px)",
                "clip-path:circle(0);clip-path:ellipse(10px)",
                "clip-path:circle(0);"
                "clip-path:polygon(0 0, 10px 10px)",
                "font-size:0;font-size:12quux",
                "font-size:0;font-size:calc(12quux + 1px)",
                "display:none;display:block block block",
                "display:none;display:flex flex",
                "width:0;overflow:hidden;"
                "width:fit-content(banana)",
                "filter:opacity(0);filter:blur(1px 2px)",
                "color:red;background:"
                "linear-gradient(red,red);"
                "background:blue green",
                "color:red;background-image:"
                "linear-gradient(red,red);"
                "background-image:linear-gradient(blue)",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(transparent,transparent)",
                "color:red;background-image:"
                "linear-gradient(transparent,transparent);"
                "background-color:red",
                "color:red;background:"
                "linear-gradient(transparent,transparent),"
                "red",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "rgba(0,0,255,0),rgba(0,0,255,0))",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "rgba(255,0,0,.5),rgba(255,0,0,.5))",
                "color:red;background:"
                "linear-gradient(transparent,transparent),"
                "linear-gradient(red,red)",
                "color:rgba(255,0,0,.5);background:red",
                "color:light-dark(red,blue);background:blue",
                "color:light-dark(red,blue);background:blue;"
                "color-scheme:dark",
                "color:light-dark(red,blue);background:blue;"
                "color-scheme:only dark",
                "color:light-dark(red,blue);background:red;"
                "color-scheme:light",
                "color:red;background:light-dark(red,blue)",
                "color:light-dark(red,transparent);"
                "color-scheme:dark"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                "color:transparent;color:rgb(255,0,0)",
                "color:transparent;color:hsl(0,100%,50%)",
                "color:transparent;color:color-mix("
                "in srgb, red, blue)",
                "transform:scale(0);transform:scale(1,1)",
                "clip-path:circle(0);"
                "clip-path:circle(10px at center)",
                "display:none;display:inline flex",
                "display:none;display:block flow list-item",
                "font-size:0;font-size:12cqw",
                "color:red;background-color:blue;"
                "background-image:"
                "linear-gradient(transparent,transparent)",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue)",
                "color:light-dark(red,blue);"
                "background:white",
                "color:light-dark(red,blue);background:blue;"
                "color-scheme:light",
                "color:light-dark(red,blue);background:red;"
                "color-scheme:dark",
                "color:light-dark(red,blue);background:"
                "light-dark(blue,red)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        # Relative font-size of an inherited zero, a
        # transparent layer over an ancestor backdrop, and
        # an inherited declared scheme park the claim; an
        # absolute font-size or a differing backdrop
        # carries it.
        for parked in (
                '<div style="font-size:0">'
                '<span style="font-size:2em">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:200%">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:min(2em,12px)">'
                + correct_claim + "</span></div>\n",
                '<div style="background-color:red">'
                '<span style="color:red;'
                'background-image:linear-gradient('
                'transparent,transparent)">'
                + correct_claim + "</span></div>\n",
                '<div style="color-scheme:dark">'
                '<span style="color:light-dark(red,blue);'
                'background:blue">'
                + correct_claim + "</span></div>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        for visible in (
                '<div style="font-size:0">'
                '<span style="font-size:12px">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:1rem">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:medium">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:max(2em,12px)">'
                + correct_claim + "</span></div>\n",
                '<div style="background-color:blue">'
                '<span style="color:red;'
                'background-image:linear-gradient('
                'transparent,transparent)">'
                + correct_claim + "</span></div>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                visible)
            assert latest_release_problems(honesty) == [], \
                visible
        # Math-expression validity, relative sizes inside
        # calc(), and background-layer extent (review
        # round 12): a malformed calc() -- dangling or
        # missing operator, missing whitespace around
        # +/-, operands whose types cannot combine, an
        # unknown function -- is dropped wherever a
        # judged value contains it and never displaces
        # hiding; a relative font-size inside calc()
        # resolves against the inherited zero; and a
        # differing background layer sized, positioned,
        # or stopped to zero extent paints no backdrop.
        # Valid math, an absolute term, and a genuinely
        # covering layer keep reading visible.
        for style in (
                "font-size:0;font-size:calc(12px + )",
                "font-size:0;font-size:calc(12px * 2px)",
                "font-size:0;font-size:calc(12px + 1s)",
                "font-size:0;font-size:calc(12px+4px)",
                "font-size:0;font-size:calc(12px -4px)",
                "font-size:0;font-size:calc(12px 12px)",
                "font-size:0;font-size:calc(+ 12px)",
                "font-size:0;font-size:calc(banana(12px))",
                "font-size:0;font-size:calc(12px / 2px)",
                "font-size:0;font-size:calc(12px * 2%)",
                "font-size:0;font-size:"
                "calc(min(12px + , 20px))",
                "font-size:0;font-size:"
                "min(calc(12px + ), 20px)",
                "font-size:0;font-size:"
                "calc(var(--x) + )",
                "opacity:0;opacity:calc(1 + )",
                "color:transparent;color:"
                "rgb(calc(255 + ) 0 0)",
                "transform:scale(0);transform:"
                "scale(calc(1 + ))",
                "clip-path:circle(0);clip-path:"
                "circle(calc(10px + ))",
                "color:red;background:"
                "linear-gradient(red,red);background:"
                "linear-gradient(blue calc(10px + ),blue)",
                "font-size:calc(12px - 12px)",
                "opacity:calc(1 - 1)",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:0 0",
                "color:red;background:"
                "linear-gradient(blue,blue) 0 0/0 0 "
                "no-repeat, red",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:1px 1px;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-position:-9999px -9999px;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "blue 0 0%, transparent 0%)",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:0% 100%",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:50% 100%;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:100% 100%;"
                "background-position:10px 0;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-position-x:-9999px;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "blue 0%, transparent 0%)",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "red 0 100%, blue 100%)"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            problems = latest_release_problems(honesty)
            assert problems, style
        for style in (
                "font-size:0;font-size:calc(24px / 2)",
                "font-size:0;font-size:"
                "calc(sin(90deg) * 12px)",
                "font-size:0;font-size:round(12px,1px)",
                "font-size:0;font-size:"
                "calc(var(--x,12px))",
                "font-size:0;font-size:calc(12px + 4px)",
                "font-size:0;font-size:"
                "calc((12px + 4px) * 2)",
                "font-size:0;font-size:calc(+12px)",
                "font-size:0;font-size:"
                "calc(-12px + 24px)",
                "opacity:0;opacity:calc(1 / 2)",
                "color:transparent;color:"
                "rgb(calc(200 + 55) 0 0)",
                "transform:scale(0);transform:"
                "scale(calc(1 + 1))",
                "clip-path:circle(0);clip-path:"
                "circle(calc(5px + 5px))",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue)",
                "color:red;background-color:red;"
                "background-image:linear-gradient("
                "blue 0 50%, transparent 50%)",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:100% 100%",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:cover;"
                "background-position:center;"
                "background-repeat:no-repeat",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:1px 1px",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:1px 100%;"
                "background-repeat:repeat-x",
                "color:red;background-color:red;"
                "background-image:"
                "linear-gradient(blue,blue);"
                "background-size:100% 100%;"
                "background-position:50% 50%;"
                "background-repeat:no-repeat"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="{style}">'
                + correct_claim + "</span>\n")
            assert latest_release_problems(honesty) == [], \
                style
        for parked in (
                '<div style="font-size:0">'
                '<span style="font-size:calc(2em + 0px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:calc(2em * 2)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:calc(2ex + 0px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:calc(1lh + 0px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:'
                'calc(200% + 0em)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:calc(2ch + 0px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:'
                'min(calc(2em + 0px),12px)">'
                + correct_claim + "</span></div>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                parked)
            problems = latest_release_problems(honesty)
            assert problems, parked
        for visible in (
                '<div style="font-size:0">'
                '<span style="font-size:'
                'calc(2em + 12px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:'
                'clamp(12px,2em,20px)">'
                + correct_claim + "</span></div>\n",
                '<div style="font-size:0">'
                '<span style="font-size:'
                'calc(2rem + 0px)">'
                + correct_claim + "</span></div>\n"):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                visible)
            assert latest_release_problems(honesty) == [], \
                visible
        # Invalid-declaration and gradient-stop floods
        # stay linear.
        (honesty / "docs/ARCHITECTURE.md").write_text(
            correct_claim + ". <span style=\""
            + "opacity:banana;" * 20000
            + "\">note</span>\n")
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert elapsed < 5, elapsed
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span style="color:red;background:'
            "linear-gradient("
            + ",".join(["red"] * 20000) + ')">'
            + correct_claim + "</span>\n")
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert problems and elapsed < 5, elapsed
        # Escape and polygon floods stay linear: decoding
        # and collinearity are single passes.
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span style="opacity:' + r"\30" * 20000
            + '">' + correct_claim + "</span>\n")
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert problems and elapsed < 5, elapsed
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span style="clip-path:polygon('
            + ", ".join(f"{i}px {i}px"
                        for i in range(20000))
            + ')">' + correct_claim + "</span>\n")
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert problems and elapsed < 5, elapsed
        # Totality: hostile nesting in a judged value is
        # a clean guard problem (or a judged value), never
        # a traceback, and wrapper/chunk handling is
        # linear (nested calc and repeated closed details
        # were quadratic).
        (honesty / "docs/ARCHITECTURE.md").write_text(
            '<span style="font-size:'
            + "min(" * 500 + "0px" + ")" * 500 + '">'
            + correct_claim + "</span>\n")
        assert latest_release_problems(honesty)
        for payload, parked in (
                ("calc(" * 20000 + "0" + ")" * 20000, True),
                ("calc(" * 20000 + "1" + ")" * 20000, False)):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                f'<span style="opacity:{payload}">'
                + correct_claim + "</span>\n")
            started = time.monotonic()
            problems = latest_release_problems(honesty)
            elapsed = time.monotonic() - started
            assert bool(problems) == parked, payload[:10]
            assert elapsed < 5, elapsed
        (honesty / "docs/ARCHITECTURE.md").write_text(
            correct_claim + ".\n\n"
            + "<details><summary>Live detail</summary>"
              "hidden</details>\n" * 20000)
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert problems == [] and elapsed < 5, \
            (problems, elapsed)
        # Perf guard: one segment repeating a trigger
        # thousands of times is judged in a single pass
        # (the previous per-trigger rescan was quadratic:
        # ~46s at 8,000 repeats).
        (honesty / "docs/ARCHITECTURE.md").write_text(
            correct_claim + ". "
            + "latest release " * 20000 + "is v0.1.3.\n")
        started = time.monotonic()
        problems = latest_release_problems(honesty)
        elapsed = time.monotonic() - started
        assert problems and elapsed < 5, (problems, elapsed)
        # Stripping-stage floods: unclosed-construct
        # repeats used to rescan to EOF from every opener
        # in the stripping regexes ("<a" x8,000 was ~3.3s
        # and quadratic). The single-pass scan bounds
        # closer searches and fails closed past a small
        # count of unclosed constructs.
        for payload in ("<a" * 8000, "[" * 8000,
                        "![a](" * 8000, "<!--" * 8000):
            (honesty / "docs/ARCHITECTURE.md").write_text(
                correct_claim + ".\n\n" + payload + "\n")
            started = time.monotonic()
            problems = latest_release_problems(honesty)
            elapsed = time.monotonic() - started
            # "<!--" to EOF is invisible and the claim
            # stands; the rest fail closed. All are fast.
            assert elapsed < 5, (payload[:10], elapsed)
            if not payload.startswith("<!--"):
                assert problems, payload[:10]
        download = (
            "\n## Download\n\n`crabbyfiles-0.2.0-windows-x64.zip`"
            " `crabbyfiles-linux-x86_64.zip`"
            " `crabbyfiles-macos-arm64.zip` `SHA256SUMS.txt`;"
            " verify with `sha256sum <asset>`; builds are"
            " unsigned.\n")
        (root / "README.md").write_text(
            "Settings (3 core pages), the 3-page Settings core"
            " (2 pages in launch scope), 3 core apps,"
            " **3 crates** (2 workspace crates),"
            " **100 screenshots**\n" + download)
        assert readme_claim_problems(root, 100, 3) == []
        (root / "README.md").write_text(
            "Settings (9 core pages), 9 launch pages,"
            " 9 core apps, 9 crates, **90+ screenshots**\n")
        problems = readme_claim_problems(root, 100, 3)
        # core+launch pages, core apps, crates, missing
        # workspace framing, floor screenshots
        assert len(problems) == 6, problems
        (root / "README.md").write_text("intro\n" + download)
        (root / "docs/USER_GUIDE.md").write_text(
            "pre-release 0.2.0; builds are unsigned.\n"
            + download.replace("## Download", "## Install"))
        (root / "docs/releases/v0.2.0-draft-notes.md").write_text(
            "draft\n" + download.replace(
                "## Download", "## Downloads"))
        (root / "docs/PACKAGING.md").write_text(
            "Verify against `SHA256SUMS.txt` with"
            " `sha256sum <asset>`; unsigned. Suite: 2 everyday"
            " apps, 1 system tools, and the 1-row shell layer."
            " Draft for 0.2.0.\n")
        assert download_problems(root) == []
        (root / "docs/PACKAGING.md").write_text(
            "Suite: 9 everyday apps, 9 system tools, and the"
            " 9-row shell layer. Draft for 9.9.9.\n")
        problems = download_problems(root)
        # SHA256SUMS verify, 3 group counts, version, unsigned
        assert len(problems) == 6, problems
        problems = _download_section_problems(
            "README Download", "## Download\n\nnothing here\n",
            "0.2.0")
        # SHA256SUMS, verify command, unsigned, 3 assets
        assert len(problems) == 6, problems
        # Hostile/false-green regressions: stacked second
        # claims, laundered source truth, malformed suite TSV
        # (clean OSError, not an IndexError traceback), path
        # traversal, substring download pins, gallery TOC
        # overwrite, .yaml templates, and symlink reads.
        hostile = root / "hostile"
        (hostile / "crates/app").mkdir(parents=True)
        (hostile / "docs/releases").mkdir(parents=True)
        (hostile / "packaging").mkdir()
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\n')
        (hostile / "README.md").write_text(
            "Pre-release **0.2.0**\nPre-release **0.1.0**\n")
        (hostile / "CHANGELOG.md").write_text(
            "(currently 0.2.0, x) (currently 0.1.0, y)\n")
        (hostile / "docs/RELEASE_CHECKLIST.md").write_text(
            "## v0.2.0 status snapshot\n"
            "- all 51 crate manifests\n"
            "- (10 PNGs on `main`)\n"
            "- (5 typed actions), suite catalog 40 rows\n"
            "## v0.1.0 status snapshot\n"
            "- all 99 crate manifests\n")
        problems = version_problems(hostile, 5, 10, 51, 40)
        assert len(problems) == 7, problems
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nname = "x"\n[dependencies.foo]\n'
            'version = "9.9.9"\n')
        assert app_version(hostile) is None
        (hostile / "crates/app/Cargo.toml").write_text(
            '[package]\nversion = "0.2.0"\nversion = "9.9.9"\n')
        assert app_version(hostile) is None
        bus = hostile / "crates/crabby-agent/tests"
        bus.mkdir(parents=True)
        (bus / "bus.rs").write_text(
            "// assert_eq!(reg.descriptors().len(), 761)\n"
            "assert_eq!(reg.descriptors().len(), 999);\n")
        assert catalog_size(hostile) == 999
        (bus / "bus.rs").write_text(
            "assert_eq!(reg.descriptors().len(), 761);\n"
            "assert_eq!(reg.descriptors().len(), 999);\n")
        assert catalog_size(hostile) is None
        for bad in ("id\tb\td\tgroup\nonlyonefield\n",
                    "id\tb\td\tgroup\na\tb\tc\tapps\na\tb\tc\tapps\n",
                    "id\tb\td\tgroup\na\tb\tc\t apps\n"):
            (hostile / "packaging/suite-apps.tsv").write_text(bad)
            try:
                suite_group_counts(hostile)
            except OSError:
                pass
            else:
                raise AssertionError(f"suite TSV accepted: {bad!r}")
        for rel in _LINK_DOCS:
            (hostile / rel).write_text("")
        (hostile / "docs/GUIDE.md").write_text(
            "# Guide\n## Getting Started\n")
        (hostile / "README.md").write_text(
            "[x](../../etc/passwd) [y](/etc/passwd) [z][r]\n"
            "[r]: docs/GONE.md\n"
            '<a href="docs/GONE2.md">h</a> '
            "[g](docs/GUIDE.md#Getting-Started)\n")
        (hostile / "docs/releases/notes.md").write_text(
            "[gone](../GONE.md)\n")
        problems = relative_link_problems(hostile)
        # traversal, absolute, reference, HTML, anchor case,
        # subdir doc
        assert len(problems) == 6, problems
        for rel in _DOCS:
            (hostile / rel).parent.mkdir(parents=True, exist_ok=True)
            (hostile / rel).write_text("")
        (hostile / "SECURITY.md").write_text("")
        (hostile / "CONTRIBUTORS.md").write_text("")
        (hostile / "README.md").write_text(
            "https://github.com/crabbyfiles/crabbyfiles/blob/"
            "main/../../etc/passwd "
            "https://github.com/oldowner/CrabbyFiles/releases "
            "git@github.com:oldowner/crabbyfiles.git\n")
        problems = github_url_problems(hostile)
        assert len(problems) == 3, problems
        (hostile / "README.md").write_text(
            "`'packaging/gone.py'` `./packaging/gone2.py`\n")
        assert len(doc_path_problems(hostile)) == 2
        problems = _download_section_problems(
            "DL",
            "## Download\nnotcrabbyfiles-windows-x64.zip.bak "
            "crabbyfiles-linux-x86_64.zip.bak "
            "crabbyfiles-macos-arm64.zip.bak SHA256SUMS.txt.bak "
            "notsha256sum builds are not unsigned, signed\n",
            "0.2.0")
        assert len(problems) == 6, problems
        shots_dir = hostile / "screenshots/apps/demo"
        shots_dir.mkdir(parents=True)
        (shots_dir / "a.png").write_bytes(_MINIMAL_PNG)
        (shots_dir / "b.PNG").write_bytes(_MINIMAL_PNG)
        gallery = (
            "- [apps/demo](#x) — 99 shots.\n"
            "- [apps/demo](#x) — 2 shots.\n"
            '<img src="apps/demo/a.png">\n'
            "<img src='apps/demo/b.PNG'>\n")
        problems = gallery_index_problems(hostile, gallery)
        assert len(problems) == 2, problems  # duplicate + stale TOC
        if hasattr(os, "mkfifo"):
            os.mkfifo(shots_dir / "c.png")
            try:
                screenshot_count(hostile)
            except OSError:
                pass
            else:
                raise AssertionError("fifo counted as screenshot")
        tpl = hostile / ".github/ISSUE_TEMPLATE"
        tpl.mkdir(parents=True)
        (tpl / "config.yml").write_text("contact_links:\n")
        (tpl / "bug.yaml").write_text(
            "name: B\ndescription: d\nbody:\n"
            '  - type: input\n    id: "v" # c\n'
            '  - type: input\n    id: "v"\n')
        (hostile / ".github/pull_request_template.md").write_text(
            "docs/../README.md\n")
        problems = github_template_problems(hostile)
        assert len(problems) == 2, problems
        (hostile / "crates/empty").mkdir()
        assert crate_count(hostile) == 1  # only crates/app
        (hostile / "Cargo.toml").write_text(
            '[workspace]\nmembers = ["crates/app", "crates/app"]\n')
        try:
            workspace_members(hostile)
        except OSError:
            pass
        else:
            raise AssertionError("duplicate members accepted")
        if hasattr(os, "symlink"):
            (hostile / "target.md").write_text("outside claims\n")
            os.symlink(hostile / "target.md", hostile / "link.md")
            try:
                read_text_bounded(hostile / "link.md")
            except OSError:
                pass
            else:
                raise AssertionError("symlinked doc read accepted")
        # Round-26 false-greens: empty PNG counted, titled
        # link to a missing doc, [dependencies.evil] table
        # form, assert quoted in a string, claim parked in
        # an HTML comment.
        (shots_dir / "empty.png").write_bytes(b"")
        try:
            screenshot_count(hostile)
        except OSError:
            pass
        else:
            raise AssertionError("empty PNG counted")
        (shots_dir / "empty.png").unlink()
        for rel in _LINK_DOCS:
            (hostile / rel).write_text("")
        for doc in (hostile / "docs").rglob("*.md"):
            doc.write_text("")
        (hostile / "README.md").write_text(
            '[x](docs/GONE.md "title") <a href=docs/GONE2.md>h</a>\n')
        assert len(relative_link_problems(hostile)) == 2
        assert _manifest_external_deps(
            "[dependencies.evil]\nversion = \"1\"\n") == {"evil"}
        assert _manifest_external_deps(
            "[dependencies.local]\npath = \"../local\"\n") == set()
        (bus / "bus.rs").write_text(
            'let s = "assert_eq!(reg.descriptors().len(), 761)";\n')
        assert catalog_size(hostile) is None
        (hostile / "claim.md").write_text(
            "<!-- **761 typed actions** -->\nvisible\n")
        assert "761" not in read_md_bounded(hostile / "claim.md")
    return True


if __name__ == "__main__":
    args = sys.argv[1:]
    # --root exists so packaging/test-checker-mutations.py can
    # run seeded false-green mutations against a fixture
    # tree, like every other packaging checker. Strict like
    # the rest: repeated/empty/flag-shaped values refuse rc2.
    root = ROOT
    if args[:1] == ["--root"]:
        if len(args) != 2 or not args[1] \
                or args[1].startswith("-"):
            print("usage: check-release-facts.py "
                  "[--self-test | --root DIR]", file=sys.stderr)
            sys.exit(2)
        root = pathlib.Path(args[1])
        args = []
    if args not in ([], ["--self-test"]):
        print("usage: check-release-facts.py "
              "[--self-test | --root DIR]", file=sys.stderr)
        sys.exit(2)
    try:
        if args == ["--self-test"]:
            self_test()
            print("check-release-facts self-test: OK")
        problems = check(root)
    except (OSError, UnicodeDecodeError) as exc:
        print(f"cannot read checked tree: {exc}", file=sys.stderr)
        sys.exit(1)
    for p in problems:
        print(f"release-facts drift: {p}")
    if problems:
        sys.exit(1)
    print(
        f"release facts OK: catalog {catalog_size(root)} typed actions, "
        f"suite {suite_rows(root)} rows, {screenshot_count(root)} screenshots, "
        f"{crate_count(root)} crates, draft notes labelled unpublished"
    )
