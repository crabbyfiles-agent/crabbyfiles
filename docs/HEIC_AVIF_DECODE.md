# HEIC/AVIF decode: state and staged plan

Status as of 2026-12-26. This document records what exists,
what is missing, and the order the remaining work should
land in. It is a plan, not a claim: **Crabby does not decode
HEIC or AVIF pixels today.** The image viewer refuses both
formats by name (`unsupported_bmff_brand`), and the gallery
does not list `.heic` files as images.

## What exists

- **Container validation.** `crates/crabby-media/src/track.rs`
  carries an extensive fail-closed HEIF walk: `meta`/`iloc`/
  `iinf`/`ipma`/`iref`/`pitm`/`ispe`, derived-item (`grid`/
  `iovl`) geometry, item-reference arity and role checks,
  and the property set a decoder would consume. Hostile or
  inconsistent containers are refused, not clamped.
- **Extraction seam.** `crates/crabby-media/src/heif_extract.rs`
  extracts the coded primary item: brand check, `pitm`
  primary item, `iinf` item type (`hvc1`/`av01`/`grid`),
  associated `ispe` dimensions, strictly parsed codec
  configuration (`hvcC` / `av1C`), and the coded bytes from
  `iloc` extents (construction method 0 only; `idat` and
  item-reference construction are refused). Counts and
  total coded size are capped; truncation/mutation tests
  pin the no-panic rule.
- **An H.264 I-frame decoder** (`h264.rs`, `h264_recon.rs`)
  proves the pure-Rust codec approach in-tree, but HEVC and
  AV1 share almost no syntax with it beyond concepts.

## What is missing

1. **A codec.** Real decode needs an HEVC-intra or
   AV1-intra decoder: entropy decoding (CABAC for HEVC,
   multi-symbol arithmetic coding for AV1), intra
   prediction, inverse transform/quantization, deblocking
   (and SAO/CDEF/loop-restoration for full conformance),
   and film grain for AV1 where signalled. Honest size for
   either, still-image intra subset only, pure Rust, with
   tests: **roughly 15,000-25,000 lines and multiple weeks
   of focused work.** There is no shortcut version that is
   also honest; a decoder that handles only trivial
   profiles must refuse everything else by name.
2. **Licensing posture.** AV1 is royalty-free by design.
   HEVC is covered by patent pools; shipping an HEVC
   decoder in the distro needs a deliberate decision, not
   an accidental one. This argues for **AV1 first**.
3. **Grid assembly.** Most phone HEICs store the primary
   image as a `grid` of coded tiles. Extraction returns
   the grid payload today; tile extraction via `dimg`
   references and tile compositing are separate slices.
4. **Color pipeline.** Matrix/range conversion and chroma
   upsampling from the coded YCbCr (including 10/12-bit and
   monochrome), honoring `colr`/`pasp`/`irot`/`imir`
   properties the container walk already validates.
5. **Wiring.** Viewer decode path, gallery inclusion,
   thumbnail/cover paths, and Light/Dark/Glass screenshot
   evidence once pixels exist. Until then the named
   refusal stays.

## Staged order

1. Extraction seam (landed with this document).
2. AV1 still-image intra decoder, profile 0, 8-bit 4:2:0
   first, refusing everything outside the subset by name;
   conformance fixtures generated offline, no external
   binaries in the tree.
3. Color conversion + viewer wiring for AVIF; gallery
   inclusion behind the same decode path.
4. Grid tile extraction and assembly (needed before HEIC
   phone photos are useful even with a codec).
5. HEVC-intra only after an explicit licensing decision;
   otherwise HEIC keeps its named refusal with the reason
   stated in the UI copy.

Each stage lands as its own reviewed slice with seeded
hostile-input tests. No stage may claim decode support in
UI copy, store listings, or release notes before stage 3
pixels are screenshot-verified.
