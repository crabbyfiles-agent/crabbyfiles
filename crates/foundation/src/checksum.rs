//! Shared checksums: one owner for the CRC-32 posture
//! per-crate copies shared, so the polynomial/init/xorout
//! cannot drift between them.

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320,
/// init/xorout 0xFFFF_FFFF) as used by ZIP/PNG/gzip.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Adler-32 (RFC 1950) as used by zlib/PNG.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

/// Adler-32 (RFC 1950) with the modulo deferred to 5552-byte
/// chunk boundaries, as the per-crate PNG writers shared it.
/// Same result as [`adler32`]; the chunking only defers the
/// reductions, so large inputs avoid a modulo per byte.
pub fn adler32_chunked(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

/// Append one PNG chunk (`len | kind | data | crc32(kind+data)`,
/// big-endian) to `out`.
pub fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Advance a xorshift64* state in place and return the next value.
/// A zero state stays zero; callers seed nonzero.
pub fn xorshift64star_next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Advance a plain xorshift64 (13/7/17) state in place and
/// return the next value. A zero state stays zero; callers
/// seed nonzero.
pub fn xorshift64_next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Draw the next plain xorshift64 value and reduce it below
/// `n`. Panics on `n == 0` after advancing state, matching
/// the local `below` copies this replaces; callers that guard
/// zero keep their guard at the call site.
pub fn xorshift64_below(state: &mut u64, n: u64) -> u64 {
    xorshift64_next(state) % n
}

/// Reduce a drawn value below `n`; `n == 0` yields 0. Callers
/// draw exactly once before calling, so generator state
/// advances the same whether or not `n` is zero.
pub fn below_max1(value: u64, n: usize) -> usize {
    (value % n.max(1) as u64) as usize
}

/// Draw once and reduce below `n`; `n == 0` yields 0 without
/// drawing, so generator state does not advance, matching
/// the local `below` copies this replaces.
pub fn below_with(n: usize, draw: impl FnOnce() -> u64) -> usize {
    if n == 0 {
        0
    } else {
        (draw() % n as u64) as usize
    }
}

/// Map a drawn value to a uniform `f64` in `0.0..1.0` from
/// its top 53 bits, matching the local `unit`/`next_f64`
/// copies this replaces. Callers draw exactly once before
/// calling, so generator state advances the same.
pub fn unit_f64(value: u64) -> f64 {
    (value >> 11) as f64 / (1u64 << 53) as f64
}

/// Union-find root of `x` with path halving, matching the
/// local `find` copies this replaces.
pub fn union_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

/// Fixed-Huffman literal/length code for `sym` as
/// `(code, bit length)`, matching the local `lit_code`
/// copies this replaces.
pub fn lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xc0 + (sym as u32 - 280), 8),
    }
}

/// Append a DER length (short form below 128, general
/// long form otherwise), matching the mail `leap31`
/// `der_len` copy this replaces. Callers whose local copy
/// capped the long form keep that cap as a call-site guard.
pub fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
        out.push(0x80 | (8 - first) as u8);
        out.extend_from_slice(&bytes[first..]);
    }
}

/// Wrap `content` as one DER TLV (`tag | der_len | content`),
/// matching the local `der_wrap`/`der_tlv` copies this
/// replaces.
pub fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Split finite nonzero `value` into (mantissa in [1, 2),
/// exponent), matching the identical clock `decompose`
/// copies this replaces. Sign is dropped via `abs`.
pub fn decompose_f64(value: f64) -> (f64, i32) {
    // (mantissa in [1, 2), exponent) for finite nonzero.
    let mut value = value;
    let mut adjust = 0i32;
    if value.abs() < f64::MIN_POSITIVE {
        value *= 1.844_674_407_370_955_2e19; // 2^64, exact
        adjust = -64;
    }
    let bits = value.abs().to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as i32 - 1023 + adjust;
    let mantissa = f64::from_bits((bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52));
    (mantissa, exponent)
}

/// Normalize degrees into [0, 360) via remainder, matching
/// the identical clock `norm360` copies this replaces
/// (the `rem_euclid` variants stay local).
pub fn norm360(deg: f64) -> f64 {
    let d = deg % 360.0;
    if d < 0.0 {
        d + 360.0
    } else {
        d
    }
}

/// `exp(-y)` decomposed as `(mantissa, exponent)` with
/// value `mantissa * 2^exponent`, matching the identical
/// clock `exp_neg_parts` copies this replaces (the leap23
/// double-double variant stays local).
pub fn exp_neg_parts(y: f64) -> (f64, i32) {
    if y == 0.0 {
        return (1.0, 0);
    }
    if !(y < 1.0e6) {
        // Decay beyond any prefactor's range: exactly 0
        // after scaling, never NaN from an infinite y.
        return (1.0, -2_000_000);
    }
    let q = -y / std::f64::consts::LN_2;
    let exponent = q.floor();
    ((q - exponent).exp2(), exponent as i32)
}

/// Neumaier compensated addition of `x` into
/// `(sum, compensation)`, matching the identical plain
/// clock `compensated_add` copies this replaces.
pub fn compensated_add((sum, compensation): (f64, f64), x: f64) -> (f64, f64) {
    let total = sum + x;
    let error = if sum.abs() >= x.abs() {
        (sum - total) + x
    } else {
        (x - total) + sum
    };
    (total, compensation + error)
}

/// As [`compensated_add`], but a non-finite total resets
/// the compensation to zero, matching the identical
/// finite-guard clock `compensated_add` copies.
pub fn compensated_add_finite((sum, compensation): (f64, f64), x: f64) -> (f64, f64) {
    let total = sum + x;
    if !total.is_finite() {
        return (total, 0.0);
    }
    let error = if sum.abs() >= x.abs() {
        (sum - total) + x
    } else {
        (x - total) + sum
    };
    (total, compensation + error)
}

/// Big-endian `u16` at byte offset `at`, or `None` when
/// fewer than two bytes remain, matching the identical
/// core preview and media heif_extract `be_u16` copies
/// this replaces.
pub fn be_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

/// Little-endian `u16` at byte offset `at`, or `None` when
/// fewer than two bytes remain, matching the core preview
/// `le_u16` copy this replaces verbatim and the
/// output-identical image-viewer hostile copy.
pub fn le_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

/// Big-endian `u32` at byte offset `at`, or `None` when
/// fewer than four bytes remain, matching the identical
/// core preview, image-viewer hostile, and media
/// heif_extract `be_u32` copies this replaces.
pub fn be_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// Little-endian `u32` at byte offset `at`, or `None` when
/// fewer than four bytes remain, matching the identical
/// image-viewer hostile, core preview, core trash_service,
/// and media ogg `le_u32` copies this replaces.
pub fn le_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// Little-endian `u64` at byte offset `at`, or `None` when
/// fewer than eight bytes remain, matching the identical
/// core preview and core trash_service `le_u64` copies
/// this replaces.
pub fn le_u64(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

/// Constant-time equality for digests/codes, matching the
/// identical crabby-agent host/ipc and crabby-text-editor
/// leap19 `constant_time_eq` copies this replaces. Length
/// mismatch returns `false` up front, as in those copies.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Append `v` little-endian, matching the identical core
/// links and task-manager startup/startup_binary `push_u16`
/// copies this replaces.
pub fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Append `v` little-endian, matching the identical shell
/// host_deep/host_next/host_next2/host_next3 `put_u32`
/// copies this replaces.
pub fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Append `s` as a little-endian length, its bytes, and a
/// NUL terminator, matching the identical shell
/// host_next4/host_next5/host_next6 `put_string` copies
/// this replaces. No alignment padding is added; callers
/// that pad first keep doing so.
pub fn put_string(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    buf.push(0);
}

/// Append `value` as unsigned LEB128, matching the identical
/// test-local `vint` writer copies in core rar/fuzz_parsers
/// and archive lib/proof20 this replaces.
pub fn put_vint_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Read one unsigned LEB128 `u32` at `*at`, advancing `at`
/// past it, matching the identical shell
/// host_next/host_next2/host_next3 copies this replaces.
/// `None` on truncation, an overlong encoding, or a value
/// past `u32::MAX`.
pub fn leb_u32(buf: &[u8], at: &mut usize) -> Option<u32> {
    let mut result: u64 = 0;
    let mut shift = 0;
    loop {
        let byte = *buf.get(*at)?;
        *at += 1;
        result |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    u32::try_from(result).ok()
}

/// FNV-1a 64-bit, matching the identical image-viewer tools
/// and paint project copies this replaces. Integrity and
/// grouping aid only, not cryptographic.
pub fn fnv1a64(data: &[u8]) -> u64 {
    fnv1a64_parts([data])
}

/// FNV-1a 64-bit over consecutive parts, exactly as if the
/// parts were concatenated, matching the chained mail cache
/// and search federation copies this replaces. No separator
/// is inserted between parts and nothing is allocated, so
/// callers hashing several fields keep the old cache keys.
/// Integrity and grouping aid only, not cryptographic.
pub fn fnv1a64_parts<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for part in parts {
        hash = fnv1a64_seeded(hash, part);
    }
    hash
}

/// Continue an FNV-1a 64-bit hash from a caller-held state,
/// matching the chained mail PGP fingerprint copy this
/// replaces: seeding with the offset basis and feeding
/// fields in order equals hashing their concatenation, so
/// existing fingerprints are unchanged. Integrity and
/// grouping aid only, not cryptographic.
pub fn fnv1a64_seeded(mut hash: u64, data: &[u8]) -> u64 {
    for &b in data {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// FNV-1a 64-bit as 16 lowercase hex digits, matching the
/// identical mail/calendar `fnv1a_hex`/`fnv_hash` copies
/// this replaces, so queue ids, handoff file names, sync
/// hashes and manifest checksums are unchanged. Integrity
/// and grouping aid only, not cryptographic.
pub fn fnv1a64_hex(data: &[u8]) -> String {
    format!("{:016x}", fnv1a64(data))
}

/// Advance a splitmix64 state in place and return the next
/// value, matching the identical paint leap16/leap17/quantize
/// `next_u64` copies this replaces. Deterministic seeding
/// aid only, not cryptographic.
pub fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Big-endian unsigned integer from `bytes`, matching the
/// identical core xattr and task-manager startup_binary
/// `be_uint` copies this replaces. Empty input is zero;
/// bytes past the eighth shift out of the u64.
pub fn be_uint(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

/// Greatest common divisor of `a` and `b`, matching the
/// identical calculator applied/engine/leap14 `gcd_u64`
/// copies this replaces. `gcd_u64(0, 0)` is zero, as the
/// copies had it; mixed-type gcd variants stay held.
pub fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

/// Greatest common divisor of `a` and `b`, matching the
/// identical calculator leap21/leap7 `gcd_u128` copies
/// this replaces. `gcd_u128(0, 0)` is zero, as the
/// copies had it; mixed-type gcd variants stay held.
pub fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::{
        adler32, adler32_chunked, be_u16, be_u32, be_uint, below_max1, below_with, compensated_add,
        compensated_add_finite, constant_time_eq, crc32, decompose_f64, der_len, der_wrap,
        exp_neg_parts, fnv1a64, fnv1a64_hex, fnv1a64_parts, fnv1a64_seeded, gcd_u128, gcd_u64,
        le_u16, le_u32, le_u64, leb_u32, lit_code, norm360, png_chunk, put_string, put_u16,
        put_u32, put_vint_u64, splitmix64_next, union_find, unit_f64, xorshift64_below,
        xorshift64_next, xorshift64star_next,
    };

    #[test]
    fn known_vectors() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(
            crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414f_a339
        );
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    fn adler32_chunked_matches_per_byte_across_chunk_boundary() {
        assert_eq!(adler32_chunked(b""), 1);
        assert_eq!(adler32_chunked(b"Wikipedia"), 0x11e6_0398);
        // Past one 5552-byte chunk, deferred reductions must
        // still agree with the per-byte form exactly.
        let data: Vec<u8> = (0..5552 * 2 + 17).map(|i| (i % 251) as u8).collect();
        assert_eq!(adler32_chunked(&data), adler32(&data));
        let ones = vec![0xffu8; 5552 + 1];
        assert_eq!(adler32_chunked(&ones), adler32(&ones));
    }

    #[test]
    fn xorshift64star_next_advances_state_and_pins_sequence() {
        let mut state = 1u64;
        assert_eq!(xorshift64star_next(&mut state), 0x47e4_ce4b_896c_dd1d);
        assert_eq!(state, 0x0200_0001);
        assert_eq!(xorshift64star_next(&mut state), 0xabcf_a6a8_e079_651d);
        assert_eq!(state, 0x0040_0400_0802_801);
        let mut zero = 0u64;
        assert_eq!(xorshift64star_next(&mut zero), 0);
        assert_eq!(zero, 0);
    }

    #[test]
    fn xorshift64_next_advances_state_and_pins_sequence() {
        let mut state = 1u64;
        assert_eq!(xorshift64_next(&mut state), 0x4082_2041);
        assert_eq!(state, 0x4082_2041);
        assert_eq!(xorshift64_next(&mut state), 0x1000_4106_0c01_1441);
        assert_eq!(state, 0x1000_4106_0c01_1441);
        let mut zero = 0u64;
        assert_eq!(xorshift64_next(&mut zero), 0);
        assert_eq!(zero, 0);
    }

    #[test]
    fn xorshift64_below_advances_once_and_pins_modulo() {
        // First plain draw from seed 1 is 0x4082_2041 (pinned
        // above); below reduces that single draw.
        let mut state = 1u64;
        assert_eq!(xorshift64_below(&mut state, 10), 0x4082_2041 % 10);
        assert_eq!(state, 0x4082_2041);
        let mut state = 1u64;
        assert_eq!(xorshift64_below(&mut state, 1), 0);
        assert_eq!(state, 0x4082_2041);
    }

    #[test]
    fn below_max1_pins_zero_and_modulo() {
        assert_eq!(below_max1(0, 0), 0);
        assert_eq!(below_max1(u64::MAX, 0), 0);
        assert_eq!(below_max1(7, 1), 0);
        assert_eq!(below_max1(7, 7), 0);
        assert_eq!(below_max1(8, 7), 1);
        assert_eq!(below_max1(u64::MAX, 10), 5);
    }

    #[test]
    fn below_with_never_draws_on_zero_and_pins_modulo() {
        let mut draws = 0;
        assert_eq!(
            below_with(0, || {
                draws += 1;
                u64::MAX
            }),
            0
        );
        assert_eq!(draws, 0);
        assert_eq!(below_with(1, || 7), 0);
        assert_eq!(below_with(7, || 8), 1);
        assert_eq!(below_with(10, || u64::MAX), 5);
    }

    #[test]
    fn unit_f64_pins_top_53_bits() {
        assert_eq!(unit_f64(0), 0.0);
        // Low 11 bits are dropped.
        assert_eq!(unit_f64((1 << 11) - 1), 0.0);
        assert_eq!(unit_f64(1 << 63), 0.5);
        assert_eq!(unit_f64(u64::MAX), 1.0 - 1.0 / (1u64 << 53) as f64);
    }

    #[test]
    fn union_find_pins_root_and_path_halving() {
        let mut parent = vec![0, 0, 1, 2, 4];
        assert_eq!(union_find(&mut parent, 3), 0);
        assert_eq!(parent, vec![0, 0, 1, 1, 4]);
        assert_eq!(union_find(&mut parent, 4), 4);
        assert_eq!(union_find(&mut parent, 0), 0);
    }

    #[test]
    fn lit_code_pins_fixed_huffman_ranges() {
        assert_eq!(lit_code(0), (0x30, 8));
        assert_eq!(lit_code(143), (0xbf, 8));
        assert_eq!(lit_code(144), (0x190, 9));
        assert_eq!(lit_code(255), (0x1ff, 9));
        assert_eq!(lit_code(256), (0, 7));
        assert_eq!(lit_code(279), (23, 7));
        assert_eq!(lit_code(280), (0xc0, 8));
        assert_eq!(lit_code(287), (0xc7, 8));
    }

    #[test]
    fn png_chunk_appends_len_kind_data_crc() {
        let mut out = vec![0x89];
        png_chunk(&mut out, b"IEND", b"");
        assert_eq!(
            out,
            vec![0x89, 0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]
        );
        let mut out = Vec::new();
        png_chunk(&mut out, b"tEXt", b"abc");
        assert_eq!(&out[..4], &3u32.to_be_bytes());
        assert_eq!(&out[4..11], b"tEXtabc");
        assert_eq!(&out[11..], &crc32(b"tEXtabc").to_be_bytes());
    }

    #[test]
    fn der_len_and_wrap_pin_short_and_general_long_form() {
        for (len, want) in [
            (0usize, vec![0x00]),
            (0x7f, vec![0x7f]),
            (0x80, vec![0x81, 0x80]),
            (0xff, vec![0x81, 0xff]),
            (0x100, vec![0x82, 0x01, 0x00]),
            (0xffff, vec![0x82, 0xff, 0xff]),
            // General long form past the two-byte cap some
            // local copies had; those callers guard instead.
            (0x1_0000, vec![0x83, 0x01, 0x00, 0x00]),
        ] {
            let mut out = Vec::new();
            der_len(&mut out, len);
            assert_eq!(out, want, "len {len:#x}");
        }
        assert_eq!(der_wrap(0x30, b""), vec![0x30, 0x00]);
        assert_eq!(der_wrap(0x06, &[0x2b, 0x06]), vec![0x06, 0x02, 0x2b, 0x06]);
        let big = vec![0xabu8; 0x100];
        let wrapped = der_wrap(0x04, &big);
        assert_eq!(&wrapped[..4], &[0x04, 0x82, 0x01, 0x00]);
        assert_eq!(&wrapped[4..], &big[..]);
    }

    #[test]
    fn decompose_f64_and_norm360_pin_clock_copies() {
        assert_eq!(decompose_f64(1.0), (1.0, 0));
        assert_eq!(decompose_f64(1.5), (1.5, 0));
        assert_eq!(decompose_f64(12.0), (1.5, 3));
        // Sign dropped via abs, as in the local copies.
        assert_eq!(decompose_f64(-12.0), (1.5, 3));
        assert_eq!(decompose_f64(0.5), (1.0, -1));
        // Smallest subnormal scales by 2^64 exactly.
        assert_eq!(decompose_f64(f64::from_bits(1)), (1.0, -1074));
        assert_eq!(norm360(0.0), 0.0);
        assert_eq!(norm360(359.5), 359.5);
        assert_eq!(norm360(360.0), 0.0);
        assert_eq!(norm360(720.5), 0.5);
        assert_eq!(norm360(-90.0), 270.0);
        // Remainder form keeps -0.0, unlike rem_euclid copies.
        assert_eq!(norm360(-360.0).to_bits(), (-0.0f64).to_bits());
        assert!(norm360(f64::NAN).is_nan());
        assert!(norm360(f64::INFINITY).is_nan());
    }

    #[test]
    fn exp_neg_parts_pins_clock_copies() {
        assert_eq!(exp_neg_parts(0.0), (1.0, 0));
        assert_eq!(exp_neg_parts(-0.0), (1.0, 0));
        assert_eq!(exp_neg_parts(std::f64::consts::LN_2), (1.0, -1));
        assert_eq!(exp_neg_parts(2.0 * std::f64::consts::LN_2), (1.0, -2));
        assert_eq!(exp_neg_parts(-std::f64::consts::LN_2), (1.0, 1));
        // Mantissa in [1, 2) reconstructs exp(-y).
        let (mantissa, exponent) = exp_neg_parts(0.5);
        assert!((1.0..2.0).contains(&mantissa));
        assert!((mantissa * 2f64.powi(exponent) - (-0.5f64).exp()).abs() < 1e-15);
        // At/past the cap, and for NaN/infinity, the local
        // copies pin the decayed sentinel, never NaN.
        assert_eq!(exp_neg_parts(1.0e6), (1.0, -2_000_000));
        assert_eq!(exp_neg_parts(f64::INFINITY), (1.0, -2_000_000));
        assert_eq!(exp_neg_parts(f64::NAN), (1.0, -2_000_000));
    }

    #[test]
    fn compensated_add_variants_pin_clock_copies() {
        // Exact addition keeps the compensation untouched.
        assert_eq!(compensated_add((1.5, 0.25), 2.25), (3.75, 0.25));
        assert_eq!(compensated_add_finite((1.5, 0.25), 2.25), (3.75, 0.25));
        // A unit lost below 1e16's ulp lands in compensation,
        // from either operand order.
        assert_eq!(compensated_add((1.0e16, 0.0), 1.0), (1.0e16, 1.0));
        assert_eq!(compensated_add((1.0, 0.0), 1.0e16), (1.0e16, 1.0));
        assert_eq!(compensated_add_finite((1.0e16, 0.0), 1.0), (1.0e16, 1.0));
        // Cancellation back to zero preserves compensation.
        assert_eq!(compensated_add((1.0e16, 1.0), -1.0e16), (0.0, 1.0));
        // Plain variant propagates a non-finite compensation;
        // finite variant resets it to zero instead.
        assert_eq!(
            compensated_add((1.0e308, 0.5), 1.0e308),
            (f64::INFINITY, f64::NEG_INFINITY)
        );
        assert_eq!(
            compensated_add_finite((1.0e308, 0.5), 1.0e308),
            (f64::INFINITY, 0.0)
        );
        let (total, compensation) = compensated_add_finite((1.0, 0.5), f64::NAN);
        assert!(total.is_nan());
        assert_eq!(compensation, 0.0);
    }

    #[test]
    fn be_u32_pins_option_copies() {
        let data = [0x01, 0x02, 0x03, 0x04, 0xff, 0x00, 0x80, 0x7f];
        assert_eq!(be_u32(&data, 0), Some(0x0102_0304));
        assert_eq!(be_u32(&data, 4), Some(0xff00_807f));
        // A window ending exactly at the slice end reads.
        assert_eq!(be_u32(&data[..4], 0), Some(0x0102_0304));
        // Fewer than four bytes remaining is None, never a
        // partial or zero-padded read.
        assert_eq!(be_u32(&data, 5), None);
        assert_eq!(be_u32(&data, 8), None);
        assert_eq!(be_u32(&[], 0), None);
        assert_eq!(be_u32(&[0x01, 0x02, 0x03], 0), None);
    }

    #[test]
    fn le_u32_pins_option_copies() {
        let data = [0x01, 0x02, 0x03, 0x04, 0xff, 0x00, 0x80, 0x7f];
        assert_eq!(le_u32(&data, 0), Some(0x0403_0201));
        assert_eq!(le_u32(&data, 4), Some(0x7f80_00ff));
        // A window ending exactly at the slice end reads.
        assert_eq!(le_u32(&data[..4], 0), Some(0x0403_0201));
        // Fewer than four bytes remaining is None, never a
        // partial or zero-padded read.
        assert_eq!(le_u32(&data, 5), None);
        assert_eq!(le_u32(&data, 8), None);
        assert_eq!(le_u32(&[], 0), None);
        assert_eq!(le_u32(&[0x01, 0x02, 0x03], 0), None);
    }

    #[test]
    fn be_u16_pins_option_copies() {
        let data = [0x01, 0x02, 0xff, 0x00];
        assert_eq!(be_u16(&data, 0), Some(0x0102));
        assert_eq!(be_u16(&data, 2), Some(0xff00));
        // A window ending exactly at the slice end reads.
        assert_eq!(be_u16(&data[..2], 0), Some(0x0102));
        // Fewer than two bytes remaining is None, never a
        // partial or zero-padded read.
        assert_eq!(be_u16(&data, 3), None);
        assert_eq!(be_u16(&data, 4), None);
        assert_eq!(be_u16(&[], 0), None);
        assert_eq!(be_u16(&[0x01], 0), None);
    }

    #[test]
    fn le_u16_pins_option_copies() {
        let data = [0x01, 0x02, 0xff, 0x00];
        assert_eq!(le_u16(&data, 0), Some(0x0201));
        assert_eq!(le_u16(&data, 2), Some(0x00ff));
        assert_eq!(le_u16(&data[..2], 0), Some(0x0201));
        assert_eq!(le_u16(&data, 3), None);
        assert_eq!(le_u16(&data, 4), None);
        assert_eq!(le_u16(&[], 0), None);
        assert_eq!(le_u16(&[0x01], 0), None);
    }

    #[test]
    fn le_u64_pins_option_copies() {
        let data = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xff];
        assert_eq!(le_u64(&data, 0), Some(0x0807_0605_0403_0201));
        // A window ending exactly at the slice end reads.
        assert_eq!(le_u64(&data[..8], 0), Some(0x0807_0605_0403_0201));
        assert_eq!(le_u64(&data, 1), Some(0xff08_0706_0504_0302));
        // Fewer than eight bytes remaining is None, never a
        // partial or zero-padded read.
        assert_eq!(le_u64(&data, 2), None);
        assert_eq!(le_u64(&data, 9), None);
        assert_eq!(le_u64(&[], 0), None);
        assert_eq!(le_u64(&[0x01, 0x02, 0x03], 0), None);
    }

    #[test]
    fn constant_time_eq_pins_index_loop_copies() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"digest", b"digest"));
        assert!(constant_time_eq(&[0x00, 0xff, 0x80], &[0x00, 0xff, 0x80]));
        // A difference anywhere, first or last byte, fails.
        assert!(!constant_time_eq(b"digest", b"xigest"));
        assert!(!constant_time_eq(b"digest", b"digesx"));
        assert!(!constant_time_eq(&[0x00], &[0x01]));
        // Length mismatch fails even on a shared prefix.
        assert!(!constant_time_eq(b"digest", b"diges"));
        assert!(!constant_time_eq(b"diges", b"digest"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(!constant_time_eq(b"x", b""));
    }

    #[test]
    fn put_u16_pins_core_task_manager_le_copies() {
        let mut buf = vec![0xaa];
        put_u16(&mut buf, 0);
        put_u16(&mut buf, 0x0102);
        put_u16(&mut buf, u16::MAX);
        assert_eq!(buf, vec![0xaa, 0, 0, 0x02, 0x01, 0xff, 0xff]);
    }

    #[test]
    fn put_u32_pins_shell_le_copies() {
        let mut buf = vec![0xaa];
        put_u32(&mut buf, 0);
        put_u32(&mut buf, 0x0102_0304);
        put_u32(&mut buf, u32::MAX);
        assert_eq!(
            buf,
            vec![0xaa, 0, 0, 0, 0, 0x04, 0x03, 0x02, 0x01, 0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn put_string_pins_shell_copies() {
        // Append after a prefix: LE byte length, bytes, NUL.
        let mut buf = vec![0xaa];
        put_string(&mut buf, "hi");
        assert_eq!(buf, vec![0xaa, 2, 0, 0, 0, b'h', b'i', 0]);
        // Empty string is a zero length plus the terminator.
        let mut buf = Vec::new();
        put_string(&mut buf, "");
        assert_eq!(buf, vec![0, 0, 0, 0, 0]);
        // Length counts bytes, not chars; no padding added.
        let mut buf = Vec::new();
        put_string(&mut buf, "é");
        assert_eq!(buf, vec![2, 0, 0, 0, 0xc3, 0xa9, 0]);
    }

    #[test]
    fn put_vint_u64_pins_core_archive_copies() {
        // Append after a prefix; zero and small values are one byte.
        let mut buf = vec![0xaa];
        put_vint_u64(&mut buf, 0);
        put_vint_u64(&mut buf, 0x7f);
        assert_eq!(buf, vec![0xaa, 0x00, 0x7f]);
        // Multi-byte values continue little-endian 7 bits at a time.
        let mut buf = Vec::new();
        put_vint_u64(&mut buf, 300);
        assert_eq!(buf, vec![0xac, 0x02]);
        // Widest encoding is u64::MAX: nine 0xff then 0x01.
        let mut buf = Vec::new();
        put_vint_u64(&mut buf, u64::MAX);
        assert_eq!(
            buf,
            vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        );
    }

    #[test]
    fn leb_u32_pins_shell_copies() {
        let mut at = 0;
        assert_eq!(leb_u32(&[0x00], &mut at), Some(0));
        assert_eq!(at, 1);
        // Multi-byte value advances past exactly its encoding.
        let mut at = 1;
        assert_eq!(leb_u32(&[0xaa, 0xac, 0x02, 0xbb], &mut at), Some(300));
        assert_eq!(at, 3);
        // Widest in-range encoding is u32::MAX.
        let mut at = 0;
        assert_eq!(
            leb_u32(&[0xff, 0xff, 0xff, 0xff, 0x0f], &mut at),
            Some(u32::MAX)
        );
        assert_eq!(at, 5);
        // Past u32::MAX, truncated, overlong, and empty are None.
        assert_eq!(leb_u32(&[0xff, 0xff, 0xff, 0xff, 0x1f], &mut 0), None);
        assert_eq!(leb_u32(&[0x80], &mut 0), None);
        assert_eq!(leb_u32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], &mut 0), None);
        let mut at = 0;
        assert_eq!(leb_u32(&[], &mut at), None);
        assert_eq!(at, 0);
    }

    #[test]
    fn fnv1a64_pins_image_and_paint_copies() {
        // Empty input is the offset basis.
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
        assert_eq!(fnv1a64(&[0]), 0xaf63_bd4c_8601_b7df);
    }

    #[test]
    fn fnv1a64_seeded_and_hex_pin_mail_calendar_copies() {
        // Seeding with the offset basis equals fnv1a64, and
        // chaining fields equals hashing the concatenation.
        let basis = 0xcbf2_9ce4_8422_2325u64;
        assert_eq!(fnv1a64_seeded(basis, b""), basis);
        assert_eq!(fnv1a64_seeded(basis, b"foobar"), fnv1a64(b"foobar"));
        let chained = fnv1a64_seeded(fnv1a64_seeded(basis, b"from"), &7i64.to_le_bytes());
        assert_eq!(
            chained,
            fnv1a64(&[b"from".as_slice(), &7i64.to_le_bytes()].concat())
        );
        // 16 lowercase hex digits, zero-padded.
        assert_eq!(fnv1a64_hex(b""), "cbf29ce484222325");
        assert_eq!(fnv1a64_hex(b"foobar"), "85944171f73967e8");
    }

    #[test]
    fn fnv1a64_parts_matches_concatenation() {
        // No parts and only-empty parts are the offset basis.
        assert_eq!(fnv1a64_parts([] as [&[u8]; 0]), fnv1a64(b""));
        assert_eq!(fnv1a64_parts([b"".as_slice(), b""]), fnv1a64(b""));
        // Splitting at any boundary keeps the single-slice hash,
        // including the mail body+subject and search
        // head+tail+length shapes.
        assert_eq!(
            fnv1a64_parts([b"foo".as_slice(), b"bar"]),
            fnv1a64(b"foobar")
        );
        assert_eq!(
            fnv1a64_parts([b"body".as_slice(), b"subject", b"from"]),
            fnv1a64(b"bodysubjectfrom")
        );
        let len = 42usize.to_le_bytes();
        assert_eq!(
            fnv1a64_parts([b"head".as_slice(), b"tail", &len]),
            fnv1a64(&[b"headtail".as_slice(), &len].concat())
        );
        // Part order matters, as it did in the chained copies.
        assert_ne!(
            fnv1a64_parts([b"ab".as_slice(), b"c"]),
            fnv1a64_parts([b"c".as_slice(), b"ab"])
        );
    }

    #[test]
    fn splitmix64_next_pins_paint_copies() {
        // Zero state advances by the golden gamma each draw.
        let mut state = 0;
        assert_eq!(splitmix64_next(&mut state), 0xe220_a839_7b1d_cdaf);
        assert_eq!(state, 0x9e37_79b9_7f4a_7c15);
        assert_eq!(splitmix64_next(&mut state), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(state, 0x3c6e_f372_fe94_f82a);
        // A seeded state (paint `new` xors the gamma in) pins
        // the same stream offset by one draw.
        let mut seeded = 0x9e37_79b9_7f4a_7c15;
        assert_eq!(splitmix64_next(&mut seeded), 0x6e78_9e6a_a1b9_65f4);
        assert_eq!(splitmix64_next(&mut seeded), 0x06c4_5d18_8009_454f);
    }

    #[test]
    fn be_uint_pins_xattr_and_startup_binary_copies() {
        assert_eq!(be_uint(&[]), 0);
        assert_eq!(be_uint(&[0x2a]), 0x2a);
        assert_eq!(be_uint(&[0x01, 0x02, 0x03]), 0x01_0203);
        assert_eq!(be_uint(&[0xff; 8]), u64::MAX);
        // A ninth byte shifts the first out, as the copies did.
        assert_eq!(be_uint(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]), 0);
    }

    #[test]
    fn gcd_u64_pins_calculator_copies() {
        assert_eq!(gcd_u64(0, 0), 0);
        assert_eq!(gcd_u64(0, 5), 5);
        assert_eq!(gcd_u64(5, 0), 5);
        assert_eq!(gcd_u64(48, 36), 12);
        assert_eq!(gcd_u64(17, 13), 1);
        assert_eq!(gcd_u64(u64::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn gcd_u128_pins_calculator_copies() {
        assert_eq!(gcd_u128(0, 0), 0);
        assert_eq!(gcd_u128(0, 5), 5);
        assert_eq!(gcd_u128(5, 0), 5);
        assert_eq!(gcd_u128(48, 36), 12);
        assert_eq!(gcd_u128(17, 13), 1);
        assert_eq!(gcd_u128(u128::MAX, u128::MAX), u128::MAX);
    }
}
