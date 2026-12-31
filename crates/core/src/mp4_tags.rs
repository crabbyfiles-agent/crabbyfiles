//! MP4/M4A/MOV (ISO-BMFF) embedded-metadata editing: the
//! iTunes-style `moov/udta/meta/ilst` atoms Explorer's Details
//! pane edits, written from the box structure — no external
//! parser, pure `std`.
//!
//! Field mapping (atom -> [`TagField`]):
//! `©nam` Title, `©ART` Artist (`aART` album-artist read
//! fallback, always preserved), `©alb` Album, `©day` Year,
//! `trkn` Track (binary `0, track, total, 0` u16s), `©gen`
//! Genre (`gnre` ID3v1-index read fallback, dropped when Genre
//! is edited so it cannot resurrect), `©wrt` Composer, `©cmt`
//! Comment (`desc` read fallback, dropped when Comment is
//! edited). Text atoms carry a `data` child (type 1 = UTF-8,
//! type 2 = UTF-16BE; type 0 text from sloppy encoders is read
//! as UTF-8). Unknown atoms (`covr`, `©too`, `----` custom,
//! anything else) are preserved byte-exact, as is every other
//! box in the file.
//!
//! Old QuickTime user-data entries (`©nam` etc. directly under
//! `udta`, no `meta/ilst`) are read as a fallback for fields the
//! `ilst` lacks; editing a field removes its QuickTime entry so
//! the stale copy cannot shadow the new `ilst` value.
//!
//! Rewrites rebuild only the `moov` box (creating
//! `udta/meta(hdlr)/ilst` when absent) and shift `stco`/`co64`
//! chunk offsets that point past the old `moov` by the size
//! delta, so faststart files (moov before mdat) stay playable.
//! Shapes whose absolute offsets cannot be kept honest refuse
//! edits/strips with a typed error instead of guessing:
//! fragmented files (`moof`/`mfra`/`sidx`), `iloc` item
//! locations in the metadata `meta`, chunk offsets pointing
//! inside `moov`, `stco` entries that would overflow u32, and
//! truncated/oversized box walks. Reads stay available for
//! fragmented files. Image brands (AVIF/HEIC family) are not
//! claimed here: their `meta` is a different structure.

use crate::properties::{
    PropertiesError, PropertiesResult, StripOptions, TagEdit, TagField, TagFormat, TagSet,
};

/// Brands whose `meta` box is an image item structure, not
/// iTunes metadata. Detection refuses them so Properties
/// reports "unsupported" instead of misreading the file.
const IMAGE_BRANDS: &[[u8; 4]] = &[
    *b"avif", *b"avis", *b"heic", *b"heix", *b"hevc", *b"hevx", *b"heim", *b"heis", *b"hevm",
    *b"hevs", *b"mif1", *b"mif2", *b"msf1", *b"miaf",
];

/// Cap on boxes walked at one level: a hostile file must not
/// turn a tag read into an unbounded loop. Real files have a
/// handful of top-level boxes and at most thousands of atoms.
const MAX_BOXES_PER_LEVEL: usize = 65_536;
/// Cap on one text atom's decoded value, mirroring the other
/// formats' value bound with slack for UTF-16.
const MAX_TEXT_BYTES: usize = 64 * 1024;

/// True when `data` is an ISO-BMFF file this module handles:
/// an `ftyp` box at offset 4 whose major brand is not an
/// image brand.
pub(crate) fn is_mp4(data: &[u8]) -> bool {
    data.len() >= 12 && &data[4..8] == b"ftyp" && !IMAGE_BRANDS.iter().any(|b| b == &data[8..12])
}

fn invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(format!("MP4: {}", msg.into()))
}

fn unsupported(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Unsupported(format!("MP4: {}", msg.into()))
}

#[derive(Debug, Clone, Copy)]
struct BoxRef {
    start: usize,
    header: usize,
    size: usize,
    kind: [u8; 4],
}

impl BoxRef {
    fn body(&self) -> (usize, usize) {
        (self.start + self.header, self.start + self.size)
    }
    fn end(&self) -> usize {
        self.start + self.size
    }
}

/// Strict box walk of `data[start..end]`: every box must fit,
/// sizes must cover their header, and no partial trailing
/// bytes may remain. `size == 0` extends to `end` (the
/// top-level `mdat` convention); `size == 1` is the 64-bit
/// largesize form.
fn parse_boxes(data: &[u8], start: usize, end: usize) -> PropertiesResult<Vec<BoxRef>> {
    let mut boxes = Vec::new();
    let mut pos = start;
    while pos < end {
        if end - pos < 8 {
            return Err(invalid(format!(
                "{} trailing byte(s) after last box",
                end - pos
            )));
        }
        let size32 = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        let (header, size) = if size32 == 1 {
            if end - pos < 16 {
                return Err(invalid("truncated largesize box header"));
            }
            let large = u64::from_be_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            let size = usize::try_from(large)
                .map_err(|_| invalid("box largesize exceeds addressable memory"))?;
            (16usize, size)
        } else if size32 == 0 {
            (8usize, end - pos)
        } else {
            (8usize, size32)
        };
        if size < header {
            return Err(invalid(format!(
                "box {} declares size {size} smaller than its header",
                String::from_utf8_lossy(&kind)
            )));
        }
        if size > end - pos {
            return Err(invalid(format!(
                "box {} at {pos} overruns its container",
                String::from_utf8_lossy(&kind)
            )));
        }
        boxes.push(BoxRef {
            start: pos,
            header,
            size,
            kind,
        });
        if boxes.len() > MAX_BOXES_PER_LEVEL {
            return Err(invalid("too many boxes at one level"));
        }
        pos += size;
    }
    Ok(boxes)
}

fn find_box<'a>(boxes: &'a [BoxRef], kind: &[u8; 4]) -> Option<&'a BoxRef> {
    boxes.iter().find(|b| &b.kind == kind)
}

/// The atom kind written for a field.
fn atom_for(field: TagField) -> [u8; 4] {
    match field {
        TagField::Title => [0xA9, b'n', b'a', b'm'],
        TagField::Artist => [0xA9, b'A', b'R', b'T'],
        TagField::Album => [0xA9, b'a', b'l', b'b'],
        TagField::Year => [0xA9, b'd', b'a', b'y'],
        TagField::Track => *b"trkn",
        TagField::Genre => [0xA9, b'g', b'e', b'n'],
        TagField::Composer => [0xA9, b'w', b'r', b't'],
        TagField::Comment => [0xA9, b'c', b'm', b't'],
    }
}

/// Which field an `ilst` atom feeds on read, including the
/// read-fallback aliases. `aART` is deliberately absent: it is
/// handled as an Artist fallback only when `©ART` is missing,
/// and is never dropped by an Artist edit.
fn field_for_atom(kind: &[u8; 4]) -> Option<TagField> {
    match kind {
        [0xA9, b'n', b'a', b'm'] => Some(TagField::Title),
        [0xA9, b'A', b'R', b'T'] => Some(TagField::Artist),
        [0xA9, b'a', b'l', b'b'] => Some(TagField::Album),
        [0xA9, b'd', b'a', b'y'] => Some(TagField::Year),
        b"trkn" => Some(TagField::Track),
        [0xA9, b'g', b'e', b'n'] | b"gnre" => Some(TagField::Genre),
        [0xA9, b'w', b'r', b't'] => Some(TagField::Composer),
        [0xA9, b'c', b'm', b't'] | b"desc" => Some(TagField::Comment),
        _ => None,
    }
}

/// Atoms dropped when `field` is edited, beyond the field's own
/// atom: stale aliases that would otherwise resurrect the old
/// value on a later read.
fn alias_atoms_for(field: TagField) -> &'static [[u8; 4]] {
    const GNRE: [[u8; 4]; 1] = [*b"gnre"];
    const DESC: [[u8; 4]; 1] = [*b"desc"];
    match field {
        TagField::Genre => &GNRE,
        TagField::Comment => &DESC,
        _ => &[],
    }
}

/// ID3v1 genre names; `gnre` stores index + 1 into this list
/// (0 means "none"). 0-125 are the original ID3v1 list,
/// 126-147 the Winamp extensions.
const ID3V1_GENRES: &str = "Blues|Classic Rock|Country|Dance|Disco|Funk|Grunge|Hip-Hop|Jazz|Metal|New Age|Oldies|Other|Pop|R&B|Rap|Reggae|Rock|Techno|Industrial|Alternative|Ska|Death Metal|Pranks|Soundtrack|Euro-Techno|Ambient|Trip-Hop|Vocal|Jazz+Funk|Fusion|Trance|Classical|Instrumental|Acid|House|Game|Sound Clip|Gospel|Noise|AlternRock|Bass|Soul|Punk|Space|Meditative|Instrumental Pop|Instrumental Rock|Ethnic|Gothic|Darkwave|Techno-Industrial|Electronic|Pop-Folk|Eurodance|Dream|Southern Rock|Comedy|Cult|Gangsta|Top 40|Christian Rap|Pop/Funk|Jungle|Native American|Cabaret|New Wave|Psychadelic|Rave|Showtunes|Trailer|Lo-Fi|Tribal|Acid Punk|Acid Jazz|Polka|Retro|Musical|Rock & Roll|Hard Rock|Folk|Folk-Rock|National Folk|Swing|Fast Fusion|Bebob|Latin|Revival|Celtic|Bluegrass|Avantgarde|Gothic Rock|Progressive Rock|Psychedelic Rock|Symphonic Rock|Slow Rock|Big Band|Chorus|Easy Listening|Acoustic|Humour|Speech|Chanson|Opera|Chamber Music|Sonata|Symphony|Booty Bass|Primus|Porn Groove|Satire|Slow Jam|Club|Tango|Samba|Folklore|Ballad|Power Ballad|Rhythmic Soul|Freestyle|Duet|Punk Rock|Drum Solo|Acapella|Euro-House|Dance Hall|Goa|Drum & Bass|Club-House|Hardcore|Terror|Indie|BritPop|Negerpunk|Polsk Punk|Beat|Christian Gangsta Rap|Heavy Metal|Black Metal|Crossover|Contemporary Christian|Christian Rock|Merengue|Salsa|Thrash Metal|Anime|JPop|Synthpop";

fn genre_name(index_plus_one: u16) -> Option<&'static str> {
    if index_plus_one == 0 {
        return None;
    }
    ID3V1_GENRES.split('|').nth((index_plus_one - 1) as usize)
}

/// Decode a `data` atom body: type u32 + locale u32 + payload.
fn decode_data_atom(body: &[u8], kind: &[u8; 4]) -> Option<String> {
    if body.len() < 8 {
        return None;
    }
    let data_type = u32::from_be_bytes(body[0..4].try_into().unwrap());
    let payload = &body[8..];
    if payload.len() > MAX_TEXT_BYTES && kind != b"trkn" && kind != b"gnre" {
        return None;
    }
    match kind {
        b"trkn" => {
            // 0, track, total, 0 as big-endian u16s; short
            // payloads from sloppy encoders still name a track.
            if payload.len() < 4 {
                return None;
            }
            let track = u16::from_be_bytes(payload[2..4].try_into().unwrap());
            if track == 0 {
                return None;
            }
            let total = if payload.len() >= 6 {
                u16::from_be_bytes(payload[4..6].try_into().unwrap())
            } else {
                0
            };
            if total > 0 {
                Some(format!("{track}/{total}"))
            } else {
                Some(track.to_string())
            }
        }
        b"gnre" => {
            if payload.len() < 2 {
                return None;
            }
            let index = u16::from_be_bytes(payload[0..2].try_into().unwrap());
            genre_name(index).map(str::to_string)
        }
        _ => match data_type {
            // 1 = UTF-8. 0 = implicit: text atoms from sloppy
            // encoders carry UTF-8 anyway; read it as such.
            0 | 1 => {
                let text = std::str::from_utf8(payload).ok()?;
                let text = text.trim_end_matches('\0').trim();
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }
            // 2 = UTF-16BE, BOM optional.
            2 => {
                let payload = payload.strip_prefix(&[0xFE, 0xFF]).unwrap_or(payload);
                if payload.len() % 2 != 0 {
                    return None;
                }
                let units: Vec<u16> = payload
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                let text = String::from_utf16(&units).ok()?;
                let text = text.trim_end_matches('\0').trim();
                if text.is_empty() {
                    None
                } else {
                    Some(text.to_string())
                }
            }
            _ => None,
        },
    }
}

/// Decode a QuickTime user-data entry body (text directly in
/// the box, optionally prefixed by u16 length + u16 language).
fn decode_qt_entry(body: &[u8]) -> Option<String> {
    if body.is_empty() || body.len() > MAX_TEXT_BYTES {
        return None;
    }
    let mut payload = body;
    if body.len() >= 4 {
        let declared = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
        if declared == body.len() - 4 && declared > 0 {
            payload = &body[4..];
        }
    }
    if let Some(rest) = payload.strip_prefix(&[0xFE, 0xFF]) {
        if rest.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16(&units).ok()?;
        let text = text.trim_end_matches('\0').trim();
        return if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
    }
    let text = std::str::from_utf8(payload).ok()?;
    let text = text.trim_end_matches('\0').trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

/// Locate the primary metadata `meta` box: `moov/udta/meta`
/// first, then a direct `moov/meta`. Returns the `meta` box
/// and whether it sits under `udta`.
fn primary_meta(data: &[u8], moov: &BoxRef) -> PropertiesResult<Option<(BoxRef, bool)>> {
    let (ms, me) = moov.body();
    let children = parse_boxes(data, ms, me)?;
    if let Some(udta) = find_box(&children, b"udta") {
        let (us, ue) = udta.body();
        let udta_children = parse_boxes(data, us, ue)?;
        if let Some(meta) = find_box(&udta_children, b"meta") {
            return Ok(Some((*meta, true)));
        }
    }
    if let Some(meta) = find_box(&children, b"meta") {
        return Ok(Some((*meta, false)));
    }
    Ok(None)
}

/// Children of a `meta` box (a full box: 4 bytes of
/// version/flags precede the child boxes).
fn meta_children(data: &[u8], meta: &BoxRef) -> PropertiesResult<Vec<BoxRef>> {
    let (ms, me) = meta.body();
    if me - ms < 4 {
        return Err(invalid("meta box shorter than its full-box header"));
    }
    parse_boxes(data, ms + 4, me)
}

/// First value per field from an `ilst`, in atom order, with
/// `aART` filling Artist only when `©ART` is absent.
fn ilst_fields(data: &[u8], ilst: &BoxRef) -> PropertiesResult<Vec<(TagField, String)>> {
    let (is, ie) = ilst.body();
    let atoms = parse_boxes(data, is, ie)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    let mut album_artist: Option<String> = None;
    for atom in &atoms {
        let (as_, ae) = atom.body();
        let children = match parse_boxes(data, as_, ae) {
            Ok(c) => c,
            Err(_) => continue, // malformed atom: skip on read
        };
        let Some(data_box) = find_box(&children, b"data") else {
            continue;
        };
        let (ds, de) = data_box.body();
        let Some(value) = decode_data_atom(&data[ds..de], &atom.kind) else {
            continue;
        };
        if &atom.kind == b"aART" {
            if album_artist.is_none() {
                album_artist = Some(value);
            }
            continue;
        }
        if let Some(field) = field_for_atom(&atom.kind) {
            if !fields.iter().any(|(f, _)| *f == field) {
                fields.push((field, value));
            }
        }
    }
    if !fields.iter().any(|(f, _)| *f == TagField::Artist) {
        if let Some(value) = album_artist {
            fields.push((TagField::Artist, value));
        }
    }
    Ok(fields)
}

/// QuickTime `udta` direct entries as field fallbacks.
fn qt_udta_fields(data: &[u8], moov: &BoxRef) -> Vec<(TagField, String)> {
    let mut fields = Vec::new();
    let (ms, me) = moov.body();
    let Ok(children) = parse_boxes(data, ms, me) else {
        return fields;
    };
    let Some(udta) = find_box(&children, b"udta") else {
        return fields;
    };
    let (us, ue) = udta.body();
    let Ok(entries) = parse_boxes(data, us, ue) else {
        return fields;
    };
    for entry in &entries {
        if let Some(field) = field_for_atom(&entry.kind) {
            if fields.iter().any(|(f, _)| *f == field) {
                continue;
            }
            let (es, ee) = entry.body();
            if let Some(value) = decode_qt_entry(&data[es..ee]) {
                fields.push((field, value));
            }
        }
    }
    fields
}

fn collect_fields(data: &[u8]) -> PropertiesResult<Vec<(TagField, String)>> {
    let top = parse_boxes(data, 0, data.len())?;
    let Some(moov) = find_box(&top, b"moov") else {
        return Ok(Vec::new());
    };
    let mut fields = Vec::new();
    if let Some((meta, _)) = primary_meta(data, moov)? {
        let children = meta_children(data, &meta)?;
        if let Some(ilst) = find_box(&children, b"ilst") {
            fields = ilst_fields(data, ilst)?;
        }
    }
    for (field, value) in qt_udta_fields(data, moov) {
        if !fields.iter().any(|(f, _)| *f == field) {
            fields.push((field, value));
        }
    }
    // Stable field order for the Details pane, like the other
    // formats' TagSet.
    const ORDER: [TagField; 8] = [
        TagField::Title,
        TagField::Artist,
        TagField::Album,
        TagField::Year,
        TagField::Track,
        TagField::Genre,
        TagField::Composer,
        TagField::Comment,
    ];
    fields.sort_by_key(|(f, _)| ORDER.iter().position(|o| o == f).unwrap_or(usize::MAX));
    Ok(fields)
}

pub(crate) fn read_mp4_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    Ok(TagSet {
        format: TagFormat::Mp4,
        fields: collect_fields(data)?,
    })
}

/// Lenient fields for the preview pane: never an error, and
/// only when the `moov` sits inside the bounded head the
/// preview already holds (a moov-at-end file simply shows no
/// tags there; Properties reads the whole file).
pub(crate) fn mp4_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    if !is_mp4(data) {
        return Vec::new();
    }
    collect_fields(data).unwrap_or_default()
}

fn build_box(kind: &[u8; 4], body: &[u8]) -> PropertiesResult<Vec<u8>> {
    let size = 8usize
        .checked_add(body.len())
        .filter(|s| *s <= u32::MAX as usize)
        .ok_or_else(|| invalid("rebuilt box exceeds the 32-bit size field"))?;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&(size as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    Ok(out)
}

fn build_atom(field: TagField, value: &str) -> PropertiesResult<Vec<u8>> {
    let mut data_body = Vec::new();
    if field == TagField::Track {
        // Validated as N or N/M upstream; both must fit u16.
        let mut parts = value.split('/');
        let track: u32 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| invalid(format!("track {value:?} is not a number")))?;
        let total: u32 = match parts.next() {
            Some(p) => p
                .parse()
                .map_err(|_| invalid(format!("track total {p:?} is not a number")))?,
            None => 0,
        };
        if track == 0 || track > u16::MAX as u32 || total > u16::MAX as u32 {
            return Err(invalid(format!(
                "track {value:?} does not fit the trkn atom (1-65535)"
            )));
        }
        data_body.extend_from_slice(&0u32.to_be_bytes()); // type 0 = implicit/binary
        data_body.extend_from_slice(&0u32.to_be_bytes()); // locale
        data_body.extend_from_slice(&0u16.to_be_bytes());
        data_body.extend_from_slice(&(track as u16).to_be_bytes());
        data_body.extend_from_slice(&(total as u16).to_be_bytes());
        data_body.extend_from_slice(&0u16.to_be_bytes());
    } else {
        data_body.extend_from_slice(&1u32.to_be_bytes()); // type 1 = UTF-8
        data_body.extend_from_slice(&0u32.to_be_bytes()); // locale
        data_body.extend_from_slice(value.as_bytes());
    }
    build_box(&atom_for(field), &build_box(b"data", &data_body)?)
}

/// A fresh `meta` box: full-box header, an `hdlr` naming the
/// `mdir` handler iTunes metadata requires, and the `ilst`.
fn build_meta(ilst_body: &[u8]) -> PropertiesResult<Vec<u8>> {
    let mut hdlr_body = Vec::new();
    hdlr_body.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    hdlr_body.extend_from_slice(&0u32.to_be_bytes()); // pre_defined
    hdlr_body.extend_from_slice(b"mdir");
    hdlr_body.extend_from_slice(&[0u8; 12]); // reserved
    hdlr_body.push(0); // empty handler name, NUL-terminated
    let mut meta_body = Vec::new();
    meta_body.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    meta_body.extend_from_slice(&build_box(b"hdlr", &hdlr_body)?);
    meta_body.extend_from_slice(&build_box(b"ilst", ilst_body)?);
    build_box(b"meta", &meta_body)
}

enum Transform<'a> {
    Edits(&'a [TagEdit]),
    Strip(StripOptions),
}

/// Rebuild `data` with the transform applied. Only the `moov`
/// box changes (plus a same-size `free` replacement for a
/// top-level XMP `uuid` on strip); chunk offsets past the old
/// `moov` shift by the `moov` size delta.
fn rebuild(
    data: &[u8],
    transform: &Transform,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    let top = parse_boxes(data, 0, data.len())?;
    let moovs: Vec<&BoxRef> = top.iter().filter(|b| &b.kind == b"moov").collect();
    if moovs.len() > 1 {
        return Err(unsupported("multiple moov boxes; refusing to guess"));
    }
    let Some(moov) = moovs.first().copied() else {
        return Err(unsupported("no moov box; nothing to attach metadata to"));
    };
    for kind in [b"moof", b"mfra", b"sidx"] {
        if find_box(&top, kind).is_some() {
            return Err(unsupported(format!(
                "fragmented MP4 ({} box) carries absolute offsets a tag rewrite cannot keep honest",
                String::from_utf8_lossy(kind)
            )));
        }
    }

    // Which fields lose their atoms, and which new atoms land.
    let (drop_fields, new_atoms): (Vec<TagField>, Vec<Vec<u8>>) = match transform {
        Transform::Edits(edits) => {
            let mut atoms = Vec::new();
            for edit in *edits {
                if let Some(value) = &edit.value {
                    atoms.push(build_atom(edit.field, value)?);
                }
            }
            (edits.iter().map(|e| e.field).collect(), atoms)
        }
        Transform::Strip(options) => {
            if options.all_tags {
                (
                    vec![
                        TagField::Title,
                        TagField::Artist,
                        TagField::Album,
                        TagField::Year,
                        TagField::Track,
                        TagField::Genre,
                        TagField::Composer,
                        TagField::Comment,
                    ],
                    Vec::new(),
                )
            } else if options.comments {
                (vec![TagField::Comment], Vec::new())
            } else {
                // EXIF-only: handled by the XMP uuid replacement
                // below; ilst atoms are not EXIF.
                (Vec::new(), Vec::new())
            }
        }
    };
    let strip_all = matches!(transform, Transform::Strip(o) if o.all_tags);
    let strip_xmp = matches!(transform, Transform::Strip(o) if o.all_tags || o.exif);

    let drop_atom = |kind: &[u8; 4]| -> bool {
        if strip_all {
            return true; // whole ilst goes
        }
        drop_fields
            .iter()
            .any(|f| &atom_for(*f) == kind || alias_atoms_for(*f).contains(kind))
    };

    // Rebuild the ilst body from the existing primary meta.
    let primary = primary_meta(data, moov)?;
    let mut ilst_body: Vec<u8> = Vec::new();
    let mut had_ilst = false;
    let mut dropped_atoms = 0usize;
    if let Some((meta, _)) = &primary {
        let children = meta_children(data, meta)?;
        if find_box(&children, b"iloc").is_some() {
            return Err(unsupported(
                "meta carries iloc item locations; refusing to shift them",
            ));
        }
        if let Some(ilst) = find_box(&children, b"ilst") {
            had_ilst = true;
            let (is, ie) = ilst.body();
            for atom in parse_boxes(data, is, ie)? {
                if drop_atom(&atom.kind) {
                    dropped_atoms += 1;
                } else {
                    ilst_body.extend_from_slice(&data[atom.start..atom.end()]);
                }
            }
        }
    }
    for atom in &new_atoms {
        ilst_body.extend_from_slice(atom);
    }

    // Nothing to change: byte-identical return, so strip on a
    // tagless file is an honest no-op (and never creates
    // metadata just to remove it).
    let qt_present = {
        let fields = qt_udta_fields(data, moov);
        fields.iter().any(|(f, _)| drop_fields.contains(f))
    };
    let xmp_uuid = top
        .iter()
        .find(|b| &b.kind == b"uuid" && is_xmp_uuid(data, b));
    if new_atoms.is_empty()
        && dropped_atoms == 0
        && !qt_present
        && !(strip_xmp && xmp_uuid.is_some())
    {
        return Ok(data.to_vec());
    }
    if strip_all && had_ilst && dropped_atoms > 0 {
        removed.push(format!("MP4 ilst metadata ({dropped_atoms} atoms)"));
    } else if matches!(transform, Transform::Strip(o) if o.comments) && dropped_atoms > 0 {
        removed.push("MP4 comment atom".to_string());
    }

    // Rebuild moov children: patch the primary meta in place,
    // drop QuickTime entries for dropped fields, create
    // udta/meta/ilst when absent and there is something to add.
    let (ms, me) = moov.body();
    let moov_children = parse_boxes(data, ms, me)?;
    let mut new_moov_body: Vec<u8> = Vec::new();
    let mut meta_done = false;
    let mut udta_seen = false;
    for child in &moov_children {
        match &child.kind {
            b"udta" => {
                udta_seen = true;
                let (us, ue) = child.body();
                let mut udta_body: Vec<u8> = Vec::new();
                for entry in parse_boxes(data, us, ue)? {
                    if &entry.kind == b"meta" && primary.map(|(_, under)| under) == Some(true) {
                        udta_body
                            .extend_from_slice(&rebuild_meta(data, &entry, &ilst_body, strip_all)?);
                        meta_done = true;
                    } else if is_qt_entry_for(&entry.kind, &drop_fields) {
                        if matches!(transform, Transform::Strip(_)) {
                            removed.push(format!(
                                "QuickTime {} user-data entry",
                                String::from_utf8_lossy(&entry.kind)
                            ));
                        }
                        // dropped
                    } else {
                        udta_body.extend_from_slice(&data[entry.start..entry.end()]);
                    }
                }
                if !meta_done && primary.is_none() && !new_atoms.is_empty() {
                    udta_body.extend_from_slice(&build_meta(&ilst_body)?);
                    meta_done = true;
                }
                new_moov_body.extend_from_slice(&build_box(b"udta", &udta_body)?);
            }
            b"meta" if primary.map(|(_, under)| under) == Some(false) => {
                new_moov_body.extend_from_slice(&rebuild_meta(data, child, &ilst_body, strip_all)?);
                meta_done = true;
            }
            _ => new_moov_body.extend_from_slice(&data[child.start..child.end()]),
        }
    }
    if !meta_done {
        if new_atoms.is_empty() {
            // Strip with only a QuickTime entry or XMP uuid to
            // remove: no metadata structure to create.
        } else if !udta_seen {
            let udta = build_box(b"udta", &build_meta(&ilst_body)?)?;
            new_moov_body.extend_from_slice(&udta);
        } else {
            return Err(invalid("metadata location vanished during rebuild"));
        }
    }
    let mut new_moov = build_box(b"moov", &new_moov_body)?;
    let delta = new_moov.len() as i64 - moov.size as i64;
    if delta != 0 {
        patch_chunk_offsets(&mut new_moov, moov.end(), delta)?;
    }

    let mut out = Vec::with_capacity(data.len());
    for b in &top {
        if b.start == moov.start {
            out.extend_from_slice(&new_moov);
        } else if strip_xmp && &b.kind == b"uuid" && is_xmp_uuid(data, b) {
            // Same-size free box: the XMP payload is gone and
            // no offset in the file moves.
            let mut free = build_box(b"free", &vec![0u8; b.size - 8])?;
            free.truncate(b.size);
            out.extend_from_slice(&free);
            removed.push("MP4 XMP uuid box".to_string());
        } else {
            out.extend_from_slice(&data[b.start..b.end()]);
        }
    }
    Ok(out)
}

/// Rebuild an existing `meta`, replacing (or, on all-tags
/// strip, removing) its `ilst` and preserving every other
/// child byte-exact.
fn rebuild_meta(
    data: &[u8],
    meta: &BoxRef,
    ilst_body: &[u8],
    strip_all: bool,
) -> PropertiesResult<Vec<u8>> {
    let (ms, _) = meta.body();
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&data[ms..ms + 4]); // version/flags
    let mut ilst_done = false;
    for child in meta_children(data, meta)? {
        if &child.kind == b"ilst" {
            ilst_done = true;
            if !strip_all {
                body.extend_from_slice(&build_box(b"ilst", ilst_body)?);
            }
        } else {
            body.extend_from_slice(&data[child.start..child.end()]);
        }
    }
    if !ilst_done && !strip_all {
        body.extend_from_slice(&build_box(b"ilst", ilst_body)?);
    }
    build_box(b"meta", &body)
}

fn is_qt_entry_for(kind: &[u8; 4], fields: &[TagField]) -> bool {
    fields.iter().any(|f| &atom_for(*f) == kind)
        || (fields.contains(&TagField::Comment) && kind == b"desc")
}

/// The XMP packet uuid (BE7ACFCB-97A9-42E8-9C71-999491E3AFAC).
fn is_xmp_uuid(data: &[u8], b: &BoxRef) -> bool {
    const XMP_UUID: [u8; 16] = [
        0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF,
        0xAC,
    ];
    b.size >= 8 + 16 && data[b.start + 8..b.start + 24] == XMP_UUID
}

/// Shift `stco`/`co64` entries in the rebuilt `moov` that
/// pointed past the old `moov` end by `delta`. Entries before
/// the old `moov` are untouched; entries inside it are
/// corrupt and refuse the rewrite.
fn patch_chunk_offsets(
    new_moov: &mut [u8],
    old_moov_end: usize,
    delta: i64,
) -> PropertiesResult<()> {
    fn walk(
        buf: &mut [u8],
        start: usize,
        end: usize,
        depth: usize,
        old_moov_end: usize,
        delta: i64,
    ) -> PropertiesResult<()> {
        if depth > 8 {
            return Ok(());
        }
        let boxes = parse_boxes(buf, start, end)?;
        for b in boxes {
            let (bs, be) = b.body();
            match &b.kind {
                b"stco" | b"co64" => {
                    if be - bs < 8 {
                        return Err(invalid("truncated chunk-offset box"));
                    }
                    let count =
                        u32::from_be_bytes(buf[bs + 4..bs + 8].try_into().unwrap()) as usize;
                    let width = if &b.kind == b"stco" { 4 } else { 8 };
                    if count > (be - bs - 8) / width {
                        return Err(invalid("chunk-offset count overruns its box"));
                    }
                    for i in 0..count {
                        let at = bs + 8 + i * width;
                        let entry: u64 = if width == 4 {
                            u32::from_be_bytes(buf[at..at + 4].try_into().unwrap()) as u64
                        } else {
                            u64::from_be_bytes(buf[at..at + 8].try_into().unwrap())
                        };
                        let shifted = shift_entry(entry, old_moov_end, delta)?;
                        if width == 4 {
                            let v = u32::try_from(shifted).map_err(|_| {
                                unsupported(
                                    "stco chunk offset would overflow 32 bits after the tag rewrite",
                                )
                            })?;
                            buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
                        } else {
                            buf[at..at + 8].copy_from_slice(&shifted.to_be_bytes());
                        }
                    }
                }
                b"moov" | b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => {
                    walk(buf, bs, be, depth + 1, old_moov_end, delta)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    // Entries are absolute file offsets; the threshold is the
    // old moov end. Entries inside the old moov were already
    // refused by `check_entries_not_inside_moov`.
    walk(new_moov, 8, new_moov.len(), 0, old_moov_end, delta)
}

fn shift_entry(entry: u64, old_moov_end: usize, delta: i64) -> PropertiesResult<u64> {
    if entry >= old_moov_end as u64 {
        let shifted = entry as i128 + delta as i128;
        if shifted < 0 {
            return Err(invalid("chunk offset would move before the file start"));
        }
        Ok(shifted as u64)
    } else {
        // Before the old moov end: either genuinely before the
        // moov (mdat-first files; untouched) or inside it
        // (corrupt). The caller distinguishes via
        // `check_entries_not_inside_moov` on the old bytes
        // before rebuilding, so here it is simply untouched.
        Ok(entry)
    }
}

/// Refuse when any chunk offset points inside the old `moov`
/// span: media data never lives there, so the file is corrupt
/// or carries an offset scheme this rewrite cannot model.
fn check_entries_not_inside_moov(data: &[u8], moov: &BoxRef) -> PropertiesResult<()> {
    fn walk(
        data: &[u8],
        start: usize,
        end: usize,
        depth: usize,
        moov: &BoxRef,
    ) -> PropertiesResult<()> {
        if depth > 8 {
            return Ok(());
        }
        for b in parse_boxes(data, start, end)? {
            let (bs, be) = b.body();
            match &b.kind {
                b"stco" | b"co64" => {
                    if be - bs < 8 {
                        return Err(invalid("truncated chunk-offset box"));
                    }
                    let count =
                        u32::from_be_bytes(data[bs + 4..bs + 8].try_into().unwrap()) as usize;
                    let width = if &b.kind == b"stco" { 4 } else { 8 };
                    if count > (be - bs - 8) / width {
                        return Err(invalid("chunk-offset count overruns its box"));
                    }
                    for i in 0..count {
                        let at = bs + 8 + i * width;
                        let entry: u64 = if width == 4 {
                            u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as u64
                        } else {
                            u64::from_be_bytes(data[at..at + 8].try_into().unwrap())
                        };
                        if entry >= moov.start as u64 && entry < moov.end() as u64 {
                            return Err(unsupported(
                                "chunk offset points inside moov; refusing to rewrite",
                            ));
                        }
                    }
                }
                b"trak" | b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => {
                    walk(data, bs, be, depth + 1, moov)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    let (ms, me) = moov.body();
    walk(data, ms, me, 0, moov)
}

pub(crate) fn edit_mp4(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let top = parse_boxes(data, 0, data.len())?;
    if let Some(moov) = find_box(&top, b"moov") {
        check_entries_not_inside_moov(data, moov)?;
    }
    let mut removed = Vec::new();
    rebuild(data, &Transform::Edits(edits), &mut removed)
}

pub(crate) fn strip_mp4(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    let top = parse_boxes(data, 0, data.len())?;
    if let Some(moov) = find_box(&top, b"moov") {
        check_entries_not_inside_moov(data, moov)?;
    }
    rebuild(data, &Transform::Strip(options), removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::properties::{edit_tags, read_tags, strip_metadata, TagEditOptions};

    fn bx(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        build_box(kind, body).unwrap()
    }

    fn text_atom(kind: &[u8; 4], value: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(value.as_bytes());
        bx(kind, &bx(b"data", &body))
    }

    fn ftyp(brand: &[u8; 4]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(brand);
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(b"isomiso2");
        bx(b"ftyp", &body)
    }

    /// stbl with one stco entry pointing at `chunk_at`.
    fn trak_with_stco(chunk_at: u32) -> Vec<u8> {
        let mut stco_body = Vec::new();
        stco_body.extend_from_slice(&0u32.to_be_bytes());
        stco_body.extend_from_slice(&1u32.to_be_bytes());
        stco_body.extend_from_slice(&chunk_at.to_be_bytes());
        let stbl = bx(b"stbl", &bx(b"stco", &stco_body));
        let minf = bx(b"minf", &stbl);
        let mdia = bx(b"mdia", &minf);
        bx(b"trak", &mdia)
    }

    fn meta_with_ilst(atoms: &[Vec<u8>]) -> Vec<u8> {
        let ilst_body: Vec<u8> = atoms.concat();
        build_meta(&ilst_body).unwrap()
    }

    /// ftyp + moov(trak(stco->mdat), udta/meta/ilst) + mdat,
    /// with the stco entry correctly pointing into mdat.
    fn faststart_fixture(atoms: &[Vec<u8>]) -> Vec<u8> {
        let udta = bx(b"udta", &meta_with_ilst(atoms));
        // Two passes: chunk offset depends on moov size, which
        // does not depend on the offset value itself.
        let moov_len = bx(b"moov", &[trak_with_stco(0), udta.clone()].concat()).len();
        let mdat_at = ftyp(b"M4A ").len() + moov_len;
        let trak = trak_with_stco((mdat_at + 8) as u32);
        let moov = bx(b"moov", &[trak, udta].concat());
        let mut out = ftyp(b"M4A ");
        out.extend_from_slice(&moov);
        out.extend_from_slice(&bx(b"mdat", b"AUDIOBYTES"));
        out
    }

    fn stco_entry(data: &[u8]) -> u32 {
        // Fixture layout: find the stco box by scan.
        let pos = data
            .windows(4)
            .position(|w| w == b"stco")
            .expect("stco present");
        u32::from_be_bytes(data[pos + 12..pos + 16].try_into().unwrap())
    }

    #[test]
    fn read_ilst_fields_and_fallbacks() {
        let mut trkn_body = Vec::new();
        trkn_body.extend_from_slice(&0u32.to_be_bytes());
        trkn_body.extend_from_slice(&0u32.to_be_bytes());
        trkn_body.extend_from_slice(&[0, 0, 0, 3, 0, 10, 0, 0]);
        let mut gnre_body = Vec::new();
        gnre_body.extend_from_slice(&0u32.to_be_bytes());
        gnre_body.extend_from_slice(&0u32.to_be_bytes());
        gnre_body.extend_from_slice(&18u16.to_be_bytes()); // 17 = Rock, stored +1
        let data = faststart_fixture(&[
            text_atom(&[0xA9, b'n', b'a', b'm'], "Blue Suede"),
            text_atom(b"aART", "Album Artist"),
            bx(b"trkn", &bx(b"data", &trkn_body)),
            bx(b"gnre", &bx(b"data", &gnre_body)),
            text_atom(&[0xA9, b't', b'o', b'o'], "Some Encoder"),
        ]);
        let tags = read_mp4_tags(&data).unwrap();
        assert_eq!(tags.format, TagFormat::Mp4);
        assert_eq!(tags.get(TagField::Title), Some("Blue Suede"));
        assert_eq!(tags.get(TagField::Artist), Some("Album Artist"));
        assert_eq!(tags.get(TagField::Track), Some("3/10"));
        assert_eq!(tags.get(TagField::Genre), Some("Rock"));
        assert_eq!(tags.get(TagField::Album), None);
    }

    #[test]
    fn edit_shifts_chunk_offsets_and_preserves_unknown_atoms() {
        let data = faststart_fixture(&[
            text_atom(&[0xA9, b'n', b'a', b'm'], "Old"),
            text_atom(&[0xA9, b't', b'o', b'o'], "KeepMe"),
        ]);
        let old_chunk = stco_entry(&data) as usize;
        assert_eq!(&data[old_chunk..old_chunk + 10], b"AUDIOBYTES");
        let out = edit_mp4(
            &data,
            &[
                TagEdit::set(TagField::Title, "A Considerably Longer Title"),
                TagEdit::set(TagField::Artist, "The Artist"),
                TagEdit::set(TagField::Track, "7/12"),
            ],
        )
        .unwrap();
        let new_chunk = stco_entry(&out) as usize;
        assert_eq!(&out[new_chunk..new_chunk + 10], b"AUDIOBYTES");
        assert!(new_chunk > old_chunk, "moov grew, chunk must shift");
        let tags = read_mp4_tags(&out).unwrap();
        assert_eq!(
            tags.get(TagField::Title),
            Some("A Considerably Longer Title")
        );
        assert_eq!(tags.get(TagField::Artist), Some("The Artist"));
        assert_eq!(tags.get(TagField::Track), Some("7/12"));
        // Unknown atom preserved byte-exact.
        assert!(out.windows(6).any(|w| w == b"KeepMe"));
        // Shrinking back shifts offsets down again.
        let out2 = edit_mp4(&out, &[TagEdit::remove(TagField::Title)]).unwrap();
        let chunk2 = stco_entry(&out2) as usize;
        assert_eq!(&out2[chunk2..chunk2 + 10], b"AUDIOBYTES");
        assert_eq!(read_mp4_tags(&out2).unwrap().get(TagField::Title), None);
    }

    #[test]
    fn edit_creates_metadata_when_absent_mdat_first() {
        // mdat before moov: chunk offsets point before moov and
        // must not move when moov grows.
        let mut out = ftyp(b"isom");
        let mdat_at = out.len();
        out.extend_from_slice(&bx(b"mdat", b"VIDEOBYTES"));
        let trak = trak_with_stco((mdat_at + 8) as u32);
        out.extend_from_slice(&bx(b"moov", &trak));
        let edited = edit_mp4(&out, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        assert_eq!(stco_entry(&edited) as usize, mdat_at + 8);
        assert_eq!(
            read_mp4_tags(&edited).unwrap().get(TagField::Title),
            Some("Created")
        );
        // hdlr was created inside the new meta.
        assert!(edited.windows(4).any(|w| w == b"hdlr"));
        assert!(edited.windows(4).any(|w| w == b"mdir"));
    }

    #[test]
    fn quicktime_udta_fallback_and_replacement() {
        let qt_title = bx(&[0xA9, b'n', b'a', b'm'], b"QT Title");
        let udta = bx(b"udta", &qt_title);
        let moov = bx(b"moov", &udta);
        let mut data = ftyp(b"qt  ");
        data.extend_from_slice(&moov);
        data.extend_from_slice(&bx(b"mdat", b"DATA"));
        assert_eq!(
            read_mp4_tags(&data).unwrap().get(TagField::Title),
            Some("QT Title")
        );
        let edited = edit_mp4(&data, &[TagEdit::set(TagField::Title, "New Title")]).unwrap();
        assert_eq!(
            read_mp4_tags(&edited).unwrap().get(TagField::Title),
            Some("New Title")
        );
        assert!(
            !edited.windows(8).any(|w| w == b"QT Title"),
            "stale QuickTime entry must be dropped on edit"
        );
    }

    #[test]
    fn utf16_text_and_genre_alias_drop() {
        let mut body = Vec::new();
        body.extend_from_slice(&2u32.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        for unit in "Café".encode_utf16() {
            body.extend_from_slice(&unit.to_be_bytes());
        }
        let mut gnre_body = Vec::new();
        gnre_body.extend_from_slice(&0u32.to_be_bytes());
        gnre_body.extend_from_slice(&0u32.to_be_bytes());
        gnre_body.extend_from_slice(&9u16.to_be_bytes()); // 8 = Jazz
        let data = faststart_fixture(&[
            bx(&[0xA9, b'n', b'a', b'm'], &bx(b"data", &body)),
            bx(b"gnre", &bx(b"data", &gnre_body)),
        ]);
        let tags = read_mp4_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Café"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));
        let edited = edit_mp4(&data, &[TagEdit::set(TagField::Genre, "Fusion")]).unwrap();
        assert_eq!(
            read_mp4_tags(&edited).unwrap().get(TagField::Genre),
            Some("Fusion")
        );
        assert!(
            !edited.windows(4).any(|w| w == b"gnre"),
            "gnre alias must be dropped when Genre is edited"
        );
    }

    #[test]
    fn strip_all_comments_and_xmp() {
        let mut data = faststart_fixture(&[
            text_atom(&[0xA9, b'n', b'a', b'm'], "Title"),
            text_atom(&[0xA9, b'c', b'm', b't'], "Secret comment"),
            text_atom(&[0xA9, b't', b'o', b'o'], "Encoder"),
        ]);
        // Append a top-level XMP uuid box.
        let mut uuid_body = vec![
            0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3,
            0xAF, 0xAC,
        ];
        uuid_body.extend_from_slice(b"<x:xmpmeta>secret</x:xmpmeta>");
        data.extend_from_slice(&bx(b"uuid", &uuid_body));

        let mut removed = Vec::new();
        let out = strip_mp4(
            &data,
            StripOptions {
                exif: false,
                comments: true,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        let tags = read_mp4_tags(&out).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Title"));
        assert_eq!(removed.len(), 1);

        let mut removed = Vec::new();
        let out = strip_mp4(
            &data,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            &mut removed,
        )
        .unwrap();
        assert!(read_mp4_tags(&out).unwrap().fields.is_empty());
        assert!(!out.windows(6).any(|w| w == b"secret"));
        // XMP uuid became a same-size free box: total length
        // only changed by the ilst removal inside moov.
        assert!(out.windows(4).any(|w| w == b"free"));
        assert!(removed.iter().any(|r| r.contains("ilst")));
        assert!(removed.iter().any(|r| r.contains("XMP")));
        // Media still reachable through the shifted chunk offset.
        let chunk = stco_entry(&out) as usize;
        assert_eq!(&out[chunk..chunk + 10], b"AUDIOBYTES");
    }

    #[test]
    fn fragmented_and_hostile_shapes_refuse_edits_not_reads() {
        let mut data = faststart_fixture(&[text_atom(&[0xA9, b'n', b'a', b'm'], "Frag")]);
        data.extend_from_slice(&bx(b"moof", &[0u8; 16]));
        assert_eq!(
            read_mp4_tags(&data).unwrap().get(TagField::Title),
            Some("Frag")
        );
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "X")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // Truncated box: declared size overruns the file.
        let mut bad = ftyp(b"isom");
        bad.extend_from_slice(&9999u32.to_be_bytes());
        bad.extend_from_slice(b"moov");
        bad.extend_from_slice(&[0u8; 8]);
        assert!(read_mp4_tags(&bad).is_err());
        assert!(mp4_tag_fields(&bad).is_empty());

        // Chunk offset inside moov refuses.
        let udta = bx(b"udta", &meta_with_ilst(&[]));
        let moov = bx(b"moov", &[trak_with_stco(40), udta].concat());
        let mut inside = ftyp(b"isom");
        inside.extend_from_slice(&moov);
        inside.extend_from_slice(&bx(b"mdat", b"DATA"));
        assert!(matches!(
            edit_mp4(&inside, &[TagEdit::set(TagField::Title, "X")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // Image brands are not claimed.
        assert!(!is_mp4(&ftyp(b"avif")));
        assert!(!is_mp4(&ftyp(b"heic")));
        assert!(is_mp4(&ftyp(b"M4A ")));
        assert!(is_mp4(&ftyp(b"qt  ")));
    }

    #[test]
    fn dispatch_through_properties_file_api() {
        let dir = crate::entry::testutil::TempDir::new("mp4-tags");
        let path = dir.write(
            "song.m4a",
            &faststart_fixture(&[text_atom(&[0xA9, b'n', b'a', b'm'], "Before")]),
        );
        let tags = read_tags(&path).unwrap();
        assert_eq!(tags.format, TagFormat::Mp4);
        assert_eq!(tags.get(TagField::Title), Some("Before"));
        let report = edit_tags(
            &path,
            &[TagEdit::set(TagField::Album, "The Album")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Mp4);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Album),
            Some("The Album")
        );
        let strip = strip_metadata(
            &path,
            StripOptions {
                exif: false,
                comments: false,
                all_tags: true,
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(!strip.removed.is_empty());
        assert!(read_tags(&path).unwrap().fields.is_empty());
    }

    #[test]
    fn co64_offsets_shift_and_truncations_never_panic() {
        // co64 variant of the faststart layout.
        let mut co64_body = Vec::new();
        co64_body.extend_from_slice(&0u32.to_be_bytes());
        co64_body.extend_from_slice(&1u32.to_be_bytes());
        co64_body.extend_from_slice(&0u64.to_be_bytes());
        let stbl = bx(b"stbl", &bx(b"co64", &co64_body));
        let trak = bx(b"trak", &bx(b"mdia", &bx(b"minf", &stbl)));
        let udta = bx(
            b"udta",
            &meta_with_ilst(&[text_atom(&[0xA9, b'n', b'a', b'm'], "Old")]),
        );
        let moov_len = bx(b"moov", &[trak.clone(), udta.clone()].concat()).len();
        let mdat_at = ftyp(b"isom").len() + moov_len;
        // Patch the placeholder co64 entry to point into mdat.
        let mut data = ftyp(b"isom");
        data.extend_from_slice(&bx(b"moov", &[trak, udta].concat()));
        data.extend_from_slice(&bx(b"mdat", b"VIDEOBYTES"));
        let pos = data.windows(4).position(|w| w == b"co64").unwrap();
        data[pos + 12..pos + 20].copy_from_slice(&((mdat_at + 8) as u64).to_be_bytes());
        let edited = edit_mp4(
            &data,
            &[TagEdit::set(TagField::Title, "A Longer Replacement Title")],
        )
        .unwrap();
        let pos = edited.windows(4).position(|w| w == b"co64").unwrap();
        let chunk = u64::from_be_bytes(edited[pos + 12..pos + 20].try_into().unwrap()) as usize;
        assert_eq!(&edited[chunk..chunk + 10], b"VIDEOBYTES");

        // Every truncation of a valid file: read/edit/strip
        // must return (Ok or typed Err), never panic.
        let full = faststart_fixture(&[text_atom(&[0xA9, b'n', b'a', b'm'], "Sweep")]);
        for cut in 0..full.len() {
            let part = &full[..cut];
            let _ = read_mp4_tags(part);
            let _ = mp4_tag_fields(part);
            let _ = edit_mp4(part, &[TagEdit::set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_mp4(
                part,
                StripOptions {
                    exif: true,
                    comments: true,
                    all_tags: true,
                },
                &mut removed,
            );
        }
        // Single-byte corruptions of size fields likewise.
        for i in (0..full.len()).step_by(7) {
            let mut mutated = full.clone();
            mutated[i] ^= 0xFF;
            let _ = read_mp4_tags(&mutated);
            let _ = edit_mp4(&mutated, &[TagEdit::set(TagField::Artist, "Y")]);
        }
    }
}
