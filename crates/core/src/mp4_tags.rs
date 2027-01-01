//! MP4/M4A/MOV (ISO-BMFF) embedded-metadata editing: the
//! iTunes-style `moov/udta/meta/ilst` atoms Explorer's Details
//! pane edits, written from the box structure — no external
//! parser, pure `std`.
//!
//! Field mapping (atom -> [`TagField`]):
//! `©nam` Title, `©ART` Artist (`aART` album-artist read
//! fallback, preserved when Artist is set, dropped when
//! Artist is removed), `©alb` Album, `©day` Year,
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
//! locations in any `meta`, chunk-offset boxes outside the
//! expected `moov/.../stbl` shape (or nested past the walk
//! depth cap), chunk offsets pointing inside `moov`,
//! `stco`/`co64` entries that would overflow their width, and
//! truncated/oversized box walks. More than one candidate
//! metadata location (a second `meta`, a direct `moov/meta`
//! beside `moov/udta/meta`, a bare `udta/ilst` beside a
//! `meta/ilst`, a second `ilst`) likewise refuses rewrites by
//! name: other players might read the copy we did not edit,
//! so a strip must never claim success while a stale copy
//! survives. Reads stay available for fragmented files and
//! read the primary location. Classic QuickTime `.mov`
//! files with no `ftyp` (starting `wide`/`mdat`/`moov`) are
//! claimed when a top-level `moov` is present. Image brands
//! (AVIF/HEIC family) are not claimed here: their `meta` is
//! a different structure.
//!
//! Privacy strip is judged on box existence, never on
//! whether a value still decodes: all-tags strip removes the
//! whole `ilst`, every non-structural `udta` entry (GPS
//! `©xyz`, encoder, custom entries; `meta`/`hinf` kept), and
//! the XMP `uuid` wherever it sits (top level, `moov`,
//! `udta`, `meta`; largesize form included), and zeroes
//! `free`/`skip` padding payloads same-size so a previous
//! editor's left-behind `ilst` copy in padding is not
//! recoverable after a successful strip. Comments strip
//! drops `©cmt`/`desc`/`ldes`; EXIF strip drops the XMP
//! `uuid` and the `©xyz` location entry (a custom `----`
//! location atom goes only on all-tags strip). Track-level
//! (`trak/udta`) entries and a direct `moov/ilst` (no
//! `udta`/`meta`) are not claimed.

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
/// image brand, or a classic QuickTime shape with no `ftyp`
/// at all — first box `wide`/`mdat`/`moov`/`skip`/`free`/
/// `pnot` and a complete top-level `moov` among the boxes
/// present. The lenient walk means a preview head that ends
/// inside `mdat` before any `moov` simply does not claim
/// the file yet; Properties holds the whole file.
pub(crate) fn is_mp4(data: &[u8]) -> bool {
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return !IMAGE_BRANDS.iter().any(|b| b == &data[8..12]);
    }
    let top = parse_boxes_lenient(data, 0, data.len());
    let Some(first) = top.first() else {
        return false;
    };
    matches!(
        &first.kind,
        b"wide" | b"mdat" | b"moov" | b"skip" | b"free" | b"pnot"
    ) && top.iter().any(|b| &b.kind == b"moov")
}

/// Bounded, printable label for a box kind, for error and
/// removed-report strings: `©nam` renders readably, printable
/// ASCII passes through, anything else (hostile kinds can
/// carry ESC/control bytes) renders as hex — never echoed raw.
fn kind_label(kind: &[u8; 4]) -> String {
    if kind[0] == 0xA9 && kind[1..].iter().all(|b| (0x20..0x7F).contains(b)) {
        format!("\u{00A9}{}", std::str::from_utf8(&kind[1..]).unwrap_or(""))
    } else if kind.iter().all(|b| (0x20..0x7F).contains(b)) {
        std::str::from_utf8(kind).unwrap_or("").to_string()
    } else {
        format!(
            "0x{:02X}{:02X}{:02X}{:02X}",
            kind[0], kind[1], kind[2], kind[3]
        )
    }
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
                kind_label(&kind)
            )));
        }
        if size > end - pos {
            return Err(invalid(format!(
                "box {} at {pos} overruns its container",
                kind_label(&kind)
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

/// Lenient box walk for detection and the preview head:
/// complete boxes only, stopping at the first truncated,
/// overrunning, or partial box instead of erroring. A
/// faststart file whose `mdat` declares far more than the
/// preview head holds still yields its complete `moov`.
fn parse_boxes_lenient(data: &[u8], start: usize, end: usize) -> Vec<BoxRef> {
    let mut boxes = Vec::new();
    let mut pos = start;
    while pos < end && boxes.len() <= MAX_BOXES_PER_LEVEL {
        if end - pos < 8 {
            break;
        }
        let size32 = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
        let kind: [u8; 4] = data[pos + 4..pos + 8].try_into().unwrap();
        let (header, size) = if size32 == 1 {
            if end - pos < 16 {
                break;
            }
            let large = u64::from_be_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            let Ok(size) = usize::try_from(large) else {
                break;
            };
            (16usize, size)
        } else if size32 == 0 {
            (8usize, end - pos)
        } else {
            (8usize, size32)
        };
        if size < header || size > end - pos {
            break;
        }
        boxes.push(BoxRef {
            start: pos,
            header,
            size,
            kind,
        });
        pos += size;
    }
    boxes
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
/// preserved when Artist is set, and dropped when Artist is
/// removed so it cannot resurrect as Artist.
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
    // `desc` and the long-description `ldes` both resurrect
    // as Comment-adjacent text in other players.
    const DESC: [[u8; 4]; 2] = [*b"desc", *b"ldes"];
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

/// One candidate metadata location. Rewrites refuse when
/// more than one candidate exists (see module docs); reads
/// use the primary (first by the priority below).
#[derive(Debug, Clone, Copy)]
enum Primary {
    /// `meta` box and whether it sits under `udta`.
    Meta(BoxRef, bool),
    /// Bare `ilst` directly under `udta` (no `meta`).
    BareIlst(BoxRef),
}

struct MetadataLocations {
    primary: Option<Primary>,
    /// Total candidate locations, counting a second `ilst`
    /// inside one `meta` as its own candidate.
    count: usize,
}

/// Enumerate every candidate metadata location: each `meta`
/// under any `udta`, a direct `moov/meta`, and each bare
/// `ilst` under any `udta`. Priority for the primary:
/// `udta/meta` (in file order), then `moov/meta`, then bare
/// `udta/ilst` — so a second `udta` holding the only `meta`
/// is found, not shadowed by an empty first `udta`.
fn metadata_locations(data: &[u8], moov: &BoxRef) -> PropertiesResult<MetadataLocations> {
    let (ms, me) = moov.body();
    let children = parse_boxes(data, ms, me)?;
    let mut udta_metas: Vec<BoxRef> = Vec::new();
    let mut bare_ilsts: Vec<BoxRef> = Vec::new();
    let mut count = 0usize;
    for child in children.iter().filter(|b| &b.kind == b"udta") {
        let (us, ue) = child.body();
        for entry in parse_boxes(data, us, ue)? {
            match &entry.kind {
                b"meta" => {
                    count += 1 + extra_ilsts(data, &entry)?;
                    udta_metas.push(entry);
                }
                b"ilst" => {
                    count += 1;
                    bare_ilsts.push(entry);
                }
                _ => {}
            }
        }
    }
    let mut direct_meta: Option<BoxRef> = None;
    for child in children.iter().filter(|b| &b.kind == b"meta") {
        count += 1 + extra_ilsts(data, child)?;
        if direct_meta.is_none() {
            direct_meta = Some(*child);
        }
    }
    let primary = if let Some(meta) = udta_metas.first() {
        Some(Primary::Meta(*meta, true))
    } else if let Some(meta) = direct_meta {
        Some(Primary::Meta(meta, false))
    } else {
        bare_ilsts.first().map(|ilst| Primary::BareIlst(*ilst))
    };
    Ok(MetadataLocations { primary, count })
}

/// `ilst` boxes past the first inside a `meta`: each is a
/// further candidate copy a rewrite would have to guess at.
fn extra_ilsts(data: &[u8], meta: &BoxRef) -> PropertiesResult<usize> {
    let children = meta_children(data, meta)?;
    let ilsts = children.iter().filter(|b| &b.kind == b"ilst").count();
    Ok(ilsts.saturating_sub(1))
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

/// QuickTime `udta` direct entries as field fallbacks,
/// merged across every `udta` in file order (first value
/// per field wins).
fn qt_udta_fields(data: &[u8], moov: &BoxRef) -> Vec<(TagField, String)> {
    let mut fields = Vec::new();
    let (ms, me) = moov.body();
    let Ok(children) = parse_boxes(data, ms, me) else {
        return fields;
    };
    for udta in children.iter().filter(|b| &b.kind == b"udta") {
        let (us, ue) = udta.body();
        let Ok(entries) = parse_boxes(data, us, ue) else {
            continue;
        };
        for entry in &entries {
            // `gnre`/`trkn` are binary `ilst` atoms, not
            // QuickTime text entries: never decode a direct
            // `udta` copy as text (it would read as garbage).
            // Editing Genre/Track still drops the entry by
            // box existence (see `is_qt_entry_for`), so it
            // cannot resurrect after a removal either.
            if &entry.kind == b"gnre" || &entry.kind == b"trkn" {
                continue;
            }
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
    }
    fields
}

fn collect_fields(data: &[u8], lenient_top: bool) -> PropertiesResult<Vec<(TagField, String)>> {
    let top = if lenient_top {
        parse_boxes_lenient(data, 0, data.len())
    } else {
        parse_boxes(data, 0, data.len())?
    };
    let Some(moov) = find_box(&top, b"moov") else {
        return Ok(Vec::new());
    };
    let mut fields = Vec::new();
    match metadata_locations(data, moov)?.primary {
        Some(Primary::Meta(meta, _)) => {
            let children = meta_children(data, &meta)?;
            if let Some(ilst) = find_box(&children, b"ilst") {
                fields = ilst_fields(data, ilst)?;
            }
        }
        Some(Primary::BareIlst(ilst)) => {
            fields = ilst_fields(data, &ilst)?;
        }
        None => {}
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
        fields: collect_fields(data, false)?,
    })
}

/// Lenient fields for the preview pane: never an error. The
/// top-level walk stops at the first box the bounded head
/// truncates (typically a multi-MiB `mdat`), so a complete
/// faststart `moov` seen before it still yields its tags; a
/// moov-at-end file shows none here, while Properties reads
/// the whole file.
pub(crate) fn mp4_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    if !is_mp4(data) {
        return Vec::new();
    }
    collect_fields(data, true).unwrap_or_default()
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

/// Container boxes whose bodies are plain box sequences and
/// which the offset scan, strip sanitizer, and chunk-offset
/// patcher all walk. `meta` bodies carry a 4-byte full-box
/// header before their children.
const CONTAINERS: &[[u8; 4]] = &[
    *b"moov", *b"trak", *b"mdia", *b"minf", *b"stbl", *b"edts", *b"dinf", *b"udta", *b"meta",
    *b"ilst", *b"mvex",
];

/// Deepest box nesting the rewrite walks model. Deeper
/// nesting refuses rewrites by name instead of silently
/// skipping offset-bearing or metadata boxes inside it.
const MAX_BOX_DEPTH: usize = 16;
/// Total boxes one scan/sanitize walk visits before refusing:
/// bounds hostile-input work independent of file size.
const MAX_BOXES_VISITED: usize = 262_144;

fn container_child_range(data_len: usize, b: &BoxRef) -> PropertiesResult<(usize, usize)> {
    let (bs, be) = b.body();
    debug_assert!(be <= data_len);
    if &b.kind == b"meta" {
        if be - bs < 4 {
            return Err(invalid("meta box shorter than its full-box header"));
        }
        Ok((bs + 4, be))
    } else {
        Ok((bs, be))
    }
}

/// Rebuild `data` with the transform applied. Only the `moov`
/// box changes size; strip additionally sanitizes in place
/// same-size (XMP `uuid` -> zeroed `free`, `free`/`skip`
/// payloads zeroed) before the rebuild. Chunk offsets past
/// the old `moov` shift by the `moov` size delta.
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
                kind_label(kind)
            )));
        }
    }
    let strip_all = matches!(transform, Transform::Strip(o) if o.all_tags);
    let strip_comments = matches!(transform, Transform::Strip(o) if o.comments && !o.all_tags);
    let strip_exif = matches!(transform, Transform::Strip(o) if o.exif && !o.all_tags);
    let strip_xmp = matches!(transform, Transform::Strip(o) if o.all_tags || o.exif);

    // Strip sanitizes a same-size working copy first, so
    // every byte the rebuild copies out of it (top-level,
    // moov, udta, meta, trak subtrees) is already clean.
    // Offsets and BoxRefs are unchanged by the sanitizer.
    let (working, xmp_removed, padding_zeroed) = if matches!(transform, Transform::Strip(_)) {
        sanitize_strip(data, strip_xmp)?
    } else {
        (data.to_vec(), 0, 0)
    };
    let data: &[u8] = &working;

    // Which fields lose their atoms, which extra atoms go
    // with them, and which new atoms land.
    let (drop_fields, extra_drop, new_atoms): (Vec<TagField>, Vec<[u8; 4]>, Vec<Vec<u8>>) =
        match transform {
            Transform::Edits(edits) => {
                let mut atoms = Vec::new();
                let mut extra = Vec::new();
                for edit in *edits {
                    if let Some(value) = &edit.value {
                        atoms.push(build_atom(edit.field, value)?);
                    } else if edit.field == TagField::Artist {
                        // Removing Artist must also drop the
                        // album-artist fallback, or it
                        // resurrects as Artist on the next read.
                        // Setting Artist preserves `aART`.
                        extra.push(*b"aART");
                    }
                }
                (edits.iter().map(|e| e.field).collect(), extra, atoms)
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
                        vec![*b"aART"],
                        Vec::new(),
                    )
                } else if options.comments {
                    (vec![TagField::Comment], Vec::new(), Vec::new())
                } else if options.exif {
                    // EXIF surface here is the XMP uuid
                    // (sanitizer) plus the ©xyz GPS/location
                    // entry, in ilst or QuickTime form.
                    (Vec::new(), vec![[0xA9, b'x', b'y', b'z']], Vec::new())
                } else {
                    (Vec::new(), Vec::new(), Vec::new())
                }
            }
        };

    let drop_atom = |kind: &[u8; 4]| -> bool {
        if strip_all {
            return true; // whole ilst goes
        }
        extra_drop.contains(kind)
            || drop_fields
                .iter()
                .any(|f| &atom_for(*f) == kind || alias_atoms_for(*f).contains(kind))
    };
    // QuickTime-form entries that must go with the transform,
    // judged on box existence, never decodability.
    let drop_qt_entry = |kind: &[u8; 4]| -> bool {
        extra_drop.contains(kind) || is_qt_entry_for(kind, &drop_fields)
    };

    // Rebuild the ilst body from the sole metadata location;
    // more than one candidate refuses by name.
    let locations = metadata_locations(data, moov)?;
    if locations.count > 1 {
        return Err(unsupported(format!(
            "{} candidate metadata locations (meta/ilst copies); refusing to guess which copy other players read",
            locations.count
        )));
    }
    let primary = locations.primary;
    let mut ilst_body: Vec<u8> = Vec::new();
    let mut had_ilst = false;
    let mut dropped_atoms = 0usize;
    let existing_ilst = match &primary {
        Some(Primary::Meta(meta, _)) => {
            let children = meta_children(data, meta)?;
            find_box(&children, b"ilst").copied()
        }
        Some(Primary::BareIlst(ilst)) => Some(*ilst),
        None => None,
    };
    if let Some(ilst) = existing_ilst {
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
    for atom in &new_atoms {
        ilst_body.extend_from_slice(atom);
    }

    // Work detection, all by box existence: dropped atoms,
    // QuickTime entries for dropped fields (even undecodable
    // or oversized ones), unknown user-data entries on
    // all-tags strip, an ilst box to remove, and whatever
    // the sanitizer already changed.
    let (ms, me) = moov.body();
    let moov_children = parse_boxes(data, ms, me)?;
    let mut qt_work = false;
    for child in &moov_children {
        if &child.kind == b"udta" {
            let (us, ue) = child.body();
            for entry in parse_boxes(data, us, ue)? {
                let is_primary = match &primary {
                    Some(Primary::Meta(meta, true)) => entry.start == meta.start,
                    Some(Primary::BareIlst(ilst)) => entry.start == ilst.start,
                    _ => false,
                };
                if is_primary {
                    continue;
                }
                if drop_qt_entry(&entry.kind)
                    || (strip_all && &entry.kind != b"meta" && &entry.kind != b"hinf")
                {
                    qt_work = true;
                }
            }
        } else if drop_qt_entry(&child.kind) || (strip_all && child.kind[0] == 0xA9) {
            qt_work = true;
        }
    }
    if new_atoms.is_empty()
        && dropped_atoms == 0
        && !qt_work
        && xmp_removed == 0
        && padding_zeroed == 0
        && !(strip_all && had_ilst)
    {
        // Nothing to change: byte-identical return, so strip
        // on a tagless file is an honest no-op (and never
        // creates metadata just to remove it).
        return Ok(working);
    }
    if xmp_removed > 0 {
        removed.push(format!("MP4 XMP uuid box ({xmp_removed})"));
    }
    if padding_zeroed > 0 {
        removed.push(format!(
            "MP4 free/skip padding payload ({padding_zeroed} bytes zeroed)"
        ));
    }
    if strip_all && had_ilst && dropped_atoms > 0 {
        removed.push(format!("MP4 ilst metadata ({dropped_atoms} atoms)"));
    } else if strip_comments && dropped_atoms > 0 {
        removed.push("MP4 comment atom".to_string());
    } else if strip_exif && dropped_atoms > 0 {
        removed.push("MP4 location (\u{00A9}xyz) atom".to_string());
    }

    // Rebuild moov children: patch the primary location in
    // place, drop QuickTime entries for dropped fields (and,
    // on all-tags strip, every non-structural user-data
    // entry), create udta/meta/ilst when absent and there is
    // something to add.
    let mut new_moov_body: Vec<u8> = Vec::new();
    let mut location_done = false;
    let mut udta_seen = false;
    let mut dropped_user_entries = 0usize;
    for child in &moov_children {
        match &child.kind {
            b"udta" => {
                udta_seen = true;
                let (us, ue) = child.body();
                let mut udta_body: Vec<u8> = Vec::new();
                for entry in parse_boxes(data, us, ue)? {
                    match &primary {
                        Some(Primary::Meta(meta, true)) if entry.start == meta.start => {
                            udta_body.extend_from_slice(&rebuild_meta(
                                data, &entry, &ilst_body, strip_all,
                            )?);
                            location_done = true;
                        }
                        Some(Primary::BareIlst(ilst)) if entry.start == ilst.start => {
                            if !strip_all {
                                udta_body.extend_from_slice(&build_box(b"ilst", &ilst_body)?);
                            }
                            location_done = true;
                        }
                        _ if strip_all && &entry.kind != b"meta" && &entry.kind != b"hinf" => {
                            dropped_user_entries += 1;
                        }
                        _ if drop_qt_entry(&entry.kind) => {
                            if matches!(transform, Transform::Strip(_)) && !strip_all {
                                removed.push(format!(
                                    "QuickTime {} user-data entry",
                                    kind_label(&entry.kind)
                                ));
                            }
                        }
                        _ => udta_body.extend_from_slice(&data[entry.start..entry.end()]),
                    }
                }
                if !location_done && primary.is_none() && !new_atoms.is_empty() {
                    udta_body.extend_from_slice(&build_meta(&ilst_body)?);
                    location_done = true;
                }
                new_moov_body.extend_from_slice(&build_box(b"udta", &udta_body)?);
            }
            b"meta" if matches!(&primary, Some(Primary::Meta(meta, false)) if child.start == meta.start) =>
            {
                new_moov_body.extend_from_slice(&rebuild_meta(data, child, &ilst_body, strip_all)?);
                location_done = true;
            }
            _ if drop_qt_entry(&child.kind) || (strip_all && child.kind[0] == 0xA9) => {
                if strip_all {
                    dropped_user_entries += 1;
                } else if matches!(transform, Transform::Strip(_)) {
                    removed.push(format!(
                        "QuickTime {} user-data entry",
                        kind_label(&child.kind)
                    ));
                }
            }
            _ => new_moov_body.extend_from_slice(&data[child.start..child.end()]),
        }
    }
    if dropped_user_entries > 0 {
        removed.push(format!("MP4 user-data entries ({dropped_user_entries})"));
    }
    if !location_done {
        if new_atoms.is_empty() {
            // Strip with only a QuickTime entry, XMP uuid, or
            // padding to remove: no metadata structure to create.
        } else if !udta_seen && primary.is_none() {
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
        } else {
            out.extend_from_slice(&data[b.start..b.end()]);
        }
    }
    Ok(out)
}

/// Same-size strip sanitization on a working copy: XMP
/// `uuid` boxes (when `strip_xmp`) become zeroed `free`
/// boxes wherever they sit in the walked containers — top
/// level, `moov`, `udta`, `meta`, `trak` subtrees,
/// largesize header included — and every `free`/`skip`
/// payload is zeroed so padding cannot retain a previous
/// editor's copy of the old metadata. Returns the copy, the
/// XMP box count, and the number of padding bytes zeroed.
fn sanitize_strip(data: &[u8], strip_xmp: bool) -> PropertiesResult<(Vec<u8>, usize, usize)> {
    fn walk(
        buf: &mut [u8],
        start: usize,
        end: usize,
        depth: usize,
        strip_xmp: bool,
        visited: &mut usize,
        xmp_removed: &mut usize,
        padding_zeroed: &mut usize,
    ) -> PropertiesResult<()> {
        for b in parse_boxes(buf, start, end)? {
            *visited += 1;
            if *visited > MAX_BOXES_VISITED {
                return Err(unsupported("too many boxes to strip honestly"));
            }
            let (bs, be) = b.body();
            if &b.kind == b"free" || &b.kind == b"skip" {
                for byte in &mut buf[bs..be] {
                    if *byte != 0 {
                        *padding_zeroed += 1;
                        *byte = 0;
                    }
                }
            } else if strip_xmp && &b.kind == b"uuid" && is_xmp_uuid(buf, &b) {
                buf[b.start + 4..b.start + 8].copy_from_slice(b"free");
                for byte in &mut buf[bs..be] {
                    *byte = 0;
                }
                *xmp_removed += 1;
            } else if CONTAINERS.contains(&b.kind) {
                if depth + 1 > MAX_BOX_DEPTH {
                    return Err(unsupported(
                        "box nesting too deep to strip honestly; refusing",
                    ));
                }
                let (cs, ce) = container_child_range(buf.len(), &b)?;
                walk(
                    buf,
                    cs,
                    ce,
                    depth + 1,
                    strip_xmp,
                    visited,
                    xmp_removed,
                    padding_zeroed,
                )?;
            }
        }
        Ok(())
    }
    let mut buf = data.to_vec();
    let (mut visited, mut xmp_removed, mut padding_zeroed) = (0usize, 0usize, 0usize);
    let len = buf.len();
    walk(
        &mut buf,
        0,
        len,
        0,
        strip_xmp,
        &mut visited,
        &mut xmp_removed,
        &mut padding_zeroed,
    )?;
    Ok((buf, xmp_removed, padding_zeroed))
}

/// Rebuild an existing `meta`, replacing (or, on all-tags
/// strip, removing, together with its `keys` index) its
/// `ilst` and preserving every other child byte-exact.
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
        } else if strip_all && &child.kind == b"keys" {
            // Custom-metadata key index for the removed ilst.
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
        || (fields.contains(&TagField::Comment) && (kind == b"desc" || kind == b"ldes"))
        // A `gnre` entry directly under `udta` is the Genre
        // alias in QuickTime form: editing Genre (set or
        // remove) drops it, exactly as the `ilst` `gnre`
        // alias is dropped, so it cannot resurrect Genre
        // after a later removal.
        || (fields.contains(&TagField::Genre) && kind == b"gnre")
}

/// The XMP packet uuid (BE7ACFCB-97A9-42E8-9C71-999491E3AFAC),
/// after whichever header form the box uses.
fn is_xmp_uuid(data: &[u8], b: &BoxRef) -> bool {
    const XMP_UUID: [u8; 16] = [
        0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF,
        0xAC,
    ];
    let (bs, be) = b.body();
    be - bs >= 16 && data[bs..bs + 16] == XMP_UUID
}

/// Shift `stco`/`co64` entries in the rebuilt `moov` that
/// pointed past the old `moov` end by `delta`. Entries before
/// the old `moov` are untouched; entries inside it were
/// already refused by `scan_offset_boxes`. The walk mirrors
/// the scan's reachable container shape exactly, and nesting
/// past the depth cap refuses instead of silently skipping.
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
        for b in parse_boxes(buf, start, end)? {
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
                kind if CONTAINERS.contains(kind) && kind != b"ilst" => {
                    if depth + 1 > MAX_BOX_DEPTH {
                        return Err(unsupported(
                            "box nesting too deep to shift chunk offsets honestly; refusing",
                        ));
                    }
                    let (cs, ce) = container_child_range(buf.len(), &b)?;
                    walk(buf, cs, ce, depth + 1, old_moov_end, delta)?;
                }
                _ => {}
            }
        }
        Ok(())
    }
    walk(new_moov, 8, new_moov.len(), 1, old_moov_end, delta)
}

fn shift_entry(entry: u64, old_moov_end: usize, delta: i64) -> PropertiesResult<u64> {
    if entry >= old_moov_end as u64 {
        let shifted = entry as i128 + delta as i128;
        u64::try_from(shifted)
            .map_err(|_| unsupported("chunk offset would overflow 64 bits after the tag rewrite"))
    } else {
        // Before the old moov end: either genuinely before the
        // moov (mdat-first files; untouched) or inside it
        // (corrupt, refused by the scan before rebuilding).
        Ok(entry)
    }
}

/// Refuse rewrites whose absolute offsets this module cannot
/// keep honest, wherever they hide:
///
/// - any `iloc` item-location box, in any `meta` or
///   elsewhere (its extent offsets are absolute);
/// - any `stco`/`co64` outside the reachable
///   `moov/.../stbl` shape the patcher walks — under an
///   unlisted container, at top level, or past the depth
///   cap — found by probing unknown box bodies that parse
///   as exact box sequences, so a crafted nesting cannot
///   smuggle an unshifted offset table past the rewrite;
/// - chunk offsets pointing inside the old `moov` span
///   (media data never lives there).
fn scan_offset_boxes(data: &[u8]) -> PropertiesResult<()> {
    /// Known leaf boxes whose bodies are never box sequences;
    /// probing them could only false-positive. Everything
    /// else unknown is probed.
    const OPAQUE: &[[u8; 4]] = &[
        *b"mdat", *b"free", *b"skip", *b"data", *b"uuid", *b"mvhd", *b"tkhd", *b"mdhd", *b"vmhd",
        *b"smhd", *b"nmhd", *b"hdlr", *b"elst", *b"stsd", *b"stts", *b"stss", *b"stsc", *b"stsz",
        *b"stz2", *b"ctts", *b"sdtp", *b"esds", *b"avcC", *b"hvcC", *b"hevC", *b"vpcC", *b"av1C",
        *b"colr", *b"pasp", *b"btrt",
    ];
    struct Ctx<'a> {
        data: &'a [u8],
        moov: Option<BoxRef>,
        visited: usize,
    }
    fn walk(
        ctx: &mut Ctx,
        boxes: Vec<BoxRef>,
        depth: usize,
        parent: Option<[u8; 4]>,
        in_moov: bool,
        reachable: bool,
    ) -> PropertiesResult<()> {
        for b in boxes {
            ctx.visited += 1;
            if ctx.visited > MAX_BOXES_VISITED {
                return Err(unsupported("too many boxes to rewrite honestly"));
            }
            let (bs, be) = b.body();
            match &b.kind {
                b"iloc" => {
                    return Err(unsupported(
                        "iloc item locations carry absolute offsets; refusing to shift them",
                    ));
                }
                b"stco" | b"co64" => {
                    if !(in_moov && reachable && parent.as_ref() == Some(b"stbl")) {
                        return Err(unsupported(format!(
                            "{} chunk-offset box outside the expected moov/stbl shape; refusing to rewrite",
                            kind_label(&b.kind)
                        )));
                    }
                    if be - bs < 8 {
                        return Err(invalid("truncated chunk-offset box"));
                    }
                    let count =
                        u32::from_be_bytes(ctx.data[bs + 4..bs + 8].try_into().unwrap()) as usize;
                    let width = if &b.kind == b"stco" { 4 } else { 8 };
                    if count > (be - bs - 8) / width {
                        return Err(invalid("chunk-offset count overruns its box"));
                    }
                    if let Some(moov) = ctx.moov {
                        for i in 0..count {
                            let at = bs + 8 + i * width;
                            let entry: u64 = if width == 4 {
                                u32::from_be_bytes(ctx.data[at..at + 4].try_into().unwrap()) as u64
                            } else {
                                u64::from_be_bytes(ctx.data[at..at + 8].try_into().unwrap())
                            };
                            if entry >= moov.start as u64 && entry < moov.end() as u64 {
                                return Err(unsupported(
                                    "chunk offset points inside moov; refusing to rewrite",
                                ));
                            }
                        }
                    }
                }
                kind if CONTAINERS.contains(kind) => {
                    if depth + 1 > MAX_BOX_DEPTH {
                        return Err(unsupported(
                            "box nesting too deep to rewrite honestly; refusing",
                        ));
                    }
                    let (cs, ce) = container_child_range(ctx.data.len(), &b)?;
                    let child_in_moov = in_moov || kind == b"moov";
                    // Reachable means exactly "the patcher
                    // walks this subtree of the rebuilt
                    // primary `moov`": only the top-level
                    // primary `moov` grants it (a `moov`
                    // nested in a wrapper or in the primary
                    // is preserved byte-exact, never patched),
                    // and `ilst` revokes it (the patcher
                    // excludes `ilst`, whose atoms are
                    // metadata, not sample tables). Anything
                    // else accepted here would be an offset
                    // table the rewrite silently leaves stale.
                    let is_primary_moov =
                        kind == b"moov" && depth == 0 && ctx.moov.map(|m| m.start) == Some(b.start);
                    let child_reachable = if kind == b"moov" {
                        is_primary_moov
                    } else if in_moov {
                        reachable && kind != b"ilst"
                    } else {
                        false
                    };
                    let children = parse_boxes(ctx.data, cs, ce)?;
                    walk(
                        ctx,
                        children,
                        depth + 1,
                        Some(b.kind),
                        child_in_moov,
                        child_reachable,
                    )?;
                }
                kind if !OPAQUE.contains(kind) => {
                    // Unknown box: if its body is an exact box
                    // sequence, look inside for smuggled
                    // offset tables. Anything found there is
                    // outside the patcher's shape by
                    // construction (reachable = false).
                    if let Ok(children) = parse_boxes(ctx.data, bs, be) {
                        if !children.is_empty() {
                            if depth + 1 > MAX_BOX_DEPTH {
                                return Err(unsupported(
                                    "box nesting too deep to rewrite honestly; refusing",
                                ));
                            }
                            walk(ctx, children, depth + 1, Some(b.kind), in_moov, false)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
    let top = parse_boxes(data, 0, data.len())?;
    let mut ctx = Ctx {
        data,
        moov: find_box(&top, b"moov").copied(),
        visited: 0,
    };
    walk(&mut ctx, top, 0, None, false, false)
}

pub(crate) fn edit_mp4(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    scan_offset_boxes(data)?;
    let mut removed = Vec::new();
    rebuild(data, &Transform::Edits(edits), &mut removed)
}

pub(crate) fn strip_mp4(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    scan_offset_boxes(data)?;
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
    const XMP_UUID_BYTES: [u8; 16] = [
        0xBE, 0x7A, 0xCF, 0xCB, 0x97, 0xA9, 0x42, 0xE8, 0x9C, 0x71, 0x99, 0x94, 0x91, 0xE3, 0xAF,
        0xAC,
    ];

    fn xmp_uuid_box(payload: &[u8], largesize: bool) -> Vec<u8> {
        let mut body = XMP_UUID_BYTES.to_vec();
        body.extend_from_slice(payload);
        if largesize {
            let mut out = Vec::new();
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(b"uuid");
            out.extend_from_slice(&((16 + body.len()) as u64).to_be_bytes());
            out.extend_from_slice(&body);
            out
        } else {
            bx(b"uuid", &body)
        }
    }

    fn file_with_moov(moov_children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = ftyp(b"isom");
        out.extend_from_slice(&bx(b"moov", &moov_children.concat()));
        out.extend_from_slice(&bx(b"mdat", b"DATA"));
        out
    }

    #[test]
    fn preview_tags_survive_truncated_mdat_head() {
        // Faststart moov complete in the head, mdat declaring
        // far more than the head holds (any real file >4 MiB).
        let mut data = faststart_fixture(&[text_atom(&[0xA9, b'n', b'a', b'm'], "Head Title")]);
        let mdat = data.windows(4).position(|w| w == b"mdat").unwrap() - 4;
        data[mdat..mdat + 4].copy_from_slice(&100_000_000u32.to_be_bytes());
        let fields = mp4_tag_fields(&data);
        assert!(
            fields
                .iter()
                .any(|(f, v)| *f == TagField::Title && v == "Head Title"),
            "preview must read the complete moov before the truncated mdat: {fields:?}"
        );
        // The strict Properties read still refuses the overrun.
        assert!(read_mp4_tags(&data).is_err());
    }

    #[test]
    fn secondary_metadata_locations_refuse_or_strip() {
        let title = text_atom(&[0xA9, b'n', b'a', b'm'], "Second Copy");
        // (a) First udta has no meta; the second holds the
        // only meta/ilst. Read finds it and strip removes it.
        let data = file_with_moov(&[
            bx(b"udta", &bx(b"hinf", &[0u8; 4])),
            bx(b"udta", &meta_with_ilst(std::slice::from_ref(&title))),
        ]);
        assert_eq!(
            read_mp4_tags(&data).unwrap().get(TagField::Title),
            Some("Second Copy")
        );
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
        assert!(!out.windows(11).any(|w| w == b"Second Copy"));

        // (b) udta/meta/ilst plus a direct moov/meta/ilst:
        // edit and strip refuse by name, nothing half-done.
        let data = file_with_moov(&[
            bx(b"udta", &meta_with_ilst(std::slice::from_ref(&title))),
            meta_with_ilst(std::slice::from_ref(&title)),
        ]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "New")]),
            Err(PropertiesError::Unsupported(_))
        ));
        let mut removed = Vec::new();
        assert!(matches!(
            strip_mp4(
                &data,
                StripOptions {
                    exif: false,
                    comments: false,
                    all_tags: true
                },
                &mut removed
            ),
            Err(PropertiesError::Unsupported(_))
        ));

        // (c) Two meta boxes under one udta: refuse, never
        // duplicate the edited atoms into the unread copy.
        let data = file_with_moov(&[bx(
            b"udta",
            &[
                meta_with_ilst(std::slice::from_ref(&title)),
                meta_with_ilst(&[]),
            ]
            .concat(),
        )]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "New")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // (d) Bare udta/ilst as the sole location: read,
        // edit, and strip all work on it.
        let data = file_with_moov(&[bx(b"udta", &bx(b"ilst", &title))]);
        assert_eq!(
            read_mp4_tags(&data).unwrap().get(TagField::Title),
            Some("Second Copy")
        );
        let edited = edit_mp4(&data, &[TagEdit::set(TagField::Title, "Bare Edit")]).unwrap();
        assert_eq!(
            read_mp4_tags(&edited).unwrap().get(TagField::Title),
            Some("Bare Edit")
        );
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
        assert!(!out.windows(11).any(|w| w == b"Second Copy"));

        // Bare ilst beside meta/ilst is a second copy: refuse.
        let data = file_with_moov(&[bx(
            b"udta",
            &[meta_with_ilst(&[]), bx(b"ilst", &title)].concat(),
        )]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "New")]),
            Err(PropertiesError::Unsupported(_))
        ));
    }

    #[test]
    fn artist_remove_drops_album_artist_and_undecodable_qt_strips() {
        let data = faststart_fixture(&[
            text_atom(&[0xA9, b'A', b'R', b'T'], "Artist"),
            text_atom(b"aART", "Album Artist"),
        ]);
        // Setting Artist preserves aART.
        let set = edit_mp4(&data, &[TagEdit::set(TagField::Artist, "New Artist")]).unwrap();
        assert!(set.windows(12).any(|w| w == b"Album Artist"));
        // Removing Artist drops aART too: no resurrection.
        let removed_artist = edit_mp4(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        assert_eq!(
            read_mp4_tags(&removed_artist)
                .unwrap()
                .get(TagField::Artist),
            None
        );
        assert!(!removed_artist.windows(12).any(|w| w == b"Album Artist"));

        // Undecodable QuickTime comment: presence is judged
        // on the box, so comments strip removes it and says so.
        let qt_comment = bx(&[0xA9, b'c', b'm', b't'], &[0xFF, 0xFF, 0xFE, 0x41]);
        let data = file_with_moov(&[bx(b"udta", &qt_comment)]);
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
        assert!(!removed.is_empty(), "strip must report the removal");
        assert!(!out.windows(4).any(|w| w == [0xFF, 0xFF, 0xFE, 0x41]));

        // Oversized QuickTime title likewise goes on remove.
        let big = vec![b'x'; MAX_TEXT_BYTES + 1];
        let data = file_with_moov(&[bx(b"udta", &bx(&[0xA9, b'n', b'a', b'm'], &big))]);
        let out = edit_mp4(&data, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert!(out.len() < data.len() - MAX_TEXT_BYTES);
    }

    #[test]
    fn quicktime_gnre_entry_does_not_resurrect_genre() {
        // A gnre entry directly under udta (QuickTime form)
        // beside an ilst genre: editing Genre drops it in
        // both set and remove, so a later removal cannot
        // resurrect it, and its bytes are gone.
        let qt_gnre = bx(b"gnre", b"Jazz");
        let udta = bx(
            b"udta",
            &[
                meta_with_ilst(&[text_atom(&[0xA9, b'g', b'e', b'n'], "Rock")]),
                qt_gnre.clone(),
            ]
            .concat(),
        );
        let data = file_with_moov(&[udta]);
        assert_eq!(
            read_mp4_tags(&data).unwrap().get(TagField::Genre),
            Some("Rock")
        );
        let set = edit_mp4(&data, &[TagEdit::set(TagField::Genre, "Pop")]).unwrap();
        assert_eq!(
            read_mp4_tags(&set).unwrap().get(TagField::Genre),
            Some("Pop")
        );
        assert!(
            !set.windows(4).any(|w| w == b"gnre"),
            "QuickTime gnre entry must be dropped when Genre is set"
        );
        let removed = edit_mp4(&set, &[TagEdit::remove(TagField::Genre)]).unwrap();
        assert_eq!(
            read_mp4_tags(&removed).unwrap().get(TagField::Genre),
            None,
            "Genre must not resurrect from a QuickTime gnre entry"
        );
        assert!(!removed.windows(4).any(|w| w == b"gnre"));

        // Direct removal with only the QuickTime gnre entry
        // present (no ilst genre): the entry bytes go, and
        // the binary atom is never read back as text genre.
        let data = file_with_moov(&[bx(b"udta", &qt_gnre)]);
        assert_eq!(read_mp4_tags(&data).unwrap().get(TagField::Genre), None);
        let removed = edit_mp4(&data, &[TagEdit::remove(TagField::Genre)]).unwrap();
        assert_eq!(read_mp4_tags(&removed).unwrap().get(TagField::Genre), None);
        assert!(!removed.windows(4).any(|w| w == b"gnre"));
        assert!(!removed.windows(4).any(|w| w == b"Jazz"));
    }

    #[test]
    fn strip_completeness_gps_ldes_xmp_and_padding() {
        let xyz = [0xA9, b'x', b'y', b'z'];
        let udta = bx(
            b"udta",
            &[
                meta_with_ilst(&[
                    text_atom(&[0xA9, b'n', b'a', b'm'], "Keep Title"),
                    text_atom(&xyz, "+37.7749-122.4194/"),
                    text_atom(b"ldes", "Long secret description"),
                    text_atom(&[0xA9, b'c', b'm', b't'], "Secret comment"),
                ]),
                bx(&xyz, b"+37.7749-122.4194/"),
                bx(&[0xA9, b't', b'o', b'o'], b"SecretEncoder"),
                bx(&[0xA9, b'c', b'p', b'y'], b"SecretCopyright"),
                bx(b"hinf", &[0u8; 4]),
                xmp_uuid_box(b"<x:xmpmeta>nested-secret</x:xmpmeta>", true),
            ]
            .concat(),
        );
        let mut data = ftyp(b"isom");
        data.extend_from_slice(&bx(
            b"moov",
            &[udta, bx(b"free", b"STALE-ILST-COPY-IN-MOOV")].concat(),
        ));
        data.extend_from_slice(&bx(b"mdat", b"DATA"));
        data.extend_from_slice(&bx(b"free", b"STALE-ILST-COPY-TOPLEVEL"));
        data.extend_from_slice(&xmp_uuid_box(b"<x:xmpmeta>top-secret</x:xmpmeta>", true));

        // Comments strip drops ldes as well as the comment.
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
        assert!(!out.windows(23).any(|w| w == b"Long secret description"));
        assert!(!out.windows(14).any(|w| w == b"Secret comment"));
        assert_eq!(
            read_mp4_tags(&out).unwrap().get(TagField::Title),
            Some("Keep Title")
        );

        // EXIF strip drops GPS in both forms and both XMP
        // uuids (nested largesize included); title survives.
        let mut removed = Vec::new();
        let out = strip_mp4(
            &data,
            StripOptions {
                exif: true,
                comments: false,
                all_tags: false,
            },
            &mut removed,
        )
        .unwrap();
        assert!(!out.windows(18).any(|w| w == b"+37.7749-122.4194/"));
        assert!(!out.windows(13).any(|w| w == b"nested-secret"));
        assert!(!out.windows(10).any(|w| w == b"top-secret"));
        assert_eq!(
            read_mp4_tags(&out).unwrap().get(TagField::Title),
            Some("Keep Title")
        );

        // All-tags strip drops unknown user-data entries,
        // keeps structural hinf, and zeroes padding payloads.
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
        for secret in [
            &b"Keep Title"[..],
            b"SecretEncoder",
            b"SecretCopyright",
            b"STALE-ILST-COPY-IN-MOOV",
            b"STALE-ILST-COPY-TOPLEVEL",
            b"nested-secret",
            b"top-secret",
        ] {
            assert!(
                !out.windows(secret.len()).any(|w| w == secret),
                "strip left {} behind",
                String::from_utf8_lossy(secret)
            );
        }
        assert!(out.windows(4).any(|w| w == b"hinf"), "hinf is structural");
        assert!(read_mp4_tags(&out).unwrap().fields.is_empty());
    }

    #[test]
    fn offset_boxes_outside_shape_and_co64_overflow_refuse() {
        let title = text_atom(&[0xA9, b'n', b'a', b'm'], "T");
        let udta = bx(b"udta", &meta_with_ilst(std::slice::from_ref(&title)));
        let mut stco_body = Vec::new();
        stco_body.extend_from_slice(&0u32.to_be_bytes());
        stco_body.extend_from_slice(&1u32.to_be_bytes());
        stco_body.extend_from_slice(&9999u32.to_be_bytes());
        let stco = bx(b"stco", &stco_body);

        // stco smuggled inside an unlisted container in stbl.
        let stbl = bx(b"stbl", &bx(b"zzzz", &stco));
        let trak = bx(b"trak", &bx(b"mdia", &bx(b"minf", &stbl)));
        let data = file_with_moov(&[trak, udta.clone()]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // stco directly under trak (wrong parent).
        let data = file_with_moov(&[bx(b"trak", &stco), udta.clone()]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // iloc in a top-level meta (not the primary meta).
        let mut meta_body = Vec::new();
        meta_body.extend_from_slice(&0u32.to_be_bytes());
        meta_body.extend_from_slice(&bx(b"iloc", &[0u8; 8]));
        let mut data = ftyp(b"isom");
        data.extend_from_slice(&bx(b"meta", &meta_body));
        data.extend_from_slice(&bx(b"moov", &udta));
        data.extend_from_slice(&bx(b"mdat", b"DATA"));
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // Container nesting past the depth cap refuses.
        let mut nested = bx(b"stbl", &stco);
        for _ in 0..20 {
            nested = bx(b"udta", &nested);
        }
        let data = file_with_moov(&[nested, udta.clone()]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // stco under moov/udta/meta/ilst/stbl: the patcher
        // excludes ilst, so the scan must not accept a table
        // there as reachable.
        let udta_ilst_stbl = bx(b"udta", &meta_with_ilst(&[bx(b"stbl", &stco)]));
        let data = file_with_moov(&[udta_ilst_stbl]);
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // stco inside a moov nested in an unknown top-level
        // wrapper: only the top-level primary moov is
        // rebuilt and patched, so the nested copy's table
        // must refuse instead of going stale byte-exact.
        let nested_trak = bx(b"trak", &bx(b"mdia", &bx(b"minf", &bx(b"stbl", &stco))));
        let mut data = ftyp(b"isom");
        data.extend_from_slice(&bx(b"zzzz", &bx(b"moov", &nested_trak)));
        data.extend_from_slice(&bx(b"moov", &udta.clone()));
        data.extend_from_slice(&bx(b"mdat", b"DATA"));
        assert!(matches!(
            edit_mp4(&data, &[TagEdit::set(TagField::Title, "Longer Title")]),
            Err(PropertiesError::Unsupported(_))
        ));

        // co64 entry near u64::MAX in a growing moov refuses
        // instead of wrapping to a small offset.
        let mut co64_body = Vec::new();
        co64_body.extend_from_slice(&0u32.to_be_bytes());
        co64_body.extend_from_slice(&1u32.to_be_bytes());
        co64_body.extend_from_slice(&(u64::MAX - 1).to_be_bytes());
        let stbl = bx(b"stbl", &bx(b"co64", &co64_body));
        let trak = bx(b"trak", &bx(b"mdia", &bx(b"minf", &stbl)));
        let data = file_with_moov(&[trak, udta]);
        assert!(matches!(
            edit_mp4(
                &data,
                &[TagEdit::set(
                    TagField::Title,
                    "A Much Longer Replacement Title"
                )]
            ),
            Err(PropertiesError::Unsupported(_))
        ));
    }

    #[test]
    fn classic_quicktime_mov_without_ftyp() {
        let udta = bx(
            b"udta",
            &[
                bx(&[0xA9, b'n', b'a', b'm'], b"Classic Title"),
                meta_with_ilst(&[text_atom(&[0xA9, b'a', b'l', b'b'], "Classic Album")]),
            ]
            .concat(),
        );
        let mut data = Vec::new();
        data.extend_from_slice(&bx(b"wide", &[]));
        data.extend_from_slice(&bx(b"mdat", b"DATA"));
        data.extend_from_slice(&bx(b"moov", &udta));
        assert!(is_mp4(&data));
        let tags = read_mp4_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Classic Title"));
        assert_eq!(tags.get(TagField::Album), Some("Classic Album"));
        assert!(mp4_tag_fields(&data)
            .iter()
            .any(|(f, v)| *f == TagField::Title && v == "Classic Title"));
        let edited = edit_mp4(&data, &[TagEdit::set(TagField::Title, "Edited")]).unwrap();
        assert_eq!(
            read_mp4_tags(&edited).unwrap().get(TagField::Title),
            Some("Edited")
        );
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

        // No moov, no claim.
        let mut no_moov = bx(b"wide", &[]);
        no_moov.extend_from_slice(&bx(b"mdat", b"DATA"));
        assert!(!is_mp4(&no_moov));
    }

    #[test]
    fn kind_labels_are_printable_and_bounded() {
        assert_eq!(kind_label(&[0xA9, b'n', b'a', b'm']), "\u{00A9}nam");
        assert_eq!(kind_label(b"stco"), "stco");
        let hostile = kind_label(&[0x1B, b'[', b'3', b'1']);
        assert!(!hostile.contains('\u{1B}'), "ESC must not echo: {hostile}");
    }
}
