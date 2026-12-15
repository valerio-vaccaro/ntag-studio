//! Building and reading NDEF messages, and URL templates with mirror.

use crate::ntag::{Config, Mirror, USER_FIRST};

pub const TOKEN_UID: &str = "{UID}";
pub const TOKEN_CNT: &str = "{CNT}";
pub const TOKEN_BOTH: &str = "{UID}x{CNT}";

/// Abbreviated prefixes of the URI record (NFC Forum URI RTD).
const PREFIXES: [&str; 36] = [
    "",
    "http://www.",
    "https://www.",
    "http://",
    "https://",
    "tel:",
    "mailto:",
    "ftp://anonymous:anonymous@",
    "ftp://ftp.",
    "ftps://",
    "sftp://",
    "smb://",
    "nfs://",
    "ftp://",
    "dav://",
    "news:",
    "telnet://",
    "imap:",
    "rtsp://",
    "urn:",
    "pop:",
    "sip:",
    "sips:",
    "tftp:",
    "btspp://",
    "btl2cap://",
    "btgoep://",
    "tcpobex://",
    "irdaobex://",
    "file://",
    "urn:epc:id:",
    "urn:epc:tag:",
    "urn:epc:pat:",
    "urn:epc:raw:",
    "urn:epc:",
    "urn:nfc:",
];

#[derive(Debug, Clone, PartialEq)]
pub struct UrlMessage {
    /// Content to write from page 4 onwards (including the NDEF TLV).
    pub data: Vec<u8>,
    pub mirror: Mirror,
    pub mirror_page: u8,
    pub mirror_byte: u8,
}

/// Checks the form of the URL (placeholders allowed) and trims spaces.
pub fn check_url(template: &str) -> Result<&str, String> {
    let t = template.trim();
    if t.is_empty() {
        return Err("Enter a URL".into());
    }
    if let Some(c) = t.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!(
            "Character {c:?} not allowed: use percent-encoding (%XX)"
        ));
    }
    let (scheme, rest) = t
        .split_once(':')
        .ok_or("Missing scheme: start the URL with https://")?;
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return Err("Invalid URL scheme: start with https://".into());
    }
    if rest.trim_start_matches('/').is_empty() {
        return Err("Incomplete URL".into());
    }
    Ok(t)
}

/// NDEF record with a URL, and the number of bytes to add to a position in
/// the URL to get the one in the record (negative if the prefix is
/// abbreviated).
pub fn uri_record(url: &str) -> (Vec<u8>, isize) {
    let (code, prefix) = PREFIXES
        .iter()
        .enumerate()
        .filter(|(_, p)| url.starts_with(*p))
        .max_by_key(|(_, p)| p.len())
        .unwrap();
    let mut payload = vec![code as u8];
    payload.extend_from_slice(&url.as_bytes()[prefix.len()..]);

    // Single record (MB, ME), TNF 1 "well known", type "U"; SR if short.
    let mut record = Vec::new();
    if let Ok(len) = u8::try_from(payload.len()) {
        record.extend([0xD1, 1, len, b'U']);
    } else {
        record.extend([0xC1, 1]);
        record.extend((payload.len() as u32).to_be_bytes());
        record.push(b'U');
    }
    let shift = record.len() as isize + 1 - prefix.len() as isize;
    record.extend(payload);
    (record, shift)
}

/// Wraps an NDEF message in the TLV used by block-based tags. Also returns
/// the length of the header.
pub fn tlv(record: &[u8], capacity: usize) -> Result<(Vec<u8>, usize), String> {
    let mut data = vec![0x03];
    if record.len() < 0xFF {
        data.push(record.len() as u8);
    } else {
        data.push(0xFF);
        data.extend((record.len() as u16).to_be_bytes());
    }
    let header = data.len();
    data.extend(record);
    data.push(0xFE);
    if data.len() > capacity {
        return Err(format!(
            "URL too long: {} bytes needed, {capacity} available",
            data.len()
        ));
    }
    Ok((data, header))
}

/// Turns a URL with placeholders into the user memory content of an NTAG21x
/// with `capacity` bytes for NDEF data.
pub fn build_url(template: &str, capacity: usize) -> Result<UrlMessage, String> {
    let t = check_url(template)?;
    let (mirror, token) = if t.contains(TOKEN_BOTH) {
        (Mirror::UidCounter, TOKEN_BOTH)
    } else if t.contains(TOKEN_UID) && t.contains(TOKEN_CNT) {
        return Err(format!(
            "The chip can only write UID and counter joined by an “x”: use {TOKEN_BOTH}"
        ));
    } else if t.contains(TOKEN_UID) {
        (Mirror::Uid, TOKEN_UID)
    } else if t.contains(TOKEN_CNT) {
        (Mirror::Counter, TOKEN_CNT)
    } else {
        (Mirror::None, "")
    };

    let (url, mirror_pos) = if mirror == Mirror::None {
        (t.to_owned(), None)
    } else {
        let pos = t.find(token).unwrap();
        (t.replacen(token, &placeholder(mirror), 1), Some(pos))
    };
    if url.contains(['{', '}']) {
        return Err(
            "Only one placeholder is allowed; other braces must be encoded (%7B %7D)".into(),
        );
    }

    let (record, shift) = uri_record(&url);
    let (data, header) = tlv(&record, capacity)?;
    let (mut mirror_page, mut mirror_byte) = (0, 0);
    if let Some(pos) = mirror_pos {
        let offset = (header + pos).strict_add_signed(shift);
        mirror_page = USER_FIRST + (offset / 4) as u8;
        mirror_byte = (offset % 4) as u8;
    }
    Ok(UrlMessage {
        data,
        mirror,
        mirror_page,
        mirror_byte,
    })
}

fn placeholder(mirror: Mirror) -> String {
    match mirror {
        Mirror::UidCounter => format!("{}x{}", "0".repeat(14), "0".repeat(6)),
        m => "0".repeat(m.len()),
    }
}

/// Text that the chip inserts in place of the placeholder.
pub fn mirror_text(mirror: Mirror, uid: &[u8], counter: u32) -> String {
    let uid = crate::ntag::hex(uid);
    match mirror {
        Mirror::None => String::new(),
        Mirror::Uid => uid,
        Mirror::Counter => format!("{counter:06X}"),
        Mirror::UidCounter => format!("{uid}x{counter:06X}"),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Content {
    Uri(String),
    Text { lang: String, text: String },
    Other { kind: String, size: usize },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub content: Content,
    /// Position of the payload in user memory.
    payload_offset: usize,
    /// Length of the expanded URI prefix, which is not in memory.
    prefix_len: usize,
}

impl Record {
    /// Position in the URL of the byte found at `offset` in memory.
    pub fn url_position(&self, offset: usize) -> Option<usize> {
        Some(self.prefix_len + offset.checked_sub(self.payload_offset + 1)?)
    }
}

/// Parses an NDEF message without TLV (file of type 4 tags).
pub fn parse_message(msg: &[u8]) -> Vec<Record> {
    parse_records(msg, 0, msg.len())
}

/// First URL contained in the message.
pub fn first_url(records: &[Record]) -> Option<&str> {
    records.iter().find_map(|r| match &r.content {
        Content::Uri(u) => Some(u.as_str()),
        _ => None,
    })
}

/// Parses user memory (from page 4). Truncated or inconsistent data ends
/// the parsing without errors: whatever was decoded is returned.
pub fn parse(mem: &[u8]) -> Vec<Record> {
    let mut i = 0;
    while let Some(&tag) = mem.get(i) {
        match tag {
            0x00 => {
                i += 1;
                continue;
            }
            0xFE => break,
            _ => {}
        }
        let (len, start) = match mem.get(i + 1) {
            Some(0xFF) => match mem.get(i + 2..i + 4) {
                Some(b) => (u16::from_be_bytes([b[0], b[1]]) as usize, i + 4),
                None => break,
            },
            Some(&l) => (l as usize, i + 2),
            None => break,
        };
        if tag == 0x03 {
            let end = (start + len).min(mem.len());
            return parse_records(mem, start, end);
        }
        i = start + len;
    }
    Vec::new()
}

fn parse_records(mem: &[u8], mut i: usize, end: usize) -> Vec<Record> {
    let mut out = Vec::new();
    while let Some((rec, next)) = parse_record(mem, i, end) {
        out.push(rec);
        i = next;
    }
    out
}

fn parse_record(mem: &[u8], mut i: usize, end: usize) -> Option<(Record, usize)> {
    let mem = mem.get(..end)?;
    let header = *mem.get(i)?;
    let type_len = *mem.get(i + 1)? as usize;
    i += 2;
    let payload_len = if header & 0x10 != 0 {
        i += 1;
        *mem.get(i - 1)? as usize
    } else {
        i += 4;
        u32::from_be_bytes(mem.get(i - 4..i)?.try_into().ok()?) as usize
    };
    let id_len = if header & 0x08 != 0 {
        i += 1;
        *mem.get(i - 1)? as usize
    } else {
        0
    };
    let kind = mem.get(i..i + type_len)?;
    i += type_len + id_len;
    let next = i.checked_add(payload_len)?;
    let payload = mem.get(i..next)?;

    let mut prefix_len = 0;
    let content = match (header & 7, kind, payload) {
        (1, b"U", [code, rest @ ..]) => {
            let prefix = PREFIXES.get(*code as usize).unwrap_or(&"");
            prefix_len = prefix.len();
            Content::Uri(format!("{prefix}{}", String::from_utf8_lossy(rest)))
        }
        (1, b"T", [status, rest @ ..])
            if status & 0x80 == 0 && rest.len() >= (status & 0x3F) as usize =>
        {
            let (lang, text) = rest.split_at((status & 0x3F) as usize);
            Content::Text {
                lang: String::from_utf8_lossy(lang).into(),
                text: String::from_utf8_lossy(text).into(),
            }
        }
        (tnf, ..) => Content::Other {
            kind: match tnf {
                0 => "empty".into(),
                _ => String::from_utf8_lossy(kind).into(),
            },
            size: payload.len(),
        },
    };
    let record = Record {
        content,
        payload_offset: i,
        prefix_len,
    };
    Some((record, next))
}

/// Rebuilds the template with placeholders from the URL that was read and the
/// mirror position configured in the chip.
pub fn url_to_template(record: &Record, cfg: &Config) -> Option<String> {
    let Content::Uri(url) = &record.content else {
        return None;
    };
    let token = match cfg.mirror {
        Mirror::None => return Some(url.clone()),
        Mirror::Uid => TOKEN_UID,
        Mirror::Counter => TOKEN_CNT,
        Mirror::UidCounter => TOKEN_BOTH,
    };
    let range = cfg.mirror_range();
    let in_template = || {
        let mirror = range.start.checked_sub(USER_FIRST as usize * 4)?;
        let pos = record.url_position(mirror)?;
        let (head, tail) = (url.get(..pos)?, url.get(pos + range.len()..)?);
        Some(format!("{head}{token}{tail}"))
    };
    Some(in_template().unwrap_or_else(|| url.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_url(t: &str) -> Result<UrlMessage, String> {
        super::build_url(t, 496)
    }

    #[test]
    fn simple_url() {
        let m = build_url("https://example.com").unwrap();
        assert_eq!(m.data, b"\x03\x10\xD1\x01\x0CU\x04example.com\xFE");
        assert_eq!(m.mirror, Mirror::None);
    }

    #[test]
    fn mirror_points_at_placeholder() {
        for (tpl, zeros) in [
            ("https://example.com/?u={UID}", "00000000000000"),
            ("https://example.com/?c={CNT}&z=1", "000000"),
            ("http://www.a.it/{UID}x{CNT}/q", "00000000000000x000000"),
        ] {
            let m = build_url(tpl).unwrap();
            let at = (m.mirror_page - 4) as usize * 4 + m.mirror_byte as usize;
            assert_eq!(&m.data[at..at + zeros.len()], zeros.as_bytes());
            assert_ne!(m.data[at - 1], b'0');

            let cfg = Config {
                mirror: m.mirror,
                mirror_page: m.mirror_page,
                mirror_byte: m.mirror_byte,
                ..Default::default()
            };
            let rec = &parse(&m.data)[0];
            assert_eq!(url_to_template(rec, &cfg).unwrap(), tpl);
        }
    }

    #[test]
    fn long_url_boundaries() {
        for n in [
            230, 239, 240, 241, 242, 243, 244, 245, 246, 247, 248, 250, 300, 461,
        ] {
            let tpl = format!("https://e.it/{}?u={{UID}}", "a".repeat(n));
            let m = build_url(&tpl).unwrap();
            let want = tpl.replace("{UID}", &"0".repeat(14));
            assert_eq!(parse(&m.data)[0].content, Content::Uri(want));
        }
        assert!(build_url(&format!("https://e.it/{}?u={{UID}}", "a".repeat(462))).is_err());
    }

    #[test]
    fn rejects_bad_templates() {
        for bad in [
            "",
            "example.com",
            "https://",
            "https://a b",
            "https://è.it",
            "https://a.it/{UID}{CNT}",
            "https://a.it/{UID}/{UID}",
            "https://a.it/{foo}",
        ] {
            assert!(build_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parse_is_robust() {
        // Lock control TLV as from the factory, then an empty message.
        assert!(parse(&[1, 3, 0xA0, 0x0C, 0x34, 3, 0, 0xFE]).is_empty());
        let text = b"\x03\x08\xD1\x01\x04T\x02itA\xFE";
        assert!(matches!(&parse(text)[0].content,
            Content::Text { lang, text } if lang == "it" && text == "A"));
        // No panic on arbitrary or truncated data.
        let full = build_url("https://example.com/{UID}").unwrap().data;
        for n in 0..full.len() {
            parse(&full[..n]);
        }
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                parse(&[3, 20, a, b, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1, 2]);
                parse(&[a, b, 1, 2, 3]);
            }
        }
    }
}
