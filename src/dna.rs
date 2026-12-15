//! NTAG424 DNA: files, AES keys and dynamic messages (SUN/SDM), following the
//! NT4H2421Gx datasheet and application note AN12196.

use crate::crypto::{self, Key, cmac, cmac_short};
use crate::ndef::{self, Content, Record};
use crate::ntag::hex;
use crate::originality;
use crate::tag::{Details, Originality, Session, TagInfo};
use crate::transport::{Framing, Target};

pub const TOKEN_UID: &str = "{UID}";
pub const TOKEN_CNT: &str = "{CNT}";
pub const TOKEN_PICC: &str = "{PICC}";
pub const TOKEN_CMAC: &str = "{CMAC}";

pub const FACTORY_KEY: Key = [0; 16];
pub const KEYS: usize = 5;
/// Size of the NDEF file.
pub const NDEF_FILE: usize = 256;
const NDEF_FILE_NO: u8 = 2;
pub const FILE_NAMES: [&str; 3] = ["Capability Container", "NDEF", "Proprietary"];
/// Access rights, in addition to key numbers 0-4.
pub const FREE: u8 = 0xE;
pub const NEVER: u8 = 0xF;
/// Data bytes per command: fits in one frame with every reader.
const CHUNK: usize = 48;

pub const SELECT_APP: &[u8] = &[
    0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
];
pub const SELECT_NDEF: &[u8] = &[0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x04];

/// Positions, in the NDEF file, of the data the chip inserts on every read.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Sdm {
    pub uid: Option<usize>,
    pub counter: Option<usize>,
    pub picc: Option<usize>,
    pub mac_input: Option<usize>,
    pub mac: Option<usize>,
    /// Position and length of the encrypted data (read only).
    pub enc: Option<(usize, usize)>,
    pub limit: Option<u32>,
    pub mirrors_uid: bool,
    pub mirrors_counter: bool,
    /// Key that encrypts UID and counter (or [`FREE`]: clear text).
    pub meta_key: u8,
    /// Key used to compute the CMAC.
    pub file_key: u8,
    pub counter_key: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FileSettings {
    /// 0 clear text, 1 with MAC, 3 encrypted.
    pub comm: u8,
    pub read: u8,
    pub write: u8,
    pub read_write: u8,
    pub change: u8,
    pub sdm: Option<Sdm>,
}

fn u24(b: &[u8]) -> Option<(usize, &[u8])> {
    let (n, rest) = b.split_first_chunk::<3>()?;
    Some((u32::from_le_bytes([n[0], n[1], n[2], 0]) as usize, rest))
}

impl FileSettings {
    /// Factory settings of the NDEF file.
    pub fn factory() -> Self {
        Self {
            comm: 0,
            read: FREE,
            write: FREE,
            read_write: FREE,
            change: 0,
            sdm: None,
        }
    }

    /// Free read, write with key 0.
    fn locked() -> Self {
        Self {
            write: 0,
            read_write: 0,
            ..Self::factory()
        }
    }

    /// Body of ChangeFileSettings.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![
            self.comm | (self.sdm.is_some() as u8) << 6,
            self.read_write << 4 | self.change,
            self.read << 4 | self.write,
        ];
        let Some(s) = &self.sdm else { return v };
        v.push(
            1 | (s.mirrors_uid as u8) << 7
                | (s.mirrors_counter as u8) << 6
                | (s.limit.is_some() as u8) << 5
                | (s.enc.is_some() as u8) << 4,
        );
        v.extend([0xF0 | s.counter_key, s.meta_key << 4 | s.file_key]);
        let offsets = [
            s.uid,
            s.counter,
            s.picc,
            s.mac_input,
            s.enc.map(|e| e.0),
            s.enc.map(|e| e.1),
            s.mac,
            s.limit.map(|l| l as usize),
        ];
        for n in offsets.into_iter().flatten() {
            v.extend(&(n as u32).to_le_bytes()[..3]);
        }
        v
    }

    /// Reads the body of ChangeFileSettings.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (&[option, rw_change, read_write], rest) = b.split_first_chunk()?;
        let mut out = Self {
            comm: option & 3,
            read: read_write >> 4,
            write: read_write & 0xF,
            read_write: rw_change >> 4,
            change: rw_change & 0xF,
            sdm: None,
        };
        if option & 0x40 == 0 {
            return Some(out);
        }
        let (&[mode, counter, keys], mut rest) = rest.split_first_chunk()?;
        let mut s = Sdm {
            mirrors_uid: mode & 0x80 != 0,
            mirrors_counter: mode & 0x40 != 0,
            meta_key: keys >> 4,
            file_key: keys & 0xF,
            counter_key: counter & 0xF,
            ..Sdm::default()
        };
        let mut next = |present: bool| -> Option<Option<usize>> {
            if !present {
                return Some(None);
            }
            let (n, r) = u24(rest)?;
            rest = r;
            Some(Some(n))
        };
        let plain = s.meta_key == FREE;
        let mac = s.file_key != NEVER;
        let enc = mode & 0x10 != 0;
        s.uid = next(plain && s.mirrors_uid)?;
        s.counter = next(plain && s.mirrors_counter)?;
        s.picc = next((s.meta_key as usize) < KEYS)?;
        s.mac_input = next(mac)?;
        s.enc = next(enc)?.zip(next(enc)?);
        s.mac = next(mac)?;
        s.limit = next(mode & 0x20 != 0)?.map(|n| n as u32);
        out.sdm = Some(s);
        Some(out)
    }

    /// Response to GetFileSettings: type, options, rights, size, SDM.
    fn from_response(b: &[u8]) -> Option<Self> {
        if b.len() < 7 || b[0] != 0 {
            return None;
        }
        Self::decode(&[&b[1..4], &b[7..]].concat())
    }
}

/// "free", "never" or the required key.
pub fn access_label(v: u8) -> String {
    match v {
        FREE => "free".into(),
        NEVER => "never".into(),
        k => format!("key {k}"),
    }
}

#[derive(Clone, Debug)]
pub struct DnaInfo {
    /// Hardware and software versions and production week.
    pub version: String,
    pub tag_tamper: bool,
    pub originality: Originality,
    pub files: [Option<FileSettings>; 3],
    pub key_versions: [Option<u8>; KEYS],
    pub authenticated: bool,
    /// NDEF message, without the leading length.
    pub message: Vec<u8>,
}

impl DnaInfo {
    pub fn ndef_settings(&self) -> Option<&FileSettings> {
        self.files[NDEF_FILE_NO as usize - 1].as_ref()
    }
}

/// Desired content for the tag.
#[derive(Clone, Debug, PartialEq)]
pub struct DnaUrl {
    pub template: String,
    /// Key for `{PICC}`.
    pub meta_key: u8,
    /// Key for `{CMAC}`.
    pub file_key: u8,
    /// Write only with key 0.
    pub protect: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DnaOp {
    Url(DnaUrl),
    ChangeKey { number: u8, old: Key, new: Key },
    Reset,
}

/// NDEF file content and matching settings.
#[derive(Debug, Clone, PartialEq)]
pub struct DnaMessage {
    pub data: Vec<u8>,
    pub settings: FileSettings,
}

impl DnaUrl {
    pub fn build(&self) -> Result<DnaMessage, String> {
        let template = ndef::check_url(&self.template)?;
        let mut url = template.to_owned();
        // Each placeholder becomes a run of zeros as long as the data
        // the chip will write in its place.
        let tokens = [
            (TOKEN_UID, 14),
            (TOKEN_CNT, 6),
            (TOKEN_PICC, 32),
            (TOKEN_CMAC, 16),
        ];
        let mut found: Vec<(usize, usize, usize)> = tokens
            .iter()
            .enumerate()
            .filter_map(|(i, (t, len))| Some((template.find(t)?, i, *len)))
            .collect();
        found.sort();
        let mut at = [None; 4];
        for (_, i, len) in found {
            let pos = url.find(tokens[i].0).expect("placeholder already found");
            url = url.replacen(tokens[i].0, &"0".repeat(len), 1);
            at[i] = Some(pos);
        }
        if url.contains(['{', '}']) {
            return Err(
                "Each placeholder is allowed only once; other braces must be encoded (%7B %7D)"
                    .into(),
            );
        }
        let [uid, counter, picc, mac] = at;
        if picc.is_some() && (uid.is_some() || counter.is_some()) {
            return Err(format!(
                "{TOKEN_PICC} already contains UID and counter: remove {TOKEN_UID} and {TOKEN_CNT}"
            ));
        }
        if mac.is_some() && picc.is_none() && !(uid.is_some() && counter.is_some()) {
            return Err(format!(
                "{TOKEN_CMAC} authenticates UID and counter: add {TOKEN_PICC}, or {TOKEN_UID} and {TOKEN_CNT}"
            ));
        }
        if self.meta_key as usize >= KEYS || self.file_key as usize >= KEYS {
            return Err("Keys go from 0 to 4".into());
        }

        let (record, shift) = ndef::uri_record(&url);
        let mut data = (record.len() as u16).to_be_bytes().to_vec();
        data.extend(record);
        if data.len() > NDEF_FILE {
            return Err(format!(
                "URL too long: {} bytes needed, {NDEF_FILE} available",
                data.len()
            ));
        }
        let offset = |pos: usize| (2 + pos).strict_add_signed(shift);
        let dynamic = at.iter().any(Option::is_some);
        let mut settings = if self.protect {
            FileSettings::locked()
        } else {
            FileSettings::factory()
        };
        settings.sdm = dynamic.then(|| Sdm {
            uid: uid.map(offset),
            counter: counter.map(offset),
            picc: picc.map(offset),
            // MAC over an empty message: it authenticates only UID and counter.
            mac_input: mac.map(offset),
            mac: mac.map(offset),
            enc: None,
            limit: None,
            mirrors_uid: uid.is_some() || picc.is_some(),
            mirrors_counter: counter.is_some() || picc.is_some(),
            meta_key: if picc.is_some() { self.meta_key } else { FREE },
            file_key: if mac.is_some() { self.file_key } else { NEVER },
            counter_key: NEVER,
        });
        Ok(DnaMessage { data, settings })
    }

    /// Rebuilds the form from a tag that was read.
    pub fn from_tag(records: &[Record], settings: &FileSettings) -> Option<Self> {
        let (record, mut template) = records.iter().find_map(|r| match &r.content {
            Content::Uri(u) => Some((r, u.clone())),
            _ => None,
        })?;
        let sdm = settings.sdm.clone().unwrap_or_default();
        let mut tokens: Vec<_> = [
            (sdm.uid, TOKEN_UID, 14),
            (sdm.counter, TOKEN_CNT, 6),
            (sdm.picc, TOKEN_PICC, 32),
            (sdm.mac, TOKEN_CMAC, 16),
        ]
        .into_iter()
        .filter_map(|(o, t, n)| Some((record.url_position(o?.checked_sub(2)?)?, t, n)))
        .collect();
        // From the last one: earlier positions stay valid.
        tokens.sort_by_key(|t| std::cmp::Reverse(t.0));
        for (pos, token, len) in tokens {
            template.get(pos..pos + len)?;
            template.replace_range(pos..pos + len, token);
        }
        let key = |k: u8, default| if (k as usize) < KEYS { k } else { default };
        Some(Self {
            template,
            meta_key: key(sdm.meta_key, 0),
            file_key: key(sdm.file_key, 0),
            protect: settings.write != FREE && settings.read_write != FREE,
        })
    }
}

/// UID and counter contained in a dynamic URL.
#[derive(Debug, Clone, PartialEq)]
pub struct Sun {
    pub uid: Vec<u8>,
    pub counter: u32,
    /// `None` if the URL does not contain a CMAC.
    pub authentic: Option<bool>,
}

pub fn sun_mac(file_key: &Key, uid: &[u8], counter: u32, message: &[u8]) -> [u8; 8] {
    let mut sv2 = vec![0x3C, 0xC3, 0x00, 0x01, 0x00, 0x80];
    sv2.extend(uid);
    sv2.extend(&counter.to_le_bytes()[..3]);
    sv2.resize(16, 0);
    cmac_short(&cmac(file_key, &sv2), message)
}

/// Decrypts and verifies the last message read, as a server would.
pub fn check_sun(message: &[u8], sdm: &Sdm, meta: &Key, file: &Key) -> Result<Sun, String> {
    // Positions refer to the file, which starts with two length
    // bytes.
    let text = |at: usize, len: usize| {
        let at = at.checked_sub(2)?;
        std::str::from_utf8(message.get(at..at + len)?).ok()
    };
    let bytes = |at: usize, len: usize| -> Option<Vec<u8>> {
        let t = text(at, len * 2)?;
        (0..len)
            .map(|i| u8::from_str_radix(t.get(i * 2..i * 2 + 2)?, 16).ok())
            .collect()
    };
    const BAD: &str = "Dynamic data in the message cannot be read";
    let (uid, counter) = if let Some(at) = sdm.picc {
        let enc = bytes(at, 16).ok_or(BAD)?;
        let p = crypto::decrypt(meta, [0; 16], &enc);
        if p[0] != 0xC7 {
            return Err("The key for {PICC} is not the tag's".into());
        }
        let counter = u32::from_le_bytes([p[8], p[9], p[10], 0]);
        (p[1..8].to_vec(), counter)
    } else if let (Some(u), Some(c)) = (sdm.uid, sdm.counter) {
        let c = bytes(c, 3).ok_or(BAD)?;
        (
            bytes(u, 7).ok_or(BAD)?,
            u32::from_be_bytes([0, c[0], c[1], c[2]]),
        )
    } else {
        return Err("The URL does not contain both UID and counter".into());
    };
    let authentic = match (sdm.mac_input, sdm.mac) {
        (Some(from), Some(to)) => {
            let covered = from
                .checked_sub(2)
                .and_then(|f| message.get(f..to.checked_sub(2)?))
                .ok_or(BAD)?;
            let mac = bytes(to, 8).ok_or(BAD)?;
            Some(mac == sun_mac(file, &uid, counter, covered))
        }
        _ => None,
    };
    Ok(Sun {
        uid,
        counter,
        authentic,
    })
}

/// EV2 secure channel opened with a key.
#[derive(Clone)]
pub struct Channel {
    pub enc: Key,
    pub mac: Key,
    pub ti: [u8; 4],
    pub counter: u16,
}

impl Channel {
    pub fn new(key: &Key, a: &Key, b: &Key, ti: [u8; 4]) -> Self {
        let derive = |label: [u8; 2]| {
            let mut sv = vec![label[0], label[1], 0x00, 0x01, 0x00, 0x80];
            sv.extend(&a[..2]);
            sv.extend((0..6).map(|i| a[2 + i] ^ b[i]));
            sv.extend(&b[6..]);
            sv.extend(&a[8..]);
            cmac(key, &sv)
        };
        Self {
            enc: derive([0xA5, 0x5A]),
            mac: derive([0x5A, 0xA5]),
            ti,
            counter: 0,
        }
    }

    pub fn iv(&self) -> Key {
        let mut b = [0; 16];
        b[..2].copy_from_slice(&[0xA5, 0x5A]);
        b[2..6].copy_from_slice(&self.ti);
        b[6..8].copy_from_slice(&self.counter.to_le_bytes());
        crypto::encrypt(&self.enc, [0; 16], &b).try_into().unwrap()
    }

    /// MAC of a command (`code` = INS) or of a response (`code` = status).
    pub fn sign(&self, code: u8, data: &[u8]) -> [u8; 8] {
        let mut m = vec![code];
        m.extend(self.counter.to_le_bytes());
        m.extend(self.ti);
        m.extend(data);
        cmac_short(&self.mac, &m)
    }

    /// Body of a fully encrypted command.
    pub fn wrap(&self, ins: u8, header: &[u8], data: &[u8]) -> Vec<u8> {
        let mut body = header.to_vec();
        body.extend(crypto::encrypt(&self.enc, self.iv(), &crypto::pad(data)));
        let mac = self.sign(ins, &body);
        body.extend(mac);
        body
    }
}

/// Plaintext data of ChangeKey.
pub fn key_data(number: u8, old: &Key, new: &Key, version: u8) -> Vec<u8> {
    if number == 0 {
        return [&new[..], &[version]].concat();
    }
    let mut v: Vec<u8> = old.iter().zip(new).map(|(a, b)| a ^ b).collect();
    v.push(version);
    v.extend(crypto::crc32(new));
    v
}

/// Readable response to GetVersion, at least 14 bytes long.
pub fn version_text(v: &[u8]) -> String {
    let made = match v.get(26..28) {
        // Week and year in BCD.
        Some([w, y]) if *y != 0 => format!(" · made in week {w:02X}/20{y:02X}"),
        _ => String::new(),
    };
    format!(
        "hardware {:X}.{:X}, software {:X}.{:X}{made}",
        v[3], v[4], v[10], v[11]
    )
}

fn status_text(status: u8) -> String {
    let text = match status {
        0x0E => "not enough memory",
        0x1C => "command not allowed",
        0x1E => "wrong previous key or corrupted data",
        0x40 => "no such key",
        0x7E => "wrong length",
        0x9D => "permission denied",
        0x9E => "invalid parameter",
        0xAD => "too many wrong attempts, try again later",
        0xAE => "authentication rejected",
        0xBE => "outside the file limits",
        0xCA => "command aborted",
        0xDE => "it already exists",
        0xF0 => "no such file",
        _ => return format!("error 91{status:02X}"),
    };
    format!("{text} (91{status:02X})")
}

impl Session<'_> {
    pub(crate) fn iso(&mut self, tx: &[u8]) -> Result<Vec<u8>, String> {
        let mut rx = self.t.transceive(tx, Framing::Managed)?;
        match rx.split_last_chunk::<2>() {
            Some((data, [0x90, 0x00])) => {
                let n = data.len();
                rx.truncate(n);
                Ok(rx)
            }
            Some((_, sw)) => Err(format!("error {}", hex(sw))),
            None => Err("incomplete response".into()),
        }
    }

    /// Native command wrapped in an APDU; returns data and status.
    pub(crate) fn native(&mut self, ins: u8, data: &[u8]) -> Result<(Vec<u8>, u8), String> {
        let mut tx = vec![0x90, ins, 0, 0];
        if !data.is_empty() {
            tx.push(data.len() as u8);
            tx.extend(data);
        }
        tx.push(0);
        let mut rx = self.t.transceive(&tx, Framing::Managed)?;
        match rx.split_last_chunk::<2>() {
            // 00 success, AF more data, 90 success (Read_Sig only).
            Some((data, &[0x91, s @ (0x00 | 0xAF | 0x90)])) => {
                let n = data.len();
                rx.truncate(n);
                Ok((rx, s))
            }
            Some((_, &[0x91, s])) => Err(status_text(s)),
            Some((_, sw)) => Err(format!("error {}", hex(sw))),
            None => Err("incomplete response".into()),
        }
    }

    /// GetVersion: hardware (7 bytes), software (7), production (14).
    pub(crate) fn iso_version(&mut self) -> Result<Vec<u8>, String> {
        let (mut out, mut status) = self.native(0x60, &[])?;
        for _ in 0..3 {
            if status != 0xAF {
                break;
            }
            let (more, s) = self.native(0xAF, &[])?;
            out.extend(more);
            status = s;
        }
        if out.len() < 14 {
            return Err("incomplete version".into());
        }
        Ok(out)
    }

    fn dna_file(&mut self) -> Result<Vec<u8>, String> {
        self.iso(SELECT_APP)?;
        self.iso(SELECT_NDEF)?;
        let mut out = Vec::new();
        while out.len() < NDEF_FILE {
            let n = CHUNK.min(NDEF_FILE - out.len());
            let part = self.iso(&[0x00, 0xB0, 0x00, out.len() as u8, n as u8])?;
            if part.len() != n {
                return Err(format!("read {} bytes instead of {n}", part.len()));
            }
            out.extend(part);
        }
        Ok(out)
    }

    fn dna_settings(&mut self, file: u8) -> Option<FileSettings> {
        let (b, _) = self.native(0xF5, &[file]).ok()?;
        FileSettings::from_response(&b)
    }

    /// AuthenticateEV2First.
    fn dna_auth(&mut self, number: u8, key: &Key) -> Result<Channel, String> {
        let fail = |e| format!("Key {number} rejected by the tag: {e}");
        let (b, _) = self.native(0x71, &[number, 0]).map_err(fail)?;
        if b.len() != 16 {
            return Err(fail("invalid response".into()));
        }
        let mut rnd_b: Key = crypto::decrypt(key, [0; 16], &b).try_into().unwrap();
        let original_b = rnd_b;
        rnd_b.rotate_left(1);
        let mut rnd_a = [0; 16];
        getrandom::fill(&mut rnd_a).map_err(|e| format!("random generator: {e}"))?;
        let token = crypto::encrypt(key, [0; 16], &[rnd_a, rnd_b].concat());
        let (r, _) = self.native(0xAF, &token).map_err(fail)?;
        let r = crypto::decrypt(key, [0; 16], &r);
        let mut expected = rnd_a;
        expected.rotate_left(1);
        // The tag must prove that it knows the key too.
        if r.len() != 32 || r[4..20] != expected {
            return Err(fail("the tag did not prove that it knows it".into()));
        }
        let ti = r[..4].try_into().unwrap();
        Ok(Channel::new(key, &rnd_a, &original_b, ti))
    }

    fn secure(
        &mut self,
        ch: &mut Channel,
        ins: u8,
        header: &[u8],
        data: &[u8],
    ) -> Result<(), String> {
        let body = ch.wrap(ins, header, data);
        let (r, _) = self.native(ins, &body)?;
        ch.counter += 1;
        // Changing the key in use ends the session: no MAC.
        let ends = ins == 0xC4 && header == [0];
        if !ends && r != ch.sign(0, &[]) {
            return Err("the tag's response is not authentic".into());
        }
        Ok(())
    }

    fn set_ndef_settings(&mut self, key0: &Key, s: &FileSettings) -> Result<(), String> {
        self.iso(SELECT_APP)?;
        let mut ch = self.dna_auth(0, key0)?;
        self.secure(&mut ch, 0x5F, &[NDEF_FILE_NO], &s.encode())
            .map_err(|e| format!("NDEF file settings: {e}"))
    }

    fn write_ndef_file(&mut self, offset: usize, data: &[u8]) -> Result<(), String> {
        for (i, part) in data.chunks(CHUNK).enumerate() {
            let at = (offset + i * CHUNK) as u32;
            let mut body = vec![NDEF_FILE_NO];
            body.extend(&at.to_le_bytes()[..3]);
            body.extend(&(part.len() as u32).to_le_bytes()[..3]);
            body.extend(part);
            self.native(0x8D, &body)
                .map_err(|e| format!("Writing the NDEF file: {e}"))?;
        }
        Ok(())
    }

    fn change_key(
        &mut self,
        key0: &Key,
        number: u8,
        old: &Key,
        new: &Key,
        version: u8,
    ) -> Result<(), String> {
        self.iso(SELECT_APP)?;
        let mut ch = self.dna_auth(0, key0)?;
        self.secure(
            &mut ch,
            0xC4,
            &[number],
            &key_data(number, old, new, version),
        )
        .map_err(|e| format!("Changing key {number}: {e}"))?;
        self.iso(SELECT_APP)?;
        self.dna_auth(number, new)
            .map_err(|e| format!("Verification of the new key failed: {e}"))?;
        Ok(())
    }

    pub(crate) fn read_dna(
        &mut self,
        target: Target,
        key0: Option<&Key>,
    ) -> Result<TagInfo, String> {
        (self.progress)("Reading the NDEF file…", 0.2);
        let v = self.iso_version()?;
        // A read-protected file is shown as empty, with its settings.
        let file = self.dna_file();
        (self.progress)("Reading the settings…", 0.6);
        self.iso(SELECT_APP)?;
        let files = [1, 2, 3].map(|n| self.dna_settings(n));
        let free = files[1]
            .as_ref()
            .is_none_or(|s| s.read == FREE || s.read_write == FREE);
        let file = match file {
            Ok(f) => f,
            Err(_) if !free => vec![0; 2],
            Err(e) => return Err(format!("Reading the NDEF file: {e}")),
        };
        let len = u16::from_be_bytes([file[0], file[1]]) as usize;
        let message = file[2..(2 + len).min(file.len())].to_vec();
        let key_versions = std::array::from_fn(|k| {
            let (b, _) = self.native(0x64, &[k as u8]).ok()?;
            b.first().copied()
        });
        // With random UID enabled the signature cannot be verified.
        let originality = match self.native(0x3C, &[0]) {
            Ok((sig, _)) if originality::verify_dna(&target.uid, &sig) => Originality::Genuine,
            Ok(_) if target.uid.len() == 7 => Originality::Invalid,
            _ => Originality::Unavailable,
        };
        if let Some(key) = key0 {
            self.dna_auth(0, key)?;
        }
        Ok(TagInfo {
            target,
            records: ndef::parse_message(&message),
            details: Details::Dna(Box::new(DnaInfo {
                version: version_text(&v),
                tag_tamper: v[2] & 0x0F == 0x08,
                originality,
                files,
                key_versions,
                authenticated: key0.is_some(),
                message,
            })),
        })
    }

    pub(crate) fn program_dna(
        &mut self,
        target: Target,
        op: &DnaOp,
        key0: Option<&Key>,
    ) -> Result<TagInfo, String> {
        let key0 = *key0.unwrap_or(&FACTORY_KEY);
        let uid = target.uid.clone();
        (self.progress)("Preliminary checks…", 0.05);
        self.iso(SELECT_APP)?;
        let current = self.dna_settings(NDEF_FILE_NO);
        self.dna_auth(0, &key0)?;

        let url;
        let mut final_key = key0;
        let message = match op {
            DnaOp::ChangeKey { number, old, new } => {
                (self.progress)("Changing the key…", 0.4);
                let old = if *number == 0 { &key0 } else { old };
                self.change_key(&key0, *number, old, new, 1)?;
                if *number == 0 {
                    final_key = *new;
                }
                None
            }
            DnaOp::Url(u) => {
                url = u.build()?;
                Some(&url)
            }
            DnaOp::Reset => {
                url = DnaMessage {
                    data: vec![0; NDEF_FILE],
                    settings: FileSettings::factory(),
                };
                Some(&url)
            }
        };

        if let Some(m) = message {
            if let Some(c) = current.filter(|c| c.change != 0) {
                return Err(format!(
                    "NDEF file settings are changed with: {}. Only key 0 is supported",
                    access_label(c.change)
                ));
            }
            // Without dynamic messages the memory reads back exactly as it is.
            self.set_ndef_settings(&key0, &FileSettings::locked())?;
            self.dna_auth(0, &key0)?;
            (self.progress)("Writing data…", 0.3);
            // Length zero until the write is complete.
            self.write_ndef_file(0, &[0, 0])?;
            self.write_ndef_file(2, &m.data[2..])?;
            self.write_ndef_file(0, &m.data[..2])?;
            if self.dna_file()?[..m.data.len()] != m.data {
                return Err("Verification failed: the data read back does not match".into());
            }
            (self.progress)("Writing the settings…", 0.7);
            self.set_ndef_settings(&key0, &m.settings)?;
        }
        if *op == DnaOp::Reset && key0 != FACTORY_KEY {
            self.change_key(&key0, 0, &key0, &FACTORY_KEY, 0)?;
            final_key = FACTORY_KEY;
        }

        self.reselect(&uid)?;
        let info = self.read_dna(target, Some(&final_key))?;
        if let (Some(m), Details::Dna(d)) = (message, &info.details)
            && d.ndef_settings() != Some(&m.settings)
        {
            return Err("Verification failed: the settings read back do not match".into());
        }
        Ok(info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntag::parse_hex;
    use crate::sim::SimDna;
    use crate::tag::{Creds, Job, run};

    fn url(t: &str) -> DnaUrl {
        DnaUrl {
            template: t.into(),
            meta_key: 0,
            file_key: 0,
            protect: false,
        }
    }

    fn dna(i: &TagInfo) -> &DnaInfo {
        match &i.details {
            Details::Dna(d) => d,
            d => panic!("{d:?}"),
        }
    }

    /// Examples from AN12196: session keys, IV, MAC, file settings and
    /// verification of a SUN message.
    #[test]
    fn an12196_vectors() {
        let ch = Channel::new(
            &[0; 16],
            &parse_hex("13C5DB8A5930439FC3DEF9A4C675360F").unwrap(),
            &parse_hex("B9E2FC789B64BF237CCCAA20EC7E6E48").unwrap(),
            [0; 4],
        );
        assert_eq!(hex(&ch.enc), "1309C877509E5A215007FF0ED19CA564");
        assert_eq!(hex(&ch.mac), "4C6626F5E72EA694202139295C7A7FC7");

        // IV of an encrypted command.
        let ch = Channel {
            enc: parse_hex("7305E2CCA5B0377617CDBFEB96C9B358").unwrap(),
            mac: [0; 16],
            ti: parse_hex("856C1841").unwrap(),
            counter: 0,
        };
        assert_eq!(hex(&ch.iv()), "81DACD2EB2D257FC556E8952DD665B58");
        // MAC of GetFileSettings on file 2.
        let ch = Channel {
            enc: [0; 16],
            mac: parse_hex("8248134A386E86EB7FAF54A52E536CB6").unwrap(),
            ti: parse_hex("7A21085E").unwrap(),
            counter: 0,
        };
        assert_eq!(hex(&ch.sign(0xF5, &[2])), "6597A457C8CD442C");
        // Body of ChangeFileSettings.
        let data: [u8; 15] = parse_hex("4000E0C1F121200000430000430000").unwrap();
        let s = FileSettings::decode(&data).unwrap();
        assert_eq!(s.encode(), data);
        assert_eq!((s.change, s.write, s.read), (0, 0, FREE));

        // The message contains the two values one after the other.
        let message = b"EF963FF7828658A599F3041510671E8894EED9EE65337086";
        let sdm = Sdm {
            picc: Some(2),
            mac_input: Some(34),
            mac: Some(34),
            ..Sdm::default()
        };
        let sun = check_sun(message, &sdm, &[0; 16], &[0; 16]).unwrap();
        assert_eq!(hex(&sun.uid), "04DE5F1EACC040");
        assert_eq!((sun.counter, sun.authentic), (61, Some(true)));
        assert!(check_sun(message, &sdm, &[1; 16], &[0; 16]).is_err());
        let wrong = check_sun(message, &sdm, &[0; 16], &[1; 16]).unwrap();
        assert_eq!(wrong.authentic, Some(false));
    }

    #[test]
    fn templates() {
        for t in [
            "https://a.it/",
            "https://a.it/{UID}",
            "https://www.a.it/?c={CNT}&u={UID}&m={CMAC}",
            "https://a.it/?e={PICC}&c={CMAC}#x",
        ] {
            let m = url(t).build().unwrap();
            let s = &m.settings;
            assert_eq!(FileSettings::decode(&s.encode()).as_ref(), Some(s), "{t}");
            let rec = ndef::parse_message(&m.data[2..]);
            assert_eq!(DnaUrl::from_tag(&rec, s), Some(url(t)));
        }
        for bad in [
            "https://a.it/{CMAC}",
            "https://a.it/{UID}{CMAC}",
            "https://a.it/{PICC}{UID}",
            "https://a.it/{PICC}{PICC}",
            "https://a.it/{X}",
        ] {
            assert!(url(bad).build().is_err(), "{bad}");
        }
        let long = |n| url(&format!("https://a.it/{}", "a".repeat(n))).build();
        assert_eq!(long(244).unwrap().data.len(), NDEF_FILE);
        assert!(long(245).is_err());
    }

    #[test]
    fn lifecycle() {
        let mut t = SimDna::default();
        let i = run(&mut t, |s| s.read(&Creds::default())).unwrap();
        assert!(i.records.is_empty());
        assert_eq!(dna(&i).ndef_settings(), Some(&FileSettings::factory()));

        let (k0, k1) = ([0xA0; 16], [0xA1; 16]);
        let change = |number, old, new| Job::Dna(DnaOp::ChangeKey { number, old, new });
        let creds = |k| Creds {
            aes: vec![k],
            ..Creds::default()
        };
        run(&mut t, |s| {
            s.program(&change(1, FACTORY_KEY, k1), &Creds::default())
        })
        .unwrap();
        run(&mut t, |s| {
            s.program(&change(0, FACTORY_KEY, k0), &Creds::default())
        })
        .unwrap();

        let mut u = url("https://a.it/?e={PICC}&c={CMAC}");
        u.meta_key = 1;
        u.protect = true;
        let job = Job::Dna(DnaOp::Url(u.clone()));
        // Without the right key nothing is written.
        let before = t.file.clone();
        assert!(run(&mut t, |s| s.program(&job, &Creds::default())).is_err());
        assert!(run(&mut t, |s| s.program(&job, &creds([9; 16]))).is_err());
        assert_eq!(t.file, before);
        // A wrong old key is rejected by the tag.
        assert!(run(&mut t, |s| s.program(&change(1, k0, [3; 16]), &creds(k0))).is_err());

        let i = run(&mut t, |s| s.program(&job, &creds(k0))).unwrap();
        let d = dna(&i);
        let s = d.ndef_settings().unwrap();
        assert_eq!(DnaUrl::from_tag(&i.records, s), Some(u));
        let sun = check_sun(&d.message, s.sdm.as_ref().unwrap(), &k1, &k0).unwrap();
        assert_eq!(sun.uid, i.target.uid);
        assert_eq!(sun.authentic, Some(true));
        // Every read produces a different URL.
        let j = run(&mut t, |s| s.read(&Creds::default())).unwrap();
        let next = check_sun(&dna(&j).message, s.sdm.as_ref().unwrap(), &k1, &k0).unwrap();
        assert_eq!(next.counter, sun.counter + 1);
        assert_ne!(i.records, j.records);

        let i = run(&mut t, |s| s.program(&Job::Dna(DnaOp::Reset), &creds(k0))).unwrap();
        assert!(i.records.is_empty());
        assert_eq!(dna(&i).key_versions, [0, 1, 0, 0, 0].map(Some));
        assert_eq!(t.keys[0], FACTORY_KEY);
    }

    /// When writes are interrupted, key 0 (old or factory) always allows
    /// the tag to be reset.
    #[test]
    fn interrupted_writes_are_recoverable() {
        for n in 0..60 {
            let mut t = SimDna::default();
            t.keys[0] = [5; 16];
            t.writes_left = Some(n);
            let creds = |k| Creds {
                aes: vec![k],
                ..Creds::default()
            };
            let u = Job::Dna(DnaOp::Url(url("https://a.it/{PICC}{CMAC}")));
            let done = run(&mut t, |s| s.program(&u, &creds([5; 16]))).is_ok()
                && run(&mut t, |s| {
                    s.program(&Job::Dna(DnaOp::Reset), &creds([5; 16]))
                })
                .is_ok();
            t.writes_left = None;
            assert!([[5; 16], FACTORY_KEY].into_iter().any(|k| {
                run(&mut t, |s| s.program(&Job::Dna(DnaOp::Reset), &creds(k))).is_ok()
            }));
            if done {
                return;
            }
        }
        panic!("never completed");
    }
}
