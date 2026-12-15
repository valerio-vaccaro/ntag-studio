//! MIFARE DESFire EV1/EV2/EV3: applications, files, keys and the NDEF
//! application of type 4 tags (AN11004). Commands after authentication follow
//! the EV1 secure messaging, which EV2 and EV3 accept too.

use crate::crypto::{self, Cipher, Key};
use crate::dna::{FREE, SELECT_APP, version_text};
use crate::ndef;
use crate::tag::{Details, Session, TagInfo};
use crate::transport::Target;

const PICC: [u8; 3] = [0; 3];
/// Application used by AN11004 for NDEF.
const NDEF_AID: [u8; 3] = [1, 0, 0];
const CC_FILE: u8 = 1;
const NDEF_FILE: u8 = 2;
/// ISO identifier of the NDEF file.
const NDEF_FID: [u8; 2] = [0xE1, 0x04];
/// Size of the NDEF file created by the app.
pub const FILE_SIZE: usize = 1024;
/// Data bytes per command: fits in one frame, with header and MAC.
const CHUNK: usize = 40;

/// Application key settings: the key can be changed and files listed, but
/// files are created and deleted only with the key.
const APP_SETTINGS: u8 = 0x0B;
const FREE_CREATE: u8 = 0x04;
const KEY_CHANGEABLE: u8 = 0x01;

/// File access rights: free read; write and settings with key 0.
const LOCKED: [u8; 2] = [0x00, 0xE0];
/// Free read and write; settings with key 0.
const OPEN: [u8; 2] = [0xE0, 0xEE];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    Ev0,
    Ev1,
    Ev2,
    Ev3,
}

impl Version {
    /// From the major hardware version.
    pub fn from_hardware(major: u8) -> Option<Self> {
        match major {
            0x00 => Some(Self::Ev0),
            0x01 => Some(Self::Ev1),
            0x12 | 0x22 => Some(Self::Ev2),
            0x33 => Some(Self::Ev3),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ev0 => "MIFARE DESFire",
            Self::Ev1 => "MIFARE DESFire EV1",
            Self::Ev2 => "MIFARE DESFire EV2",
            Self::Ev3 => "MIFARE DESFire EV3",
        }
    }

    /// The first generation lacks AES and ISO file identifiers.
    pub fn configurable(self) -> bool {
        self != Self::Ev0
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub struct CardKey {
    pub aes: bool,
    pub bytes: Key,
}

/// Factory card master key: DES, all zeros.
const FACTORY_KEY: CardKey = CardKey {
    aes: false,
    bytes: [0; 16],
};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Master {
    Factory,
    Known,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub struct File {
    pub kind: u8,
    /// 0 clear text, 1 with MAC, 3 encrypted.
    pub comm: u8,
    rights: [u8; 2],
    pub size: u32,
}

impl File {
    fn decode(b: &[u8]) -> Option<Self> {
        let number = |at: usize, n: usize| {
            let b = b.get(at..at + n)?;
            Some(b.iter().rev().fold(0u32, |v, b| v << 8 | *b as u32))
        };
        let kind = *b.first()?;
        Some(Self {
            kind,
            comm: b.get(1)? & 3,
            rights: [*b.get(2)?, *b.get(3)?],
            size: match kind {
                0 | 1 => number(4, 3)?,
                2 => 4,
                // Record size by maximum number of records.
                3 | 4 => number(4, 3)?.saturating_mul(number(7, 3)?),
                _ => 0,
            },
        })
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            0 => "Standard",
            1 => "Backup",
            2 => "Value",
            3 => "Linear records",
            4 => "Cyclic records",
            5 => "Transaction MAC",
            _ => "Unknown",
        }
    }

    /// Read, write, read and write, settings.
    pub fn rights(&self) -> [u8; 4] {
        let [a, b] = self.rights;
        [b >> 4, b & 0xF, a >> 4, a & 0xF]
    }

    fn free_write(&self) -> bool {
        let [_, write, read_write, _] = self.rights();
        write == FREE || read_write == FREE
    }
}

#[derive(Clone, Debug)]
pub struct App {
    /// In the order used on the card: least significant byte first.
    aid: [u8; 3],
    /// Number and type of keys.
    pub keys: Option<String>,
    /// `None` if the list requires an unknown key.
    pub files: Option<Vec<(u8, Option<File>)>>,
}

impl App {
    pub fn name(&self) -> String {
        let [a, b, c] = self.aid;
        let ndef = if self.aid == NDEF_AID { " (NDEF)" } else { "" };
        format!("{c:02X}{b:02X}{a:02X}{ndef}")
    }
}

#[derive(Clone, Debug)]
pub struct DesfireInfo {
    pub version: Version,
    pub chip: String,
    pub free: Option<u32>,
    pub master: Master,
    /// `None` if the list requires the card master key.
    pub apps: Option<Vec<App>>,
    /// `None` without an NDEF application.
    pub ndef: Option<Type4>,
}

/// NDEF file of a type 4 tag.
#[derive(Clone, Debug, PartialEq)]
pub struct Type4 {
    fid: [u8; 2],
    /// Size of the file, including the two length bytes.
    pub size: usize,
    pub writable: bool,
    /// Message, without the leading length.
    pub message: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum DesfireOp {
    /// With `protect`, writing requires this key.
    Url {
        url: String,
        protect: Option<Key>,
    },
    /// New AES card master key.
    MasterKey(Key),
    Reset,
}

impl DesfireOp {
    /// Bytes that the message takes up in the NDEF file.
    pub fn check(&self) -> Result<usize, String> {
        match self {
            Self::Url { url, .. } => record(url, FILE_SIZE).map(|r| r.len() + 2),
            _ => Ok(0),
        }
    }

    /// Keys introduced by the operation.
    pub fn new_key(&self) -> Option<Key> {
        match self {
            Self::Url { protect, .. } => *protect,
            Self::MasterKey(k) => Some(*k),
            Self::Reset => None,
        }
    }
}

fn record(url: &str, capacity: usize) -> Result<Vec<u8>, String> {
    let url = ndef::check_url(url)?;
    if url.contains(['{', '}']) {
        return Err(
            "MIFARE DESFire does not insert dynamic data: no placeholders, and braces must be encoded (%7B %7D)"
                .into(),
        );
    }
    let (record, _) = ndef::uri_record(url);
    if record.len() + 2 > capacity {
        return Err(format!(
            "URL too long: {} bytes needed, {capacity} available",
            record.len() + 2
        ));
    }
    Ok(record)
}

/// Capability Container for an NDEF file of `size` bytes.
fn capability(size: usize, writable: bool) -> [u8; 15] {
    let [hi, lo] = (size as u16).to_be_bytes();
    let write = if writable { 0x00 } else { 0xFF };
    let [f1, f2] = NDEF_FID;
    [
        0x00, 0x0F, 0x20, 0x00, 0x3B, 0x00, 0x34, 0x04, 0x06, f1, f2, hi, lo, 0x00, write,
    ]
}

/// Authenticated session: every command and response updates the IV.
#[derive(Clone)]
pub struct Secure {
    cipher: Cipher,
    iv: Vec<u8>,
}

impl Secure {
    /// Session key from the two random numbers.
    pub fn new(key: &CardKey, a: &[u8], b: &[u8]) -> Self {
        let mut k = [&a[..4], &b[..4]].concat();
        if key.aes {
            k.extend([&a[12..16], &b[12..16]].concat());
        } else if key.bytes[..8]
            .iter()
            .zip(&key.bytes[8..])
            // The lowest bit of DES key bytes is parity.
            .all(|(x, y)| x >> 1 == y >> 1)
        {
            k.extend_from_within(..);
        } else {
            k.extend([&a[4..8], &b[4..8]].concat());
        }
        let cipher = Cipher::new(key.aes, &k.try_into().unwrap());
        let iv = vec![0; cipher.size()];
        Self { cipher, iv }
    }

    /// MAC of a command, which is not transmitted, or of a response.
    pub fn mac(&mut self, data: &[u8]) -> [u8; 8] {
        self.cipher.cmac(&mut self.iv, data);
        *self.iv.first_chunk().unwrap()
    }

    /// Body of an encrypted command: header in clear text, data with CRC.
    pub fn wrap(&mut self, ins: u8, header: &[u8], data: &[u8]) -> Vec<u8> {
        let crc = crypto::crc32(&[&[ins], header, data].concat());
        let mut plain = [data, &crc].concat();
        plain.resize(plain.len().next_multiple_of(self.cipher.size()), 0);
        let mut out = header.to_vec();
        out.extend(self.cipher.encrypt(&mut self.iv, &plain));
        out
    }

    /// Decrypts `n` bytes of data in an encrypted command; `None` if the CRC is
    /// wrong. Used by the simulated card.
    pub fn unwrap(&mut self, ins: u8, header: &[u8], body: &[u8], n: usize) -> Option<Vec<u8>> {
        let mut plain = self.cipher.decrypt(&mut self.iv, body);
        let crc = plain.get(n..n + 4)?.to_vec();
        plain.truncate(n);
        (crc == crypto::crc32(&[&[ins], header, &plain].concat())).then_some(plain)
    }
}

impl Session<'_> {
    /// Command in clear text, with the MAC checks of `sec` if authenticated.
    fn desfire(
        &mut self,
        sec: &mut Option<Secure>,
        ins: u8,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        if let Some(s) = sec {
            s.mac(&[&[ins], data].concat());
        }
        let (mut out, mut status) = self.native(ins, data)?;
        while status == 0xAF {
            let (more, s) = self.native(0xAF, &[])?;
            if more.is_empty() && s == 0xAF {
                return Err("invalid response".into());
            }
            out.extend(more);
            status = s;
        }
        if let Some(s) = sec {
            check_mac(s, &mut out)?;
        }
        Ok(out)
    }

    fn encrypted(
        &mut self,
        sec: &mut Secure,
        ins: u8,
        header: &[u8],
        data: &[u8],
    ) -> Result<(), String> {
        let body = sec.wrap(ins, header, data);
        let (mut out, _) = self.native(ins, &body)?;
        // Changing the key in use ends the session: no MAC.
        if ins == 0xC4 {
            return Ok(());
        }
        check_mac(sec, &mut out)
    }

    /// Selects an application, which ends any authentication.
    fn select_aid(&mut self, aid: [u8; 3]) -> Result<(), String> {
        self.native(0x5A, &aid).map(|_| ())
    }

    /// Authentication with key 0 of the selected application.
    fn desfire_auth(&mut self, key: &CardKey) -> Result<Secure, String> {
        let cipher = Cipher::new(key.aes, &key.bytes);
        let n = cipher.size();
        let (b, _) = self.native(if key.aes { 0xAA } else { 0x1A }, &[0])?;
        if b.len() != n {
            return Err("invalid response".into());
        }
        let mut iv = vec![0; n];
        let b = cipher.decrypt(&mut iv, &b);
        let mut a = vec![0; n];
        getrandom::fill(&mut a).map_err(|e| format!("random generator: {e}"))?;
        let mut token = [&a[..], &b].concat();
        token[n..].rotate_left(1);
        let token = cipher.encrypt(&mut iv, &token);
        let (r, _) = self.native(0xAF, &token)?;
        let r = cipher.decrypt(&mut iv, &r);
        let mut expected = a.clone();
        expected.rotate_left(1);
        // The card must prove that it knows the key too.
        if r != expected {
            return Err("the tag did not prove that it knows it".into());
        }
        Ok(Secure::new(key, &a, &b))
    }

    /// Tries the known keys and those of zeros on the selected application.
    fn desfire_open(&mut self, keys: &[Key], types: &[bool]) -> Option<(Secure, CardKey)> {
        let all = keys.iter().chain([&FACTORY_KEY.bytes]);
        for bytes in all {
            for &aes in types {
                let key = CardKey { aes, bytes: *bytes };
                if let Ok(s) = self.desfire_auth(&key) {
                    return Some((s, key));
                }
            }
        }
        None
    }

    /// Reads the NDEF file of any type 4 tag.
    pub(crate) fn read_type4(&mut self) -> Option<Type4> {
        self.iso(SELECT_APP).ok()?;
        self.iso(&[0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03]).ok()?;
        let cc = self.iso(&[0x00, 0xB0, 0x00, 0x00, 0x0F]).ok()?;
        if cc.len() != 15 || cc[7..9] != [0x04, 0x06] {
            return None;
        }
        let fid = [cc[9], cc[10]];
        let size = u16::from_be_bytes([cc[11], cc[12]]) as usize;
        self.iso(&[0x00, 0xA4, 0x00, 0x0C, 0x02, fid[0], fid[1]])
            .ok()?;
        let len = self.iso(&[0x00, 0xB0, 0x00, 0x00, 0x02]).ok()?;
        let len = u16::from_be_bytes(len.try_into().ok()?) as usize;
        // Offsets have 15 bits.
        if len + 2 > size.min(0x8000) {
            return None;
        }
        let mut message = Vec::new();
        while message.len() < len {
            let n = CHUNK.min(len - message.len());
            let [hi, lo] = (message.len() as u16 + 2).to_be_bytes();
            let part = self.iso(&[0x00, 0xB0, hi, lo, n as u8]).ok()?;
            if part.len() != n {
                return None;
            }
            message.extend(part);
        }
        Some(Type4 {
            fid,
            size,
            writable: cc[14] == 0,
            message,
        })
    }

    fn read_app(&mut self, aid: [u8; 3], version: Version, keys: &[Key]) -> App {
        let mut app = App {
            aid,
            keys: None,
            files: None,
        };
        if self.select_aid(aid).is_err() {
            return app;
        }
        let mut sec = None;
        let mut settings = self.desfire(&mut sec, 0x45, &[]).ok();
        let mut files = self.desfire(&mut sec, 0x6F, &[]).ok();
        if (settings.is_none() || files.is_none()) && version.configurable() {
            sec = self.desfire_open(keys, &[true, false]).map(|o| o.0);
            if sec.is_some() {
                settings = self.desfire(&mut sec, 0x45, &[]).ok();
                files = self.desfire(&mut sec, 0x6F, &[]).ok();
            }
        }
        app.keys = settings.and_then(|s| {
            let n = s.get(1)?;
            let kind = match n >> 6 {
                0 => "DES",
                1 => "3K3DES",
                _ => "AES",
            };
            Some(format!("{} {kind}", n & 0x0F))
        });
        app.files = files.map(|list| {
            list.into_iter()
                .map(|n| {
                    let b = self.desfire(&mut sec, 0xF5, &[n]).ok();
                    (n, b.and_then(|b| File::decode(&b)))
                })
                .collect()
        });
        app
    }

    pub(crate) fn read_desfire(
        &mut self,
        target: Target,
        version: Version,
        chip: &[u8],
        keys: &[Key],
    ) -> Result<TagInfo, String> {
        (self.progress)("Reading the NDEF file…", 0.1);
        let ndef = self.read_type4();
        (self.progress)("Reading the applications…", 0.4);
        self.select_aid(PICC)?;
        let free = self.native(0x6E, &[]).ok().and_then(|(b, _)| {
            let [a, b, c] = b.try_into().ok()?;
            Some(u32::from_le_bytes([a, b, c, 0]))
        });
        let open = match version.configurable() {
            true => self.desfire_open(keys, &[true, false]),
            false => None,
        };
        let master = match &open {
            None => Master::Unknown,
            Some((_, k)) if k.bytes == FACTORY_KEY.bytes => Master::Factory,
            Some(_) => Master::Known,
        };
        let mut sec = open.map(|o| o.0);
        let aids = self.desfire(&mut sec, 0x6A, &[]).ok();
        let apps = aids.map(|list| {
            let list = list.as_chunks::<3>().0;
            let mut out = Vec::new();
            for (i, aid) in list.iter().enumerate() {
                let done = 0.5 + 0.5 * i as f32 / list.len() as f32;
                (self.progress)("Reading the applications…", done);
                out.push(self.read_app(*aid, version, keys));
            }
            out
        });
        // Missing answers could also mean that the tag has gone.
        self.reselect(&target.uid)?;
        Ok(TagInfo {
            target,
            records: ndef
                .as_ref()
                .map(|n| ndef::parse_message(&n.message))
                .unwrap_or_default(),
            details: Details::Desfire(Box::new(DesfireInfo {
                version,
                chip: format!("{}{}", version_text(chip), storage(chip[5])),
                free,
                master,
                apps,
                ndef,
            })),
        })
    }

    pub(crate) fn program_desfire(
        &mut self,
        target: Target,
        version: Version,
        chip: &[u8],
        op: &DesfireOp,
        keys: &[Key],
    ) -> Result<TagInfo, String> {
        if !version.configurable() {
            return Err("This DESFire generation can only be read".into());
        }
        let uid = target.uid.clone();
        (self.progress)("Preliminary checks…", 0.05);
        match op {
            DesfireOp::Url { url, protect } => self.write_type4(url, *protect, keys)?,
            DesfireOp::MasterKey(new) => {
                let new = CardKey {
                    aes: true,
                    bytes: *new,
                };
                self.change_master(keys, &new)?;
            }
            DesfireOp::Reset => {
                let (sec, key) = self.open_master(keys)?;
                (self.progress)("Formatting the card…", 0.3);
                self.desfire(&mut Some(sec), 0xFC, &[])
                    .map_err(|e| format!("Formatting the card: {e}"))?;
                if key != FACTORY_KEY {
                    self.change_master(&[key.bytes], &FACTORY_KEY)?;
                }
            }
        }
        let mut keys = keys.to_vec();
        keys.extend(op.new_key());
        self.reselect(&uid)?;
        self.read_desfire(target, version, chip, &keys)
    }

    fn open_master(&mut self, keys: &[Key]) -> Result<(Secure, CardKey), String> {
        self.select_aid(PICC)?;
        self.desfire_open(keys, &[true, false])
            .ok_or_else(|| "The card master key is needed: enter it and try again".into())
    }

    fn change_master(&mut self, keys: &[Key], new: &CardKey) -> Result<(), String> {
        let (sec, _) = self.open_master(keys)?;
        let mut sec = Some(sec);
        let settings = self.desfire(&mut sec, 0x45, &[])?;
        if settings.first().is_none_or(|s| s & KEY_CHANGEABLE == 0) {
            return Err("The card master key is locked forever".into());
        }
        (self.progress)("Changing the key…", 0.6);
        // At card level the key number also carries the key type.
        let number = if new.aes { 0x80 } else { 0x00 };
        self.change_desfire_key(&mut sec.unwrap(), number, new)?;
        self.select_aid(PICC)?;
        self.desfire_auth(new)
            .map_err(|e| format!("Verification of the new key failed: {e}"))?;
        Ok(())
    }

    /// Changes key 0, with which `sec` was opened.
    fn change_desfire_key(
        &mut self,
        sec: &mut Secure,
        number: u8,
        new: &CardKey,
    ) -> Result<(), String> {
        let mut data = new.bytes.to_vec();
        if new.aes {
            // Key version.
            data.push(1);
        }
        self.encrypted(sec, 0xC4, &[number], &data)
            .map_err(|e| format!("Changing key 0: {e}"))
    }

    fn write_desfire_file(
        &mut self,
        sec: &mut Option<Secure>,
        file: u8,
        offset: usize,
        data: &[u8],
    ) -> Result<(), String> {
        for (i, part) in data.chunks(CHUNK).enumerate() {
            let mut body = vec![file];
            body.extend(&((offset + i * CHUNK) as u32).to_le_bytes()[..3]);
            body.extend(&(part.len() as u32).to_le_bytes()[..3]);
            body.extend(part);
            self.desfire(sec, 0x3D, &body)
                .map_err(|e| format!("Writing file {file}: {e}"))?;
        }
        Ok(())
    }

    /// Creates the NDEF application if it is missing.
    fn ensure_ndef_app(&mut self, keys: &[Key]) -> Result<(), String> {
        self.select_aid(PICC)?;
        let mut sec = self.desfire_open(keys, &[true, false]).map(|o| o.0);
        let aids = self
            .desfire(&mut sec, 0x6A, &[])
            .map_err(|e| format!("List of applications: {e}. Enter the card master key"))?;
        if aids.as_chunks::<3>().0.contains(&NDEF_AID) {
            return Ok(());
        }
        let settings = self.desfire(&mut sec, 0x45, &[])?;
        if sec.is_none() && settings.first().is_none_or(|s| s & FREE_CREATE == 0) {
            return Err(
                "Creating the NDEF application requires the card master key: enter it and try again"
                    .into(),
            );
        }
        if self.iso(SELECT_APP).is_ok() {
            return Err(
                "The card already has an NDEF application with a different layout: it can only be read"
                    .into(),
            );
        }
        self.select_aid(PICC)?;
        let mut sec = self.desfire_open(keys, &[true, false]).map(|o| o.0);
        (self.progress)("Creating the NDEF application…", 0.2);
        // One AES key, ISO identifiers enabled, identifier E110 and the name
        // that phones look for.
        let mut body = NDEF_AID.to_vec();
        body.extend([APP_SETTINGS, 0xA1, 0x10, 0xE1]);
        body.extend(&SELECT_APP[5..12]);
        self.desfire(&mut sec, 0xCA, &body)
            .map_err(|e| format!("Creating the NDEF application: {e}"))?;
        Ok(())
    }

    fn write_type4(&mut self, url: &str, protect: Option<Key>, keys: &[Key]) -> Result<(), String> {
        let message = record(url, FILE_SIZE)?;
        self.ensure_ndef_app(keys)?;
        let current = self.read_type4();
        let layout = || "The NDEF application has an unsupported layout: it can only be read";
        if current.as_ref().is_some_and(|c| c.fid != NDEF_FID) {
            return Err(layout().into());
        }

        // --- Checks: existing content is not touched up to here -------
        self.select_aid(NDEF_AID)?;
        let mut sec = None;
        let settings = self.desfire(&mut sec, 0x45, &[])?;
        let (app_settings, aes) = match settings[..] {
            [s, n] if n >> 6 == 0 => (s, false),
            [s, n] if n >> 6 == 2 => (s, true),
            _ => return Err(layout().into()),
        };
        let list = self.desfire(&mut sec, 0x6F, &[])?;
        let mut files = [None, None];
        for (slot, n) in files.iter_mut().zip([CC_FILE, NDEF_FILE]) {
            if list.contains(&n) {
                let b = self.desfire(&mut sec, 0xF5, &[n])?;
                let f = File::decode(&b).filter(|f| f.kind == 0 && f.comm == 0);
                *slot = Some(f.ok_or_else(layout)?);
            }
        }
        let size = files[1].as_ref().map_or(FILE_SIZE, |f| f.size as usize);
        // The file numbers must be those of the files that phones read.
        if current.as_ref().is_some_and(|c| c.size > size)
            || files[0].as_ref().is_some_and(|f| f.size < 15)
            || size > 0x8000
        {
            return Err(layout().into());
        }
        let size = current.as_ref().map_or(size, |c| c.size);
        let message_size = message.len() + 2;
        if message_size > size {
            return Err(format!(
                "URL too long: {message_size} bytes needed, {size} available"
            ));
        }
        let rights = if protect.is_some() { LOCKED } else { OPEN };
        let wanted = [
            // The Capability Container is never left writable by the app.
            (CC_FILE, protect.is_some().then_some(LOCKED)),
            (NDEF_FILE, Some(rights)),
        ];
        let changes: Vec<(u8, [u8; 2])> = wanted
            .iter()
            .zip(&files)
            .filter_map(|(&(n, want), f)| {
                let now = f.as_ref().map_or(LOCKED, |f| f.rights);
                want.filter(|w| *w != now).map(|w| (n, w))
            })
            .collect();
        for (n, _) in &changes {
            let file = files[*n as usize - 1].as_ref();
            if file.is_some_and(|f| f.rights()[3] != 0) {
                return Err(layout().into());
            }
        }
        let cc = capability(size, protect.is_none());
        let new_cc = current
            .as_ref()
            .is_none_or(|c| c.writable != protect.is_none());
        let free = files[1].as_ref().is_some_and(File::free_write);
        let mut app_key = None;
        if !free || new_cc || !changes.is_empty() || protect.is_some() {
            let mut all = keys.to_vec();
            all.extend(protect);
            let (s, k) = self
                .desfire_open(&all, &[aes])
                .ok_or("The NDEF application is protected: enter its key and try again")?;
            (sec, app_key) = (Some(s), Some(k));
        }

        // --- Writing --------------------------------------------------
        (self.progress)("Writing data…", 0.4);
        for (f, (n, fid, size)) in files
            .iter()
            .zip([(CC_FILE, 0x03, 15), (NDEF_FILE, 0x04, size)])
        {
            if f.is_none() {
                let mut body = vec![n, fid, 0xE1, 0x00];
                body.extend(LOCKED);
                body.extend(&(size as u32).to_le_bytes()[..3]);
                self.desfire(&mut sec, 0xCD, &body)
                    .map_err(|e| format!("Creating file {n}: {e}"))?;
            }
        }
        // Length zero until the write is complete.
        self.write_desfire_file(&mut sec, NDEF_FILE, 0, &[0, 0])?;
        self.write_desfire_file(&mut sec, NDEF_FILE, 2, &message)?;
        let len = (message.len() as u16).to_be_bytes();
        self.write_desfire_file(&mut sec, NDEF_FILE, 0, &len)?;
        if new_cc {
            self.write_desfire_file(&mut sec, CC_FILE, 0, &cc)?;
        }

        (self.progress)("Writing the settings…", 0.7);
        if let Some(s) = &mut sec {
            for (n, [a, b]) in changes {
                self.encrypted(s, 0x5F, &[n], &[0x00, a, b])
                    .map_err(|e| format!("Settings of file {n}: {e}"))?;
            }
            if protect.is_some() && app_settings & FREE_CREATE != 0 {
                self.encrypted(s, 0x54, &[], &[APP_SETTINGS])
                    .map_err(|e| format!("Settings of the NDEF application: {e}"))?;
            }
            if let Some(bytes) = protect.filter(|p| app_key.is_some_and(|k| k.bytes != *p)) {
                let new = CardKey { aes, bytes };
                self.change_desfire_key(s, 0x00, &new)?;
                self.select_aid(NDEF_AID)?;
                self.desfire_auth(&new)
                    .map_err(|e| format!("Verification of the new key failed: {e}"))?;
            }
        }
        let expected = Type4 {
            fid: NDEF_FID,
            size,
            writable: protect.is_none(),
            message,
        };
        if self.read_type4() != Some(expected) {
            return Err("Verification failed: the data read back does not match".into());
        }
        Ok(())
    }
}

fn check_mac(sec: &mut Secure, out: &mut Vec<u8>) -> Result<(), String> {
    let error = || "the tag's response is not authentic".to_string();
    let (data, mac) = out.split_last_chunk::<8>().ok_or_else(error)?;
    let n = data.len();
    if sec.mac(&[data, &[0]].concat()) != *mac {
        return Err(error());
    }
    out.truncate(n);
    Ok(())
}

/// Memory size from the version byte: a power of two, or a little more.
fn storage(b: u8) -> String {
    match 1u32.checked_shl(b as u32 >> 1) {
        Some(n) if n >= 1024 => format!(" · {} KB", n / 1024),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimDesfire;
    use crate::tag::{Creds, Job, run};

    const K1: Key = [0x11; 16];
    const K2: Key = *b"0123456789abcdef";

    fn creds(keys: &[Key]) -> Creds {
        Creds {
            aes: keys.to_vec(),
            ..Creds::default()
        }
    }

    fn program(t: &mut SimDesfire, op: DesfireOp, keys: &[Key]) -> Result<TagInfo, String> {
        let job = Job::Desfire(Version::Ev1, op);
        run(t, |s| s.program(&job, &creds(keys)))
    }

    fn read(t: &mut SimDesfire, keys: &[Key]) -> TagInfo {
        run(t, |s| s.read(&creds(keys))).unwrap()
    }

    fn info(i: &TagInfo) -> &DesfireInfo {
        match &i.details {
            Details::Desfire(d) => d,
            d => panic!("{d:?}"),
        }
    }

    fn url(u: &str, protect: Option<Key>) -> DesfireOp {
        DesfireOp::Url {
            url: u.into(),
            protect,
        }
    }

    #[test]
    fn lifecycle() {
        let mut t = SimDesfire::default();
        let i = read(&mut t, &[]);
        assert_eq!(info(&i).master, Master::Factory);
        assert!(info(&i).ndef.is_none() && info(&i).apps.as_ref().unwrap().is_empty());

        let long = format!("https://example.com/{}", "a".repeat(900));
        let i = program(&mut t, url(&long, None), &[]).unwrap();
        assert_eq!(ndef::first_url(&i.records), Some(long.as_str()));
        assert!(info(&i).ndef.as_ref().unwrap().writable);
        let app = &info(&i).apps.as_ref().unwrap()[0];
        assert_eq!(app.name(), "000001 (NDEF)");
        assert_eq!(app.files.as_ref().unwrap().len(), 2);

        // Protected: rewritable only with the key.
        program(&mut t, url("https://b.it", Some(K1)), &[]).unwrap();
        let before = t.files();
        for protect in [None, Some(K2)] {
            assert!(program(&mut t, url("https://c.it", protect), &[]).is_err());
        }
        assert_eq!(t.files(), before);
        let i = program(&mut t, url("https://c.it", Some(K2)), &[K1]).unwrap();
        assert_eq!(ndef::first_url(&i.records), Some("https://c.it"));
        assert!(!info(&i).ndef.as_ref().unwrap().writable);
        program(&mut t, url("https://d.it", None), &[K2]).unwrap();
        program(&mut t, url("https://e.it", None), &[]).unwrap();

        // Card master key, then back to factory.
        program(&mut t, DesfireOp::MasterKey(K1), &[]).unwrap();
        assert_eq!(info(&read(&mut t, &[])).master, Master::Unknown);
        assert_eq!(info(&read(&mut t, &[K2, K1])).master, Master::Known);
        assert!(program(&mut t, DesfireOp::Reset, &[K2]).is_err());
        program(&mut t, DesfireOp::MasterKey(K2), &[K1]).unwrap();
        let i = program(&mut t, DesfireOp::Reset, &[K2]).unwrap();
        assert_eq!(info(&i).master, Master::Factory);
        assert!(info(&i).apps.as_ref().unwrap().is_empty());
    }

    #[test]
    fn rejects_bad_urls() {
        for bad in ["", "example.com", "https://a.it/{UID}"] {
            assert!(url(bad, None).check().is_err(), "{bad}");
        }
        let long = format!("https://a.it/{}", "a".repeat(FILE_SIZE));
        assert!(url(&long, None).check().is_err());
    }

    /// When writes are interrupted, one of the known keys always allows the
    /// card to be programmed and reset again.
    #[test]
    fn interrupted_writes_are_recoverable() {
        for n in 0..60 {
            let mut t = SimDesfire::default();
            t.writes_left = Some(n);
            let done = program(&mut t, url("https://a.it", Some(K1)), &[]).is_ok()
                && program(&mut t, DesfireOp::MasterKey(K2), &[K1]).is_ok()
                && program(&mut t, DesfireOp::Reset, &[K2]).is_ok();
            t.writes_left = None;
            program(&mut t, url("https://b.it", Some(K2)), &[K1, K2]).unwrap();
            program(&mut t, DesfireOp::Reset, &[K2]).unwrap();
            if done {
                return;
            }
        }
        panic!("never completed");
    }
}
