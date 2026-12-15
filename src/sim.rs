//! Simulated tags: used by the tests and by `--sim` mode.

use std::collections::BTreeMap;

use crate::classic::{self, Access};
use crate::crypto::{self, Cipher};
use crate::desfire::{CardKey, Secure};
use crate::dna::{self, Channel, FileSettings};
use crate::ntag::*;
use crate::transport::{Framing, Target, Transport};

const UID: [u8; 7] = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];

/// NTAG213, NTAG215 or NTAG216.
pub struct SimTag {
    model: Model,
    /// Response to GET_VERSION; `None` imitates a MIFARE Ultralight.
    pub version: Option<[u8; 8]>,
    pub mem: Vec<Page>,
    pub counter: u32,
    pub present: bool,
    failed_auth: u8,
    // Volatile state, cleared when the field is turned off.
    active: Config,
    selected: bool,
    authenticated: bool,
    counted: bool,
    /// If set, the tag disappears after that number of writes.
    pub writes_left: Option<usize>,
}

impl Default for SimTag {
    fn default() -> Self {
        Self::new(Model::default())
    }
}

impl SimTag {
    pub fn new(model: Model) -> Self {
        let mut mem = vec![[0; 4]; model.pages()];
        let u = UID;
        mem[0] = [u[0], u[1], u[2], 0x88 ^ u[0] ^ u[1] ^ u[2]];
        mem[1] = [u[3], u[4], u[5], u[6]];
        mem[2] = [u[3] ^ u[4] ^ u[5] ^ u[6], 0x48, 0, 0];
        mem[3] = model.cc();
        mem[4] = [0x03, 0x00, 0xFE, 0x00];
        mem[model.dyn_lock() as usize] = [0, 0, 0, 0xBD];
        mem[model.cfg0() as usize] = [4, 0, 0, 0xFF];
        mem[model.cfg1() as usize] = [0, 5, 0, 0];
        mem[model.pwd() as usize] = [0xFF; 4];
        let mut tag = Self {
            model,
            version: Some(model.version()),
            mem,
            counter: 0,
            present: true,
            failed_auth: 0,
            active: Config::default(),
            selected: false,
            authenticated: false,
            counted: false,
            writes_left: None,
        };
        tag.power_cycle();
        tag
    }

    fn config(&self) -> Config {
        Config::decode(
            self.mem[self.model.cfg0() as usize],
            self.mem[self.model.cfg1() as usize],
        )
    }

    fn power_cycle(&mut self) {
        self.active = self.config();
        self.selected = false;
        self.authenticated = false;
        self.counted = false;
    }

    fn denied(&self, page: u8) -> bool {
        page >= self.active.auth0 && !self.authenticated
    }

    fn read(&mut self, page: u8) -> Option<Vec<u8>> {
        let hidden = |s: &Self, p: u8| s.active.protect_read && s.denied(p);
        if page as usize >= self.model.pages() || hidden(self, page) {
            return None;
        }
        if self.active.counter && !self.counted {
            self.counted = true;
            self.counter = (self.counter + 1).min(0xFF_FFFF);
        }
        let mut image: Vec<u8> = self.mem.concat();
        image[self.model.pwd() as usize * 4..][..6].fill(0);
        let counter_visible = !self.active.counter_protected || self.authenticated;
        if !self.active.mirror.has_counter() || counter_visible {
            let text = crate::ndef::mirror_text(self.active.mirror, &UID, self.counter);
            image[self.active.mirror_range()].copy_from_slice(text.as_bytes());
        }
        // Past the last accessible page, reading wraps around to page 0.
        let mut out = Vec::new();
        let mut p = page;
        for _ in 0..4 {
            if p as usize >= self.model.pages() || hidden(self, p) {
                p = 0;
            }
            out.extend(&image[p as usize * 4..][..4]);
            p += 1;
        }
        Some(out)
    }

    fn write(&mut self, page: u8, data: Page) -> Option<Vec<u8>> {
        if let Some(n) = &mut self.writes_left {
            *n = n.checked_sub(1)?;
        }
        let i = page as usize;
        let (slock, dlock) = (self.mem[2], self.mem[self.model.dyn_lock() as usize]);
        if !(2..self.model.pages()).contains(&i)
            || self.denied(page)
            || self.model.page_locked(page, slock, dlock)
            || (self.config().config_lock
                && (page == self.model.cfg0() || page == self.model.cfg1()))
        {
            return None;
        }
        match page {
            PAGE_STATIC_LOCK => {
                self.mem[i][2] |= data[2];
                self.mem[i][3] |= data[3];
            }
            PAGE_CC => (0..4).for_each(|k| self.mem[i][k] |= data[k]),
            p if p == self.model.dyn_lock() => (0..3).for_each(|k| self.mem[i][k] |= data[k]),
            _ => self.mem[i] = data,
        }
        Some(vec![])
    }

    fn auth(&mut self, pwd: &[u8]) -> Option<Vec<u8>> {
        let limit = self.active.auth_limit;
        if limit > 0 && self.failed_auth >= limit {
            return None;
        }
        if pwd != self.mem[self.model.pwd() as usize] {
            self.failed_auth = self.failed_auth.saturating_add(1);
            return None;
        }
        self.failed_auth = 0;
        self.authenticated = true;
        Some(self.mem[self.model.pack() as usize][..2].to_vec())
    }
}

impl Transport for SimTag {
    fn field_reset(&mut self) -> Result<(), String> {
        self.power_cycle();
        Ok(())
    }

    fn field_off(&mut self) {
        self.power_cycle();
    }

    fn select(&mut self) -> Result<Option<Target>, String> {
        if !self.present {
            return Ok(None);
        }
        self.selected = true;
        Ok(Some(Target {
            uid: UID.to_vec(),
            atqa: [0x00, 0x44],
            sak: 0,
        }))
    }

    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        if !self.selected {
            return Err("no response from the tag (simulated)".into());
        }
        let reply = match (tx, framing) {
            ([0x60], Framing::Raw) => self.version.map(Vec::from),
            ([0x30, page], Framing::Managed) => self.read(*page),
            ([0xA2, page, data @ ..], Framing::Managed) if data.len() == 4 => {
                self.write(*page, data.try_into().unwrap())
            }
            ([0x39, 2], Framing::Raw)
                if self.active.counter
                    && (!self.active.counter_protected || self.authenticated) =>
            {
                Some(self.counter.to_le_bytes()[..3].to_vec())
            }
            ([0x1B, pwd @ ..], Framing::Raw) => self.auth(pwd),
            // Dummy signature: the originality check must fail.
            ([0x3C, 0], Framing::Raw) => Some(vec![0x42; 32]),
            _ => None,
        };
        // After a NAK the tag goes back to IDLE and must be selected again.
        reply.ok_or_else(|| {
            self.selected = false;
            self.authenticated = false;
            "NAK (simulated)".into()
        })
    }
}

/// MIFARE Classic with simplified authentication (without CRYPTO1, which on
/// real tags is handled by the reader).
pub struct SimClassic {
    pub size: classic::Size,
    pub mem: Vec<classic::Block>,
    pub writes_left: Option<usize>,
    selected: bool,
    /// Open sector, and whether with key B.
    auth: Option<(usize, bool)>,
}

const CLASSIC_UID: [u8; 4] = [0xDE, 0xAD, 0xBE, 0x1F];

impl SimClassic {
    pub fn new(size: classic::Size) -> Self {
        let mut mem = vec![[0; 16]; size.blocks()];
        let u = CLASSIC_UID;
        let sak = match size {
            classic::Size::Mini => 0x09,
            classic::Size::K1 => 0x08,
            classic::Size::K4 => 0x18,
        };
        mem[0][..6].copy_from_slice(&[u[0], u[1], u[2], u[3], u[0] ^ u[1] ^ u[2] ^ u[3], sak]);
        for (i, b) in mem.iter_mut().enumerate() {
            if classic::is_trailer(i) {
                *b = [0xFF; 16];
                b[6..10].copy_from_slice(&[0xFF, 0x07, 0x80, 0x69]);
            }
        }
        Self {
            size,
            mem,
            writes_left: None,
            selected: false,
            auth: None,
        }
    }

    fn exchange(&mut self, tx: &[u8]) -> Option<Vec<u8>> {
        let block = *tx.get(1)? as usize;
        if block >= self.mem.len() {
            return None;
        }
        let sector = classic::sector_of(block);
        let last = classic::blocks(sector).end - 1;
        let t = self.mem[last];
        let access = Access::decode(&t[6..9])?;
        if let [cmd @ (0x60 | 0x61), _, rest @ ..] = tx {
            let b = *cmd == 0x61;
            let key = if b { &t[10..] } else { &t[..6] };
            self.auth = None;
            if rest != [key, &CLASSIC_UID].concat() {
                return None;
            }
            self.auth = Some((sector, b));
            return Some(vec![]);
        }
        let (_, with_b) = self.auth.filter(|a| a.0 == sector)?;
        let ok = |a: classic::Allowed| if with_b { a.b } else { a.a };
        match tx {
            [0x30, _] if block == last => {
                if with_b && access.key_b_readable() {
                    return None;
                }
                let mut out = t;
                out[..6].fill(0);
                if !access.key_b_readable() {
                    out[10..].fill(0);
                }
                Some(out.to_vec())
            }
            [0x30, _] => ok(access.read(sector, block)).then(|| self.mem[block].to_vec()),
            [0xA0, _, data @ ..] => {
                if let Some(n) = &mut self.writes_left {
                    *n = n.checked_sub(1)?;
                }
                let allowed = if block == last {
                    access.write_trailer()
                } else {
                    access.write(sector, block)
                };
                if block == 0 || !ok(allowed) {
                    return None;
                }
                self.mem[block] = data.try_into().ok()?;
                Some(vec![])
            }
            _ => None,
        }
    }
}

impl Transport for SimClassic {
    fn field_reset(&mut self) -> Result<(), String> {
        self.field_off();
        Ok(())
    }

    fn field_off(&mut self) {
        self.selected = false;
        self.auth = None;
    }

    fn select(&mut self) -> Result<Option<Target>, String> {
        self.selected = true;
        self.auth = None;
        Ok(Some(Target {
            uid: CLASSIC_UID.to_vec(),
            atqa: [0x00, if self.size == classic::Size::K4 { 2 } else { 4 }],
            sak: self.mem[0][5],
        }))
    }

    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        if !self.selected || framing != Framing::Managed {
            return Err("no response from the tag (simulated)".into());
        }
        self.exchange(tx).ok_or_else(|| {
            self.field_off();
            "NAK (simulated)".into()
        })
    }
}

/// NTAG424 DNA with EV2 secure channel and dynamic messages.
pub struct SimDna {
    pub keys: [crypto::Key; dna::KEYS],
    versions: [u8; dna::KEYS],
    pub file: Vec<u8>,
    settings: FileSettings,
    counter: u32,
    pub writes_left: Option<usize>,
    // Volatile state.
    selected: bool,
    ndef_selected: bool,
    counted: bool,
    /// Image of the file with the dynamic data of the current read.
    image: Vec<u8>,
    pending: Option<(u8, crypto::Key)>,
    channel: Option<(u8, Channel)>,
    version_part: usize,
}

impl Default for SimDna {
    fn default() -> Self {
        Self {
            keys: [dna::FACTORY_KEY; dna::KEYS],
            versions: [0; dna::KEYS],
            file: vec![0; dna::NDEF_FILE],
            settings: FileSettings::factory(),
            counter: 0,
            writes_left: None,
            selected: false,
            ndef_selected: false,
            counted: false,
            image: Vec::new(),
            pending: None,
            channel: None,
            version_part: 0,
        }
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("random generator");
    b
}

impl SimDna {
    /// Applies UID, counter and CMAC as the chip does on the first read.
    fn refresh(&mut self) {
        if self.counted {
            return;
        }
        self.counted = true;
        self.image = self.file.clone();
        let Some(s) = self.settings.sdm.clone() else {
            return;
        };
        self.counter += 1;
        let counter = self.counter.to_le_bytes();
        let put = |image: &mut [u8], at: Option<usize>, text: String| {
            if let Some(at) = at {
                image[at..at + text.len()].copy_from_slice(text.as_bytes());
            }
        };
        put(&mut self.image, s.uid, hex(&UID));
        put(&mut self.image, s.counter, format!("{:06X}", self.counter));
        if s.picc.is_some() {
            let mut plain = vec![0xC7];
            plain.extend(UID);
            plain.extend(&counter[..3]);
            plain.extend(random::<5>());
            let key = &self.keys[s.meta_key as usize];
            put(
                &mut self.image,
                s.picc,
                hex(&crypto::encrypt(key, [0; 16], &plain)),
            );
        }
        if let (Some(from), Some(to)) = (s.mac_input, s.mac) {
            let key = &self.keys[s.file_key as usize];
            let mac = dna::sun_mac(key, &UID, self.counter, &self.image[from..to]);
            put(&mut self.image, s.mac, hex(&mac));
        }
    }

    fn allowed(&self, rights: &[u8]) -> bool {
        let active = self.channel.as_ref().map(|c| c.0);
        rights.iter().any(|&r| r == dna::FREE || Some(r) == active)
    }

    /// Verifies and decrypts a secure command, and signs the response.
    fn unwrap(&mut self, ins: u8, body: &[u8]) -> Result<(Vec<u8>, Vec<u8>), u8> {
        let Some((_, ch)) = &mut self.channel else {
            return Err(0xAE);
        };
        let (body, mac) = body.split_last_chunk::<8>().ok_or(0x7E)?;
        if *mac != ch.sign(ins, body) {
            return Err(0x1E);
        }
        let mut plain = crypto::decrypt(&ch.enc, ch.iv(), &body[1..]);
        let end = plain.iter().rposition(|b| *b == 0x80).ok_or(0x1E)?;
        plain.truncate(end);
        ch.counter += 1;
        Ok((plain, ch.sign(0, &[]).to_vec()))
    }

    fn wrote(&mut self) -> Result<(), u8> {
        if let Some(n) = &mut self.writes_left {
            *n = n.checked_sub(1).ok_or(0xCA)?;
        }
        Ok(())
    }

    fn native(&mut self, ins: u8, data: &[u8]) -> Result<(Vec<u8>, u8), u8> {
        let ok = |v: Vec<u8>| Ok((v, 0x00));
        match (ins, data) {
            (0x60, []) => {
                self.version_part = 1;
                Ok((vec![4, 4, 2, 0x30, 0, 0x11, 5], 0xAF))
            }
            (0xAF, []) if self.version_part == 1 => {
                self.version_part = 2;
                Ok((vec![4, 4, 2, 1, 2, 0x11, 5], 0xAF))
            }
            (0xAF, []) if self.version_part == 2 => {
                self.version_part = 0;
                ok([&UID[..], &[0xCF, 0, 0, 0, 0, 0x21, 0x25]].concat())
            }
            (0xF5, [2]) => {
                let s = self.settings.encode();
                ok([&[0], &s[..3], &[0, 1, 0], &s[3..]].concat())
            }
            (0xF5, [1]) => ok(vec![0, 0, 0x00, 0xE0, 0x20, 0, 0]),
            (0xF5, [3]) => ok(vec![0, 3, 0x30, 0x23, 0x80, 0, 0]),
            (0x64, [k]) => ok(vec![*self.versions.get(*k as usize).ok_or(0x40)?]),
            // Dummy signature: the originality check must fail.
            (0x3C, [0]) => Ok((vec![0x42; 56], 0x90)),
            (0x71, [k, 0]) => {
                let key = self.keys.get(*k as usize).ok_or(0x40)?;
                let b = random();
                self.pending = Some((*k, b));
                self.channel = None;
                Ok((crypto::encrypt(key, [0; 16], &b), 0xAF))
            }
            (0xAF, data) if data.len() == 32 => {
                let (k, mut b) = self.pending.take().ok_or(0xCA)?;
                let key = self.keys[k as usize];
                let plain = crypto::decrypt(&key, [0; 16], data);
                let mut a: crypto::Key = plain[..16].try_into().unwrap();
                let original = b;
                b.rotate_left(1);
                if plain[16..] != b {
                    return Err(0xAE);
                }
                let ti = random();
                self.channel = Some((k, Channel::new(&key, &a, &original, ti)));
                a.rotate_left(1);
                let reply = [&ti[..], &a, &[0; 12]].concat();
                ok(crypto::encrypt(&key, [0; 16], &reply))
            }
            (0x8D, [2, o1, o2, 0, l1, l2, 0, data @ ..]) => {
                if !self.allowed(&[self.settings.write, self.settings.read_write]) {
                    return Err(0x9D);
                }
                let at = u16::from_le_bytes([*o1, *o2]) as usize;
                if u16::from_le_bytes([*l1, *l2]) as usize != data.len() {
                    return Err(0x7E);
                }
                self.wrote()?;
                self.file
                    .get_mut(at..at + data.len())
                    .ok_or(0xBE)?
                    .copy_from_slice(data);
                if let Some((_, ch)) = &mut self.channel {
                    ch.counter += 1;
                }
                ok(vec![])
            }
            (0x5F, [2, ..]) => {
                if !self.allowed(&[self.settings.change]) {
                    return Err(0x9D);
                }
                let (plain, reply) = self.unwrap(ins, data)?;
                let s = FileSettings::decode(&plain).ok_or(0x9E)?;
                if s.encode() != plain {
                    return Err(0x7E);
                }
                self.wrote()?;
                self.settings = s;
                self.counter = 0;
                ok(reply)
            }
            (0xC4, [k, ..]) => {
                let n = *k as usize;
                if !self.allowed(&[0]) {
                    return Err(0x9D);
                }
                let old = *self.keys.get(n).ok_or(0x40)?;
                let (plain, reply) = self.unwrap(ins, data)?;
                let mut new: crypto::Key = *plain.first_chunk().ok_or(0x7E)?;
                if n != 0 {
                    new.iter_mut().zip(old).for_each(|(a, b)| *a ^= b);
                }
                let version = *plain.get(16).ok_or(0x7E)?;
                if plain != dna::key_data(*k, &old, &new, version) {
                    return Err(0x1E);
                }
                self.wrote()?;
                self.keys[n] = new;
                self.versions[n] = version;
                if n == 0 {
                    self.channel = None;
                    return ok(vec![]);
                }
                ok(reply)
            }
            _ => Err(0x1C),
        }
    }

    fn iso(&mut self, tx: &[u8]) -> Option<Vec<u8>> {
        match tx {
            dna::SELECT_APP => {
                self.ndef_selected = false;
                self.channel = None;
                Some(vec![])
            }
            dna::SELECT_NDEF => {
                self.ndef_selected = true;
                Some(vec![])
            }
            [0x00, 0xB0, 0x00, at, n] if self.ndef_selected => {
                if !self.allowed(&[self.settings.read, self.settings.read_write]) {
                    return None;
                }
                if *at == 0 {
                    self.counted = false;
                }
                self.refresh();
                let at = *at as usize;
                self.image.get(at..at + *n as usize).map(<[u8]>::to_vec)
            }
            _ => None,
        }
    }
}

impl Transport for SimDna {
    fn field_reset(&mut self) -> Result<(), String> {
        self.field_off();
        Ok(())
    }

    fn field_off(&mut self) {
        self.selected = false;
        self.ndef_selected = false;
        self.counted = false;
        self.pending = None;
        self.channel = None;
    }

    fn select(&mut self) -> Result<Option<Target>, String> {
        self.field_off();
        self.selected = true;
        Ok(Some(Target {
            uid: UID.to_vec(),
            atqa: [0x03, 0x44],
            sak: 0x20,
        }))
    }

    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        if !self.selected || framing != Framing::Managed {
            return Err("no response from the tag (simulated)".into());
        }
        let [0x90, ins, 0, 0, rest @ ..] = tx else {
            return Ok(match self.iso(tx) {
                Some(mut v) => {
                    v.extend([0x90, 0x00]);
                    v
                }
                None => vec![0x69, 0x82],
            });
        };
        let data = match rest {
            [0] => &[],
            [n, data @ .., 0] if data.len() == *n as usize => data,
            _ => return Ok(vec![0x91, 0x7E]),
        };
        Ok(match self.native(*ins, data) {
            Ok((mut v, status)) => {
                v.extend([0x91, status]);
                v
            }
            Err(status) => {
                self.channel = None;
                vec![0x91, status]
            }
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct SimFile {
    fid: [u8; 2],
    comm: u8,
    rights: [u8; 2],
    data: Vec<u8>,
}

#[derive(Clone)]
struct SimApp {
    aid: [u8; 3],
    settings: u8,
    key: CardKey,
    /// ISO name of the application.
    name: Vec<u8>,
    files: BTreeMap<u8, SimFile>,
}

/// MIFARE DESFire EV1, with the commands needed by the app. The first
/// application is the card itself.
pub struct SimDesfire {
    apps: Vec<SimApp>,
    pub writes_left: Option<usize>,
    // Volatile state.
    selected: bool,
    app: usize,
    iso_file: Option<u8>,
    pending: Option<(CardKey, Vec<u8>, Vec<u8>)>,
    secure: Option<Secure>,
    version_part: usize,
}

const DESFIRE_UID: [u8; 7] = [0x04, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x80];

impl Default for SimDesfire {
    fn default() -> Self {
        Self {
            apps: vec![SimApp {
                aid: [0; 3],
                settings: 0x0F,
                key: CardKey {
                    aes: false,
                    bytes: [0; 16],
                },
                name: Vec::new(),
                files: BTreeMap::new(),
            }],
            writes_left: None,
            selected: false,
            app: 0,
            iso_file: None,
            pending: None,
            secure: None,
            version_part: 0,
        }
    }
}

impl SimDesfire {
    #[cfg(test)]
    pub fn files(&self) -> Vec<SimFile> {
        let files = self.apps.iter().flat_map(|a| a.files.values());
        files.cloned().collect()
    }

    fn wrote(&mut self) -> Result<(), u8> {
        if let Some(n) = &mut self.writes_left {
            *n = n.checked_sub(1).ok_or(0xCA)?;
        }
        Ok(())
    }

    fn encrypted(&mut self, ins: u8, header: &[u8], body: &[u8], n: usize) -> Result<Vec<u8>, u8> {
        let s = self.secure.as_mut().ok_or(0xAE)?;
        s.unwrap(ins, header, body, n).ok_or(0x1E)
    }

    fn native(&mut self, ins: u8, data: &[u8]) -> Result<(Vec<u8>, u8), u8> {
        let more = |v: Vec<u8>| Ok((v, 0xAF));
        // Commands without MAC: they open, close or replace the session.
        match (ins, data) {
            (0x60, []) => {
                self.version_part = 1;
                return more(vec![4, 1, 1, 1, 0, 0x1A, 5]);
            }
            (0xAF, []) if self.version_part == 1 => {
                self.version_part = 2;
                return more(vec![4, 1, 1, 1, 4, 0x1A, 5]);
            }
            (0xAF, []) if self.version_part == 2 => {
                self.version_part = 0;
                let batch = [0xBA, 0, 0, 0, 0, 0x21, 0x25];
                return Ok(([DESFIRE_UID, batch].concat(), 0));
            }
            (0x5A, aid) => {
                let found = self.apps.iter().position(|a| a.aid == aid);
                self.app = found.ok_or(0xA0)?;
                self.secure = None;
                return Ok((vec![], 0));
            }
            (0x1A | 0xAA, [0]) => {
                self.secure = None;
                let key = self.apps[self.app].key;
                if key.aes != (ins == 0xAA) {
                    return Err(0xAE);
                }
                let cipher = Cipher::new(key.aes, &key.bytes);
                let b = random::<16>()[..cipher.size()].to_vec();
                let mut iv = vec![0; cipher.size()];
                let out = cipher.encrypt(&mut iv, &b);
                self.pending = Some((key, b, iv));
                return more(out);
            }
            (0xAF, token) => {
                let (key, b, mut iv) = self.pending.take().ok_or(0xCA)?;
                let cipher = Cipher::new(key.aes, &key.bytes);
                let n = cipher.size();
                let plain = cipher.decrypt(&mut iv, token);
                let mut expected = b.clone();
                expected.rotate_left(1);
                if plain.len() != 2 * n || plain[n..] != expected {
                    return Err(0xAE);
                }
                let mut a = plain[..n].to_vec();
                self.secure = Some(Secure::new(&key, &a, &b));
                a.rotate_left(1);
                return Ok((cipher.encrypt(&mut iv, &a), 0));
            }
            (0xC4, [number, body @ ..]) => {
                let aes = match self.app {
                    0 => *number == 0x80,
                    _ => self.apps[self.app].key.aes,
                };
                let n = 16 + aes as usize;
                let plain = self.encrypted(ins, &[*number], body, n)?;
                self.wrote()?;
                let bytes = *plain.first_chunk().unwrap();
                self.apps[self.app].key = CardKey { aes, bytes };
                self.secure = None;
                return Ok((vec![], 0));
            }
            _ => {}
        }
        if !matches!(ins, 0x5F | 0x54)
            && let Some(s) = &mut self.secure
        {
            s.mac(&[&[ins], data].concat());
        }
        let mut out = self.command(ins, data)?;
        if let Some(s) = &mut self.secure {
            let mac = s.mac(&[&out[..], &[0]].concat());
            out.extend(mac);
        }
        Ok((out, 0))
    }

    fn command(&mut self, ins: u8, data: &[u8]) -> Result<Vec<u8>, u8> {
        let authenticated = self.secure.is_some();
        let app = &self.apps[self.app];
        let create = authenticated || app.settings & 0x04 != 0;
        match (ins, data) {
            (0x6E, []) => {
                let files = self.apps.iter().flat_map(|a| a.files.values());
                let used: usize = files.map(|f| f.data.len()).sum();
                Ok((7936u32 - used as u32).to_le_bytes()[..3].to_vec())
            }
            (0x45, []) => Ok(vec![app.settings, if app.key.aes { 0x81 } else { 0x01 }]),
            (0x6A, []) if self.app == 0 => Ok(self.apps[1..].iter().flat_map(|a| a.aid).collect()),
            (0x6F, []) if self.app != 0 => Ok(app.files.keys().copied().collect()),
            (0xF5, [n]) => {
                let f = app.files.get(n).ok_or(0xF0)?;
                let size = (f.data.len() as u32).to_le_bytes();
                Ok([&[0, f.comm], &f.rights[..], &size[..3]].concat())
            }
            (0xCA, [a, b, c, settings, keys, _, _, name @ ..]) if self.app == 0 => {
                if !create {
                    return Err(0x9D);
                }
                if self.apps.iter().any(|x| x.aid == [*a, *b, *c]) {
                    return Err(0xDE);
                }
                let new = SimApp {
                    aid: [*a, *b, *c],
                    settings: *settings,
                    key: CardKey {
                        aes: keys & 0x80 != 0,
                        bytes: [0; 16],
                    },
                    name: name.to_vec(),
                    files: BTreeMap::new(),
                };
                self.wrote()?;
                self.apps.push(new);
                Ok(vec![])
            }
            (0xCD, [n, f1, f2, comm, a, b, s1, s2, 0]) if self.app != 0 => {
                if !create {
                    return Err(0x9D);
                }
                if app.files.contains_key(n) {
                    return Err(0xDE);
                }
                self.wrote()?;
                let file = SimFile {
                    fid: [*f2, *f1],
                    comm: *comm,
                    rights: [*a, *b],
                    data: vec![0; u16::from_le_bytes([*s1, *s2]) as usize],
                };
                self.apps[self.app].files.insert(*n, file);
                Ok(vec![])
            }
            (0x3D, [n, o1, o2, 0, l1, l2, 0, data @ ..]) => {
                let rights = app.files.get(n).ok_or(0xF0)?.rights;
                let allowed = [rights[1] & 0xF, rights[0] >> 4]
                    .iter()
                    .any(|&r| r == dna::FREE || r == 0 && authenticated);
                if !allowed {
                    return Err(if authenticated { 0x9D } else { 0xAE });
                }
                let at = u16::from_le_bytes([*o1, *o2]) as usize;
                if u16::from_le_bytes([*l1, *l2]) as usize != data.len() {
                    return Err(0x7E);
                }
                self.wrote()?;
                let file = self.apps[self.app].files.get_mut(n).unwrap();
                file.data
                    .get_mut(at..at + data.len())
                    .ok_or(0xBE)?
                    .copy_from_slice(data);
                Ok(vec![])
            }
            (0x5F, [n, body @ ..]) => {
                let file = app.files.get(n).ok_or(0xF0)?;
                if file.rights[0] & 0xF != 0 {
                    return Err(0x9D);
                }
                let plain = self.encrypted(ins, &[*n], body, 3)?;
                self.wrote()?;
                let file = self.apps[self.app].files.get_mut(n).unwrap();
                file.comm = plain[0];
                file.rights = [plain[1], plain[2]];
                Ok(vec![])
            }
            (0x54, body) => {
                let plain = self.encrypted(ins, &[], body, 1)?;
                self.wrote()?;
                self.apps[self.app].settings = plain[0];
                Ok(vec![])
            }
            (0xFC, []) if self.app == 0 && authenticated => {
                self.wrote()?;
                self.apps.truncate(1);
                Ok(vec![])
            }
            (0xFC, []) => Err(0xAE),
            _ => Err(0x1C),
        }
    }

    fn iso(&mut self, tx: &[u8]) -> Option<Vec<u8>> {
        match tx {
            [0x00, 0xA4, 0x04, 0x00, n, name @ .., 0x00] if name.len() == *n as usize => {
                self.app = self.apps.iter().position(|a| a.name == name)?;
                self.secure = None;
                self.iso_file = None;
                Some(vec![])
            }
            [0x00, 0xA4, 0x00, 0x0C, 0x02, fid @ ..] => {
                let mut files = self.apps[self.app].files.iter();
                self.iso_file = Some(*files.find(|f| f.1.fid == fid)?.0);
                Some(vec![])
            }
            [0x00, 0xB0, hi, lo, n] => {
                let file = &self.apps[self.app].files[&self.iso_file?];
                if file.rights[1] >> 4 != dna::FREE {
                    return None;
                }
                let at = u16::from_be_bytes([*hi, *lo]) as usize;
                file.data.get(at..at + *n as usize).map(<[u8]>::to_vec)
            }
            _ => None,
        }
    }
}

impl Transport for SimDesfire {
    fn field_reset(&mut self) -> Result<(), String> {
        self.field_off();
        Ok(())
    }

    fn field_off(&mut self) {
        self.selected = false;
        self.app = 0;
        self.iso_file = None;
        self.pending = None;
        self.secure = None;
    }

    fn select(&mut self) -> Result<Option<Target>, String> {
        self.field_off();
        self.selected = true;
        Ok(Some(Target {
            uid: DESFIRE_UID.to_vec(),
            atqa: [0x03, 0x44],
            sak: 0x20,
        }))
    }

    fn transceive(&mut self, tx: &[u8], framing: Framing) -> Result<Vec<u8>, String> {
        if !self.selected || framing != Framing::Managed {
            return Err("no response from the tag (simulated)".into());
        }
        let iso = match tx {
            [0x90, ins, 0, 0, rest @ ..] => {
                let data = match rest {
                    [0] => &[],
                    [n, data @ .., 0] if data.len() == *n as usize => data,
                    _ => return Ok(vec![0x91, 0x7E]),
                };
                return Ok(match self.native(*ins, data) {
                    Ok((mut v, status)) => {
                        v.extend([0x91, status]);
                        v
                    }
                    Err(status) => {
                        self.secure = None;
                        vec![0x91, status]
                    }
                });
            }
            tx => self.iso(tx),
        };
        Ok(match iso {
            Some(mut v) => {
                v.extend([0x90, 0x00]);
                v
            }
            None => vec![0x6A, 0x82],
        })
    }
}
