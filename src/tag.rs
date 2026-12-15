//! High-level operations: tag identification and programming of
//! NTAG213/215/216. The other types are in [`crate::classic`],
//! [`crate::desfire`] and [`crate::dna`].

use crate::classic::{self, ClassicInfo, ClassicOp};
use crate::desfire::{self, DesfireInfo, DesfireOp};
use crate::dna::{DnaInfo, DnaOp};
use crate::ndef::{self, Record};
use crate::ntag::*;
use crate::originality;
use crate::transport::{Framing, Target, Transport};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Originality {
    Genuine,
    Invalid,
    Unavailable,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ntag(Model),
    Classic(classic::Size),
    Desfire(desfire::Version),
    Dna,
    /// Recognised page-based tag, but read only.
    Pages(&'static str),
    /// Tag recognised by name only.
    Other(&'static str),
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ntag(m) => m.label(),
            Self::Classic(s) => s.label(),
            Self::Desfire(v) => v.label(),
            Self::Dna => "NTAG424 DNA",
            Self::Pages(n) | Self::Other(n) => n,
        }
    }
}

#[derive(Clone, Debug)]
pub struct NtagInfo {
    pub model: Model,
    pub originality: Originality,
    /// `None` for pages that cannot be read without the password.
    pub pages: Vec<Option<Page>>,
    pub config: Option<Config>,
    pub counter: Option<u32>,
    pub authenticated: bool,
}

impl NtagInfo {
    fn locks(&self) -> Option<(Page, Page)> {
        Some((
            self.pages[PAGE_STATIC_LOCK as usize]?,
            self.pages[self.model.dyn_lock() as usize]?,
        ))
    }

    /// Number of locked user pages, if the lock bytes are readable.
    pub fn locked_pages(&self) -> Option<usize> {
        let (s, d) = self.locks()?;
        Some(
            self.model
                .user()
                .filter(|&p| self.model.page_locked(p, s, d))
                .count(),
        )
    }

    pub fn protected(&self) -> bool {
        self.config.is_some_and(|c| c.protected(self.model))
    }
}

#[derive(Clone, Debug)]
pub enum Details {
    Ntag(NtagInfo),
    Classic(ClassicInfo),
    Desfire(Box<DesfireInfo>),
    Dna(Box<DnaInfo>),
    Other {
        kind: Kind,
        /// Response to GET_VERSION, if available.
        version: Option<Vec<u8>>,
        pages: Vec<Option<Page>>,
    },
}

#[derive(Clone, Debug)]
pub struct TagInfo {
    pub target: Target,
    pub records: Vec<Record>,
    pub details: Details,
}

impl TagInfo {
    pub fn kind(&self) -> Kind {
        match &self.details {
            Details::Ntag(n) => Kind::Ntag(n.model),
            Details::Classic(c) => Kind::Classic(c.size),
            Details::Desfire(d) => Kind::Desfire(d.version),
            Details::Dna(_) => Kind::Dna,
            Details::Other { kind, .. } => *kind,
        }
    }
}

/// Secrets known to the user; each tag type uses its own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Creds {
    /// NTAG21x password.
    pub pwd: Option<[u8; 4]>,
    /// MIFARE Classic sector keys.
    pub keys: Vec<classic::Key>,
    /// Key 0 of NTAG424 DNA, or DESFire keys.
    pub aes: Vec<[u8; 16]>,
}

impl Creds {
    /// Tells secrets apart by length: 8, 12 or 32 hexadecimal digits.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut out = Self::default();
        for part in text.split([',', ';', '\n']) {
            let part: String = part.chars().filter(|c| !matches!(c, ' ' | ':')).collect();
            if part.is_empty() {
                continue;
            }
            if let Some(p) = parse_hex(&part) {
                out.pwd = Some(p);
            } else if let Some(k) = parse_hex(&part) {
                out.aes.push(k);
            } else if part.is_ascii() && part.len().is_multiple_of(12) {
                for i in (0..part.len()).step_by(12) {
                    out.keys
                        .push(parse_hex(&part[i..i + 12]).ok_or(Self::HELP)?);
                }
            } else {
                return Err(Self::HELP.into());
            }
        }
        Ok(out)
    }

    const HELP: &str = "Current password or key: 8 hexadecimal digits are needed for NTAG21x, 12 for each MIFARE Classic key, 32 for each MIFARE DESFire or NTAG424 DNA key";
}

/// Requested write: valid only for the tag type it refers to.
#[derive(Clone, Debug)]
pub enum Job {
    Ntag(Plan),
    Classic(classic::Size, ClassicOp),
    Desfire(desfire::Version, DesfireOp),
    Dna(DnaOp),
}

impl Job {
    pub fn kind(&self) -> Kind {
        match self {
            Self::Ntag(p) => Kind::Ntag(p.model),
            Self::Classic(s, _) => Kind::Classic(*s),
            Self::Desfire(v, _) => Kind::Desfire(*v),
            Self::Dna(_) => Kind::Dna,
        }
    }
}

/// Desired final state of the tag.
#[derive(Clone, Debug)]
pub struct Plan {
    pub model: Model,
    pub data: Vec<u8>,
    pub config: Config,
    pub pwd: [u8; 4],
    pub pack: [u8; 2],
    /// Also clears the user memory not taken up by `data`.
    pub wipe: bool,
    /// Makes user memory read-only, forever.
    pub lock_memory: bool,
}

impl Plan {
    pub fn factory(model: Model) -> Self {
        Self {
            model,
            data: vec![0x03, 0x00, 0xFE],
            config: Config::default(),
            pwd: [0xFF; 4],
            pack: [0; 2],
            wipe: true,
            lock_memory: false,
        }
    }
}

pub struct Session<'a> {
    pub(crate) t: &'a mut dyn Transport,
    cancel: &'a AtomicBool,
    pub(crate) progress: &'a dyn Fn(&str, f32),
    pub wait: Duration,
    /// Valid after an NTAG21x has been identified.
    model: Model,
    /// Password accepted by the tag: reused after every new selection.
    pwd: Option<[u8; 4]>,
}

impl<'a> Session<'a> {
    pub fn new(
        t: &'a mut dyn Transport,
        cancel: &'a AtomicBool,
        progress: &'a dyn Fn(&str, f32),
    ) -> Self {
        Self {
            t,
            cancel,
            progress,
            wait: Duration::from_secs(30),
            model: Model::default(),
            pwd: None,
        }
    }

    fn wait_for_tag(&mut self) -> Result<Target, String> {
        (self.progress)("Hold a tag near the reader…", 0.0);
        let start = Instant::now();
        self.t.field_reset()?;
        loop {
            if self.cancel.load(Ordering::SeqCst) {
                return Err("Operation cancelled".into());
            }
            if let Some(target) = self.t.select()? {
                return Ok(target);
            }
            if start.elapsed() >= self.wait {
                return Err("No tag detected".into());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
    }

    /// Restarts the tag (applying the configuration just written) and restores
    /// authentication.
    pub(crate) fn reselect(&mut self, uid: &[u8]) -> Result<(), String> {
        self.t.field_reset()?;
        for _ in 0..5 {
            if let Some(target) = self.t.select()? {
                // With random UIDs (ISO14443-4) the value changes every time.
                let random = |u: &[u8]| u.len() == 4 && u[0] == 0x08;
                let both_random = target.sak & 0x20 != 0 && random(uid) && random(&target.uid);
                if target.uid != uid && !both_random {
                    return Err("The tag on the reader changed during the operation".into());
                }
                if let Some(pwd) = self.pwd {
                    self.auth(pwd)?;
                }
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err("Tag removed from the reader".into())
    }

    fn raw(&mut self, tx: &[u8], expect: usize) -> Result<Vec<u8>, String> {
        let rx = self.t.transceive(tx, Framing::Raw)?;
        if rx.len() != expect {
            return Err(format!("response of {} bytes, expected {expect}", rx.len()));
        }
        Ok(rx)
    }

    fn auth(&mut self, pwd: [u8; 4]) -> Result<[u8; 2], String> {
        let [a, b, c, d] = pwd;
        let rx = self
            .raw(&[0x1B, a, b, c, d], 2)
            .map_err(|e| format!("Password rejected by the tag ({e})"))?;
        self.pwd = Some(pwd);
        Ok([rx[0], rx[1]])
    }

    /// READ: four pages starting from `page`.
    fn read4(&mut self, page: u8) -> Result<[Page; 4], String> {
        let rx = self.t.transceive(&[0x30, page], Framing::Managed)?;
        if rx.len() != 16 {
            return Err(format!("reading page {page} was refused"));
        }
        let mut out = [[0; 4]; 4];
        out.as_flattened_mut().copy_from_slice(&rx);
        Ok(out)
    }

    fn write(&mut self, page: u8, d: Page) -> Result<(), String> {
        let rx = self
            .t
            .transceive(&[0xA2, page, d[0], d[1], d[2], d[3]], Framing::Managed)
            .map_err(|e| format!("Writing page {page} failed: {e}"))?;
        // Some readers return the ACK (0xA) instead of absorbing it.
        match rx.first() {
            Some(b) if b & 0x0F != 0x0A => {
                Err(format!("Writing page {page} was refused (NAK {b:X})"))
            }
            _ => Ok(()),
        }
    }

    /// Identifies the tag from its SAK and, where available, from GET_VERSION.
    fn identify(&mut self, target: &Target) -> Result<(Kind, Option<Vec<u8>>), String> {
        if let Some(size) = classic::Size::from_sak(target.sak) {
            return Ok((Kind::Classic(size), None));
        }
        if target.sak & 0x20 != 0 {
            let Ok(v) = self.iso_version() else {
                self.reselect(&target.uid)?;
                return Ok((Kind::Other("ISO14443-4 tag"), None));
            };
            let kind = match (v[1] & 0x0F, v[3]) {
                (0x04, 0x30) => Kind::Dna,
                (0x04, 0x10) => Kind::Other("NTAG413 DNA"),
                (0x01, major) => desfire::Version::from_hardware(major)
                    .map_or(Kind::Other("MIFARE DESFire"), Kind::Desfire),
                (0x08, _) => Kind::Other("MIFARE DESFire Light"),
                (0x02, _) => Kind::Other("MIFARE Plus"),
                _ => Kind::Other("ISO14443-4 tag"),
            };
            return Ok((kind, Some(v)));
        }
        if target.sak != 0 {
            return Ok((Kind::Other("ISO14443-3A tag"), None));
        }
        let mut version = self.raw(&[0x60], 8).ok();
        if version.is_none() {
            // A glitch on the first transmission is common.
            self.reselect(&target.uid)?;
            version = self.raw(&[0x60], 8).ok();
        }
        let Some(v) = version else {
            self.reselect(&target.uid)?;
            return Ok((Kind::Pages("MIFARE Ultralight or compatible"), None));
        };
        if let Some(m) = Model::from_version(&v) {
            self.model = m;
            return Ok((Kind::Ntag(m), Some(v)));
        }
        let kind = match (v[2], v[6]) {
            (0x04, 0x0B | 0x0E) => Kind::Pages("NTAG210/212"),
            (0x03, _) => Kind::Pages("MIFARE Ultralight EV1"),
            _ => Kind::Pages("NFC type 2 tag"),
        };
        Ok((kind, Some(v)))
    }

    /// Reads the accessible pages of a type 2 tag that cannot be configured.
    fn read_pages(&mut self, uid: &[u8]) -> Result<Vec<Option<Page>>, String> {
        let mut pages: Vec<Option<Page>> = Vec::new();
        while pages.len() < 256 {
            (self.progress)("Reading the memory…", (pages.len() as f32 + 1.0) / 256.0);
            let Ok(block) = self.read4(pages.len() as u8) else {
                self.reselect(uid)?;
                break;
            };
            // Past the end some chips wrap around to page 0, which holds
            // the UID and therefore is not repeated elsewhere.
            let first = pages.first().copied().flatten();
            let end = block.iter().position(|p| Some(*p) == first).unwrap_or(4);
            pages.extend(block[..end].iter().copied().map(Some));
            if end < 4 {
                break;
            }
        }
        if pages.is_empty() {
            return Err("The tag does not respond to reading".into());
        }
        Ok(pages)
    }

    /// Reads CFG0/CFG1. `None` if they are read-protected.
    fn config_pages(&mut self, uid: &[u8]) -> Result<Option<(Page, Page)>, String> {
        for attempt in 0..2 {
            if attempt > 0 {
                self.reselect(uid)?;
            }
            let Ok(p) = self.read4(self.model.cfg0()) else {
                continue;
            };
            if p[0][3] != self.model.cfg1() || self.pwd.is_some() {
                return Ok(Some((p[0], p[1])));
            }
            // With AUTH0 = CFG1 the second page may be page 0.
            if let Ok(q) = self.read4(self.model.cfg1()) {
                return Ok(Some((p[0], q[0])));
            }
        }
        self.reselect(uid)?;
        Ok(None)
    }

    /// Current configuration, authenticating if the tag is protected and the
    /// password is known. The password is never tried on open tags.
    fn unlock(&mut self, uid: &[u8], pwd: Option<[u8; 4]>) -> Result<Option<(Page, Page)>, String> {
        let pages = self.config_pages(uid)?;
        let cfg = pages.map(|(a, b)| Config::decode(a, b));
        let Some(pwd) = pwd else { return Ok(pages) };
        if cfg.is_none_or(|c| c.protected(self.model) || c.counter_protected) {
            self.auth(pwd)?;
            return self.config_pages(uid);
        }
        Ok(pages)
    }

    pub fn read(&mut self, creds: &Creds) -> Result<TagInfo, String> {
        let target = self.wait_for_tag()?;
        let info = match self.identify(&target)? {
            (Kind::Ntag(_), _) => {
                self.unlock(&target.uid, creds.pwd)?;
                self.dump(target)?
            }
            (Kind::Classic(size), _) => self.read_classic(target, size, &creds.keys)?,
            (Kind::Dna, _) => self.read_dna(target, creds.aes.first())?,
            (Kind::Desfire(v), Some(chip)) => self.read_desfire(target, v, &chip, &creds.aes)?,
            (kind, version) => {
                // Any type 4 tag may contain an NDEF file.
                let file = match kind {
                    Kind::Other(_) if target.sak & 0x20 != 0 => self.read_type4(),
                    _ => None,
                };
                let pages = match kind {
                    Kind::Pages(_) => self.read_pages(&target.uid)?,
                    _ => Vec::new(),
                };
                let memory: Vec<u8> = pages.iter().skip(4).map_while(|p| *p).flatten().collect();
                TagInfo {
                    target,
                    records: match file {
                        Some(f) => ndef::parse_message(&f.message),
                        None => ndef::parse(&memory),
                    },
                    details: Details::Other {
                        kind,
                        version,
                        pages,
                    },
                }
            }
        };
        self.t.field_off();
        Ok(info)
    }

    /// Runs `job` on the next tag, if it is of the right type, and reads it back.
    pub fn program(&mut self, job: &Job, creds: &Creds) -> Result<TagInfo, String> {
        let target = self.wait_for_tag()?;
        let (kind, version) = self.identify(&target)?;
        if kind != job.kind() {
            return Err(format!(
                "The tag on the reader is {}, but the operation is for {}: read the tag again",
                kind.label(),
                job.kind().label()
            ));
        }
        let info = match job {
            Job::Ntag(plan) => self.program_ntag(target, plan, creds.pwd)?,
            Job::Classic(size, op) => self.program_classic(target, *size, op, &creds.keys)?,
            Job::Desfire(v, op) => {
                let chip = version.unwrap_or_default();
                self.program_desfire(target, *v, &chip, op, &creds.aes)?
            }
            Job::Dna(op) => self.program_dna(target, op, creds.aes.first())?,
        };
        self.t.field_off();
        Ok(info)
    }

    fn dump(&mut self, target: Target) -> Result<TagInfo, String> {
        let uid = target.uid.clone();
        let cfg_pages = self.config_pages(&uid)?;
        let config = cfg_pages.map(|(a, b)| Config::decode(a, b));
        let authenticated = self.pwd.is_some();

        let mut pages: Vec<Option<Page>> = vec![None; self.model.pages()];
        for p in (0..self.model.pages()).step_by(4) {
            (self.progress)("Reading the memory…", p as f32 / self.model.pages() as f32);
            let block = match self.read4(p as u8) {
                Ok(b) => b,
                Err(_) => {
                    self.reselect(&uid)?;
                    match self.read4(p as u8) {
                        Ok(b) => b,
                        Err(e) => {
                            let expected = !authenticated
                                && config.is_none_or(|c| c.protect_read && c.auth0 as usize <= p);
                            self.reselect(&uid)?;
                            if p == 0 || !expected {
                                return Err(format!("Reading stopped at page {p}: {e}"));
                            }
                            break;
                        }
                    }
                }
            };
            for (k, page) in block.into_iter().enumerate().take(self.model.pages() - p) {
                pages[p + k] = Some(page);
            }
        }
        // Near the edge of the protected area READ wraps around to page 0:
        // the last pages read must be confirmed one by one.
        if !authenticated && config.is_none_or(|c| c.protect_read && c.protected(self.model)) {
            let end = pages.iter().take_while(|p| p.is_some()).count();
            for (p, slot) in pages
                .iter_mut()
                .enumerate()
                .take(end)
                .skip(end.saturating_sub(4))
            {
                match self.read4(p as u8) {
                    Ok(b) => *slot = Some(b[0]),
                    Err(_) => {
                        *slot = None;
                        self.reselect(&uid)?;
                    }
                }
            }
        }

        let memory: Vec<u8> = pages[USER_FIRST as usize..=self.model.user_last() as usize]
            .iter()
            .map_while(|p| *p)
            .flatten()
            .collect();

        let counter = match config {
            Some(c) if c.counter && (!c.counter_protected || authenticated) => {
                match self.raw(&[0x39, 0x02], 3) {
                    Ok(b) => Some(u32::from_le_bytes([b[0], b[1], b[2], 0])),
                    Err(_) => {
                        self.reselect(&uid)?;
                        None
                    }
                }
            }
            _ => None,
        };
        // Last: clones often do not support READ_SIG.
        let originality = match self.raw(&[0x3C, 0x00], 32) {
            Ok(sig) if originality::verify(&uid, &sig) => Originality::Genuine,
            Ok(_) => Originality::Invalid,
            Err(_) => Originality::Unavailable,
        };
        Ok(TagInfo {
            target,
            records: ndef::parse(&memory),
            details: Details::Ntag(NtagInfo {
                model: self.model,
                originality,
                pages,
                config,
                counter,
                authenticated,
            }),
        })
    }

    /// Brings the tag to the state described by `plan` and reads it back.
    fn program_ntag(
        &mut self,
        target: Target,
        plan: &Plan,
        pwd: Option<[u8; 4]>,
    ) -> Result<TagInfo, String> {
        let uid = target.uid.clone();
        let model = plan.model;
        (self.progress)("Preliminary checks…", 0.05);

        // --- Checks: nothing is written up to here --------------------
        let pages = self.unlock(&uid, pwd)?;
        let current = pages.map(|(a, b)| Config::decode(a, b));
        if self.pwd.is_none() && current.is_none_or(|c| c.protected(model)) {
            return Err("The tag is protected: enter its current password".into());
        }
        let (Some((old0, old1)), Some(current)) = (pages, current) else {
            return Err("The tag configuration cannot be read".into());
        };
        let (new0, new1) = plan.config.encode(old0, old1);
        if current.config_lock && (new0, new1) != (old0, old1) {
            return Err(
                "This tag's configuration is permanently locked and differs from the requested one"
                    .into(),
            );
        }
        let head = self.read4(0)?;
        let (slock, cc) = (head[2], head[3]);
        let factory_cc = model.cc();
        let dlock = self.read4(model.dyn_lock())?[0];
        let needed = if plan.wipe {
            model.user_bytes()
        } else {
            plan.data.len()
        };
        let last = USER_FIRST + (needed.div_ceil(4) - 1) as u8;
        if let Some(p) = (USER_FIRST..=last).find(|&p| model.page_locked(p, slock, dlock)) {
            return Err(format!(
                "Page {p} is permanently read-only: the tag cannot be reprogrammed"
            ));
        }
        // The CC is OTP: bits can only be set to 1.
        let cc_usable =
            cc[0] == factory_cc[0] && cc[1] >> 4 == 1 && cc[2] as usize * 8 >= plan.data.len();
        if cc_usable && cc[3] != 0 {
            return Err("The tag is declared read-only in its Capability Container".into());
        }
        let cc_writable = (0..4).all(|i| cc[i] | factory_cc[i] == factory_cc[i])
            && !model.page_locked(3, slock, dlock);
        if !cc_usable && !cc_writable {
            return Err(format!("Incompatible Capability Container ({})", hex(&cc)));
        }

        // --- Content --------------------------------------------------
        let mut masked = current.mirror_range();
        if !masked.is_empty() && !current.config_lock {
            // With the mirror on, the real memory cannot be read back.
            let mut off = old0;
            off[0] &= 0x3F;
            self.write(model.cfg0(), off)?;
            self.reselect(&uid)?;
            masked = 0..0;
        }
        if !cc_usable {
            self.write(PAGE_CC, factory_cc)?;
        }
        let first = USER_FIRST as usize * 4;
        let mut want = plan.data.clone();
        want.resize(needed.div_ceil(4) * 4, 0);
        let same = |have: &[u8]| {
            have.iter()
                .zip(&want)
                .enumerate()
                .all(|(i, (a, b))| a == b || masked.contains(&(first + i)))
        };
        let have = self.read_user(want.len())?;
        if !same(&have) || !masked.is_empty() {
            // An empty message until the write is complete: if the tag
            // moves away, no corrupted URL is left behind.
            self.write(USER_FIRST, [0x03, 0x00, 0xFE, 0x00])?;
            let chunks = want.as_chunks::<4>().0;
            for (i, page) in chunks.iter().enumerate().skip(1) {
                (self.progress)("Writing data…", 0.1 + 0.6 * i as f32 / chunks.len() as f32);
                if have[i * 4..i * 4 + 4] != page[..] || !masked.is_empty() {
                    self.write(USER_FIRST + i as u8, *page)?;
                }
            }
            self.write(USER_FIRST, chunks[0])?;
            if !same(&self.read_user(want.len())?) {
                return Err("Verification failed: the data read back does not match".into());
            }
        }

        // --- Password and configuration -------------------------------
        (self.progress)("Writing the configuration…", 0.75);
        self.write_config(&uid, plan, &current, (new0, new1))
            .map_err(|e| {
                format!(
                    "{e}. Incomplete configuration: try again; if the tag turns out to be protected, try both the previous password and {}",
                    hex(&plan.pwd)
                )
            })?;

        // --- Irreversible locks, only after successful verification ---
        if plan.config.config_lock && !current.config_lock {
            self.write(model.cfg1(), new1)?;
        }
        if plan.lock_memory {
            (self.progress)("Locking the memory permanently…", 0.85);
            if !model.page_locked(PAGE_CC, slock, dlock) {
                self.write(PAGE_CC, [factory_cc[0], factory_cc[1], factory_cc[2], 0x0F])?;
            }
            self.write(model.dyn_lock(), model.all_locked())?;
            self.write(PAGE_STATIC_LOCK, [0x00, 0x00, 0xFF, 0xFF])?;
        }

        // --- Final read-back ------------------------------------------
        self.reselect(&uid)?;
        let info = self.dump(target)?;
        let Details::Ntag(ntag) = &info.details else {
            unreachable!("dump only reads NTAG21x")
        };
        if ntag.config != Some(plan.config) {
            return Err("Verification failed: the configuration read back does not match".into());
        }
        if plan.lock_memory && ntag.locked_pages() != Some(model.user_pages()) {
            return Err("Verification failed: the memory is not locked".into());
        }
        Ok(info)
    }

    fn write_config(
        &mut self,
        uid: &[u8],
        plan: &Plan,
        current: &Config,
        (new0, new1): (Page, Page),
    ) -> Result<(), String> {
        let model = plan.model;
        self.write(model.pwd(), plan.pwd)?;
        self.write(model.pack(), [plan.pack[0], plan.pack[1], 0, 0])?;
        // From here on the new password applies.
        self.pwd = self.pwd.map(|_| plan.pwd);
        if !current.config_lock {
            // CFGLCK is written last; CFG1 before CFG0, which turns on
            // protection through AUTH0.
            self.write(model.cfg1(), [new1[0] & !0x40, new1[1], new1[2], new1[3]])?;
            self.write(model.cfg0(), new0)?;
        }
        // The new password must be tested before any lock.
        self.pwd = None;
        self.reselect(uid)?;
        let needs_auth = plan.config.protected(model) || plan.config.counter_protected;
        if needs_auth && self.auth(plan.pwd)? != plan.pack {
            return Err("The PACK returned by the tag does not match".into());
        }
        let mut expected = plan.config;
        expected.config_lock = current.config_lock;
        match self.config_pages(uid)? {
            Some((a, b)) if Config::decode(a, b) == expected => Ok(()),
            _ => Err("The configuration read back does not match".into()),
        }
    }

    fn read_user(&mut self, len: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(len + 16);
        while out.len() < len {
            let page = USER_FIRST + (out.len() / 4) as u8;
            out.extend(self.read4(page)?.as_flattened());
        }
        out.truncate(len);
        Ok(out)
    }
}

/// Runs an operation on a simulated tag, without waiting.
#[cfg(test)]
pub fn run<R>(sim: &mut dyn Transport, f: impl FnOnce(&mut Session) -> R) -> R {
    let cancel = AtomicBool::new(false);
    let mut s = Session::new(sim, &cancel, &|_, _| {});
    s.wait = Duration::ZERO;
    f(&mut s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ndef::{Content, build_url};
    use crate::sim::SimTag;

    const PWD: [u8; 4] = [1, 2, 3, 4];

    fn creds(pwd: Option<[u8; 4]>) -> Creds {
        Creds {
            pwd,
            ..Creds::default()
        }
    }

    fn read(t: &mut SimTag, pwd: Option<[u8; 4]>) -> Result<TagInfo, String> {
        run(t, |s| s.read(&creds(pwd)))
    }

    fn program(t: &mut SimTag, p: &Plan, pwd: Option<[u8; 4]>) -> Result<TagInfo, String> {
        run(t, |s| s.program(&Job::Ntag(p.clone()), &creds(pwd)))
    }

    fn ntag(i: &TagInfo) -> &NtagInfo {
        match &i.details {
            Details::Ntag(n) => n,
            d => panic!("{d:?}"),
        }
    }

    fn factory() -> Plan {
        Plan::factory(Model::Ntag215)
    }

    fn plan(url: &str) -> Plan {
        let m = build_url(url, Model::Ntag215.ndef_bytes()).unwrap();
        Plan {
            data: m.data,
            config: Config {
                mirror: m.mirror,
                mirror_page: m.mirror_page,
                mirror_byte: m.mirror_byte,
                counter: m.mirror.has_counter(),
                ..Default::default()
            },
            wipe: false,
            ..factory()
        }
    }

    fn protected(url: &str) -> Plan {
        let mut p = plan(url);
        p.pwd = PWD;
        p.pack = [0xAB, 0xCD];
        p.config.auth0 = 4;
        p.config.auth_limit = 3;
        p
    }

    fn uri(i: &TagInfo) -> String {
        match &i.records[0].content {
            Content::Uri(u) => u.clone(),
            c => panic!("{c:?}"),
        }
    }

    #[test]
    fn blank_tag() {
        let i = read(&mut SimTag::default(), None).unwrap();
        assert!(i.records.is_empty());
        assert_eq!(ntag(&i).config, Some(Config::default()));
        assert_eq!(ntag(&i).originality, Originality::Invalid);
        assert!(ntag(&i).pages.iter().all(Option::is_some));
    }

    #[test]
    fn mirror_is_applied_by_chip() {
        let mut t = SimTag::default();
        let i = program(&mut t, &plan("https://a.it/?t={UID}x{CNT}"), None).unwrap();
        let count = ntag(&i).counter.unwrap();
        assert!(count > 0);
        assert_eq!(
            uri(&i),
            format!("https://a.it/?t=04A1B2C3D4E5F6x{count:06X}")
        );
        // Reprogramming with the mirror already on, to a different URL.
        let i = program(&mut t, &plan("https://b.it/{UID}/x"), None).unwrap();
        assert_eq!(uri(&i), "https://b.it/04A1B2C3D4E5F6/x");
        let i = program(&mut t, &plan("https://b.it/"), None).unwrap();
        assert_eq!(uri(&i), "https://b.it/");
    }

    #[test]
    fn password_lifecycle() {
        let mut t = SimTag::default();
        program(&mut t, &protected("https://a.it/{UID}"), None).unwrap();
        // Readable by anyone, writable only with the password.
        let i = read(&mut t, None).unwrap();
        assert_eq!(uri(&i), "https://a.it/04A1B2C3D4E5F6");
        let before = t.mem.clone();
        assert!(program(&mut t, &plan("https://b.it"), None).is_err());
        assert!(program(&mut t, &plan("https://b.it"), Some([9; 4])).is_err());
        assert_eq!(t.mem, before);
        // The reset removes password and content.
        let i = program(&mut t, &factory(), Some(PWD)).unwrap();
        assert_eq!(ntag(&i).config, Some(Config::default()));
        assert_eq!(t.mem, SimTag::default().mem);
    }

    #[test]
    fn read_protection_hides_pages() {
        for auth0 in [4, 5, 6, 7, 8, 0x80, 0x82, 0x83] {
            let mut t = SimTag::default();
            let mut p = protected("https://a.it/{UID}");
            p.config.protect_read = true;
            p.config.auth0 = auth0;
            program(&mut t, &p, None).unwrap();
            let i = read(&mut t, None).unwrap();
            let readable = ntag(&i).pages.iter().filter(|p| p.is_some()).count();
            assert_eq!(readable, auth0 as usize);
            assert_eq!(ntag(&i).config, None);
            let i = read(&mut t, Some(PWD)).unwrap();
            assert!(ntag(&i).pages.iter().all(Option::is_some));
            assert_eq!(uri(&i), "https://a.it/04A1B2C3D4E5F6");
        }
    }

    #[test]
    fn protected_counter() {
        let mut t = SimTag::default();
        let mut p = protected("https://a.it/{CNT}");
        p.config.counter_protected = true;
        p.config.auth0 = AUTH0_OFF;
        program(&mut t, &p, None).unwrap();
        let i = read(&mut t, None).unwrap();
        assert_eq!(
            (ntag(&i).counter, uri(&i)),
            (None, "https://a.it/000000".into())
        );
        let i = read(&mut t, Some(PWD)).unwrap();
        assert!(ntag(&i).counter.unwrap() > 0);
    }

    #[test]
    fn permanent_locks() {
        let mut t = SimTag::default();
        let mut p = plan("https://a.it/{UID}");
        p.lock_memory = true;
        p.config.config_lock = true;
        let i = program(&mut t, &p, None).unwrap();
        assert_eq!(ntag(&i).locked_pages(), Some(126));
        let before = t.mem.clone();
        assert!(program(&mut t, &plan("https://b.it"), None).is_err());
        assert!(program(&mut t, &factory(), None).is_err());
        assert_eq!(t.mem, before);
    }

    /// With only the configuration locked, the URL can still be changed, as
    /// long as the mirror position stays the same.
    #[test]
    fn locked_config_allows_same_layout() {
        let mut t = SimTag::default();
        let mut p = plan("https://a.it/{UID}");
        p.config.config_lock = true;
        program(&mut t, &p, None).unwrap();
        let mut q = plan("https://b.it/{UID}");
        q.config.config_lock = true;
        let i = program(&mut t, &q, None).unwrap();
        assert_eq!(uri(&i), "https://b.it/04A1B2C3D4E5F6");
    }

    /// When the write is interrupted at any point, the tag can still be
    /// recovered with the old or the new password and is never locked.
    #[test]
    fn interrupted_writes_are_recoverable() {
        let mut completed = false;
        for n in 0..80 {
            let mut t = SimTag::default();
            program(&mut t, &protected("https://a.it/{UID}"), None).unwrap();
            let mut p = protected("https://b.example.org/path/{CNT}");
            p.pwd = [7; 4];
            t.writes_left = Some(n);
            completed = program(&mut t, &p, Some(PWD)).is_ok();
            t.writes_left = None;
            let recovered = [PWD, [7; 4]]
                .into_iter()
                .any(|k| program(&mut t, &factory(), Some(k)).is_ok());
            assert!(recovered, "interrupted after {n} writes");
            if completed {
                break;
            }
        }
        assert!(completed);
    }

    #[test]
    fn blank_cc_is_initialised_and_absence_reported() {
        let mut t = SimTag::default();
        t.mem[3] = [0; 4];
        program(&mut t, &plan("https://a.it"), None).unwrap();
        assert_eq!(t.mem[3], Model::Ntag215.cc());
        t.present = false;
        assert_eq!(read(&mut t, None).unwrap_err(), "No tag detected");
    }

    /// The three models are programmed, locked and reset in the same way.
    #[test]
    fn every_model() {
        for model in Model::ALL {
            let mut t = SimTag::new(model);
            let mut p = protected("https://a.it/{UID}x{CNT}");
            p.model = model;
            let i = program(&mut t, &p, None).unwrap();
            assert_eq!(i.kind(), Kind::Ntag(model));
            assert!(uri(&i).starts_with("https://a.it/04A1B2C3D4E5F6x"));
            program(&mut t, &Plan::factory(model), Some(PWD)).unwrap();
            assert_eq!(t.mem, SimTag::new(model).mem);
            p.lock_memory = true;
            let i = program(&mut t, &p, None).unwrap();
            assert_eq!(ntag(&i).locked_pages(), Some(model.user_pages()));
        }
        // A form prepared for another model writes nothing.
        let mut t = SimTag::new(Model::Ntag213);
        assert!(program(&mut t, &factory(), None).is_err());
        assert_eq!(t.mem, SimTag::new(Model::Ntag213).mem);
    }

    #[test]
    fn unsupported_tags_are_read_only() {
        let mut t = SimTag::new(Model::Ntag213);
        t.version = None;
        t.mem[4..8].copy_from_slice(&[*b"\x03\x09\xD1\x01", *b"\x05U\x03a", *b".it\xFE", [0; 4]]);
        let i = read(&mut t, None).unwrap();
        assert!(matches!(i.kind(), Kind::Pages(_)));
        let Details::Other { pages, version, .. } = &i.details else {
            panic!()
        };
        assert_eq!((pages.len(), version), (45, &None));
        assert_eq!(uri(&i), "http://a.it");
        assert!(program(&mut t, &Plan::factory(Model::Ntag213), None).is_err());
    }

    #[test]
    fn credentials() {
        let c =
            Creds::parse("01020304; FFFFFFFFFFFF A0A1A2A3A4A5, 00112233445566778899AABBCCDDEEFF");
        let c = c.unwrap();
        assert_eq!(c.pwd, Some(PWD));
        assert_eq!(c.keys.len(), 2);
        assert_eq!(c.aes[0][15], 0xFF);
        assert_eq!(Creds::parse(" "), Ok(Creds::default()));
        for bad in ["0102", "GGGGGGGG", "èèèèèè", "0102030405060"] {
            assert!(Creds::parse(bad).is_err());
        }
    }
}
