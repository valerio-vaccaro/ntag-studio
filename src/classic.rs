//! MIFARE Classic Mini/1K/4K: sector keys, access conditions and NDEF
//! messages (NXP MF1S50yyX, AN10787 for the MAD, AN1305 for NDEF).

use crate::ndef;
use crate::ntag::hex;
use crate::tag::{Details, Session, TagInfo};
use crate::transport::{Framing, Target};
use std::ops::Range;

pub type Key = [u8; 6];
pub type Block = [u8; 16];

pub const FACTORY_KEY: Key = [0xFF; 6];
const MAD_KEY: Key = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
const NDEF_KEY: Key = [0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7];
/// Public keys (factory, MAD, NDEF, NXP): always tried.
pub const KNOWN_KEYS: [Key; 5] = [
    FACTORY_KEY,
    NDEF_KEY,
    MAD_KEY,
    [0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5],
    [0; 6],
];
/// NDEF identifier in the MAD.
const NDEF_AID: [u8; 2] = [0x03, 0xE1];
/// On 4K tags, sector with the second part of the MAD (sectors 17-39).
const MAD2: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Size {
    Mini,
    #[default]
    K1,
    K4,
}

impl Size {
    pub fn from_sak(sak: u8) -> Option<Self> {
        match sak {
            0x09 => Some(Self::Mini),
            0x08 | 0x28 | 0x88 => Some(Self::K1),
            0x18 | 0x38 | 0x98 | 0xB8 => Some(Self::K4),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Mini => "MIFARE Classic Mini",
            Self::K1 => "MIFARE Classic 1K",
            Self::K4 => "MIFARE Classic 4K",
        }
    }

    pub fn sectors(self) -> usize {
        match self {
            Self::Mini => 5,
            Self::K1 => 16,
            Self::K4 => 40,
        }
    }

    pub fn blocks(self) -> usize {
        blocks(self.sectors() - 1).end
    }

    /// Sectors available for NDEF: all but those of the MAD.
    fn data_sectors(self) -> impl Iterator<Item = usize> {
        (1..self.sectors()).filter(|s| *s != MAD2)
    }

    /// Bytes available for NDEF.
    pub fn ndef_bytes(self) -> usize {
        self.data_sectors().map(data_bytes).sum()
    }
}

/// Data bytes of a sector, without the keys.
fn data_bytes(sector: usize) -> usize {
    (blocks(sector).len() - 1) * 16
}

/// Blocks of a sector; the last one holds keys and access bits.
pub fn blocks(sector: usize) -> Range<usize> {
    if sector < 32 {
        sector * 4..sector * 4 + 4
    } else {
        let first = 128 + (sector - 32) * 16;
        first..first + 16
    }
}

pub fn sector_of(block: usize) -> usize {
    if block < 128 {
        block / 4
    } else {
        32 + (block - 128) / 16
    }
}

pub fn is_trailer(block: usize) -> bool {
    blocks(sector_of(block)).end == block + 1
}

/// Access conditions C1C2C3 of the three block groups and the trailer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access(pub [u8; 4]);

/// Keys allowed for an operation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Allowed {
    pub a: bool,
    pub b: bool,
}

const BOTH: Allowed = Allowed { a: true, b: true };
const ONLY_A: Allowed = Allowed { a: true, b: false };
const ONLY_B: Allowed = Allowed { a: false, b: true };
const NOBODY: Allowed = Allowed { a: false, b: false };

impl Allowed {
    pub fn label(self) -> &'static str {
        match (self.a, self.b) {
            (true, true) => "A or B",
            (true, false) => "A",
            (false, true) => "B",
            (false, false) => "never",
        }
    }
}

impl Access {
    /// Factory state: everything accessible with key A.
    pub const FACTORY: Self = Self([0, 0, 0, 0b001]);

    /// `None` if the inverted copies do not match: the sector is locked.
    pub fn decode(b: &[u8]) -> Option<Self> {
        let (c1, c2, c3) = (b[1] >> 4, b[2] & 0xF, b[2] >> 4);
        let inverse = [!c2 << 4 | !c1 & 0xF, c1 << 4 | !c3 & 0xF];
        if b[..2] != inverse {
            return None;
        }
        let bit = |v: u8, i: usize| v >> i & 1;
        Some(Self(std::array::from_fn(|i| {
            bit(c1, i) << 2 | bit(c2, i) << 1 | bit(c3, i)
        })))
    }

    pub fn encode(self) -> [u8; 3] {
        let row = |n: u8| (0..4).fold(0, |v, i| v | (self.0[i] >> n & 1) << i);
        let (c1, c2, c3) = (row(2), row(1), row(0));
        [!c2 << 4 | !c1 & 0xF, c1 << 4 | !c3 & 0xF, c3 << 4 | c2]
    }

    fn data(self, sector: usize, block: usize) -> u8 {
        let range = blocks(sector);
        self.0[(block - range.start) / (range.len() / 3)]
    }

    /// When key B is readable, the chip does not accept it for data access.
    pub fn key_b_readable(self) -> bool {
        matches!(self.0[3], 0b000..=0b010)
    }

    fn usable(self, a: Allowed) -> Allowed {
        Allowed {
            b: a.b && !self.key_b_readable(),
            ..a
        }
    }

    pub fn read(self, sector: usize, block: usize) -> Allowed {
        self.usable(match self.data(sector, block) {
            0b011 | 0b101 => ONLY_B,
            0b111 => NOBODY,
            _ => BOTH,
        })
    }

    pub fn write(self, sector: usize, block: usize) -> Allowed {
        self.usable(match self.data(sector, block) {
            0b000 => BOTH,
            0b100 | 0b110 | 0b011 => ONLY_B,
            _ => NOBODY,
        })
    }

    /// Who can rewrite the whole trailer: keys and conditions.
    pub fn write_trailer(self) -> Allowed {
        match self.0[3] {
            0b001 => ONLY_A,
            0b011 => ONLY_B,
            _ => NOBODY,
        }
    }
}

/// Combinations offered in the interface: with all of them, the trailer can
/// still be rewritten by whoever knows the keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Preset {
    #[default]
    Open,
    WriteB,
    ReadOnly,
}

impl Preset {
    pub const ALL: [Self; 3] = [Self::Open, Self::WriteB, Self::ReadOnly];

    pub fn access(self) -> Access {
        match self {
            Self::Open => Access::FACTORY,
            Self::WriteB => Access([0b100, 0b100, 0b100, 0b011]),
            Self::ReadOnly => Access([0b010, 0b010, 0b010, 0b011]),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "Key A reads and writes (factory)",
            Self::WriteB => "A reads, B reads and writes",
            Self::ReadOnly => "Read-only, can be reopened with B",
        }
    }
}

fn trailer(a: &Key, access: Access, user: u8, b: &Key) -> Block {
    let mut t = [0; 16];
    t[..6].copy_from_slice(a);
    t[6..9].copy_from_slice(&access.encode());
    t[9] = user;
    t[10..].copy_from_slice(b);
    t
}

#[derive(Clone, Debug)]
pub struct Sector {
    pub key_a: Option<Key>,
    pub key_b: Option<Key>,
    pub access: Option<Access>,
    /// `None` for blocks that cannot be read with the known keys.
    pub blocks: Vec<Option<Block>>,
}

impl Sector {
    fn key_for(&self, allowed: Allowed) -> Option<(bool, Key)> {
        let a = self.key_a.filter(|_| allowed.a).map(|k| (false, k));
        a.or_else(|| self.key_b.filter(|_| allowed.b).map(|k| (true, k)))
    }

    pub fn open(&self) -> bool {
        self.key_a.is_some() || self.key_b.is_some()
    }
}

#[derive(Clone, Debug)]
pub struct ClassicInfo {
    pub size: Size,
    pub sectors: Vec<Sector>,
}

impl ClassicInfo {
    /// MAD entries of the sectors following `sector`, if readable and valid.
    fn mad(&self, sector: usize) -> Vec<[u8; 2]> {
        // Block 0 holds the UID: in sector 0 the MAD takes two blocks.
        let skip = usize::from(sector == 0);
        let data: Vec<u8> = self.sectors[sector].blocks[skip..3]
            .iter()
            .map_while(|b| *b)
            .flatten()
            .collect();
        if data.len() != (3 - skip) * 16 || data[0] != mad_crc(&data[1..]) {
            return Vec::new();
        }
        data.as_chunks().0[1..].to_vec()
    }

    /// First run of sectors assigned to NDEF by the MAD.
    pub fn ndef_sectors(&self) -> Vec<usize> {
        let mut entries: Vec<(usize, [u8; 2])> = (1..).zip(self.mad(0)).collect();
        // The general purpose byte of sector 0 tells the MAD version.
        let version = self.sectors[0].blocks[3].map_or(0, |t| t[9] & 3);
        if self.size == Size::K4 && version == 2 {
            entries.extend((MAD2 + 1..).zip(self.mad(MAD2)));
        }
        entries
            .into_iter()
            .take_while(|e| e.0 < self.size.sectors())
            .skip_while(|e| e.1 != NDEF_AID)
            .take_while(|e| e.1 == NDEF_AID)
            .map(|e| e.0)
            .collect()
    }

    fn ndef_memory(&self) -> Vec<u8> {
        self.ndef_sectors()
            .into_iter()
            .flat_map(|s| self.sectors[s].blocks.split_last().unwrap().1)
            .map_while(|b| *b)
            .flatten()
            .collect()
    }

    pub fn open_sectors(&self) -> usize {
        self.sectors.iter().filter(|s| s.open()).count()
    }

    /// Every sector has factory keys and access conditions.
    pub fn factory_keys(&self) -> bool {
        self.sectors.iter().all(|s| {
            s.key_a == Some(FACTORY_KEY)
                && s.key_b == Some(FACTORY_KEY)
                && s.access == Some(Access::FACTORY)
        })
    }
}

fn mad_crc(data: &[u8]) -> u8 {
    data.iter().fold(0xC7, |crc, b| {
        (0..8).fold(crc ^ b, |c, _| {
            c << 1 ^ if c & 0x80 != 0 { 0x1D } else { 0 }
        })
    })
}

#[derive(Clone, Debug, PartialEq)]
pub enum ClassicOp {
    /// Formats the sectors needed for NDEF and writes the URL.
    Url {
        url: String,
        key_b: Key,
        /// Write only with key B.
        protect: bool,
    },
    Block {
        block: usize,
        data: Block,
    },
    Keys {
        sector: usize,
        key_a: Key,
        key_b: Key,
        preset: Preset,
    },
    Reset,
}

#[derive(Debug, PartialEq)]
struct SectorWrite {
    sector: usize,
    data: Vec<(usize, Block)>,
    trailer: Option<Block>,
}

impl ClassicOp {
    /// Sectors involved, for the interface.
    pub fn check(&self, size: Size) -> Result<usize, String> {
        self.writes(size).map(|w| w.len())
    }

    /// Keys introduced by the operation.
    pub fn new_keys(&self) -> Vec<Key> {
        match self {
            Self::Url { key_b, .. } => vec![*key_b],
            Self::Keys { key_a, key_b, .. } => vec![*key_a, *key_b],
            _ => Vec::new(),
        }
    }

    fn writes(&self, size: Size) -> Result<Vec<SectorWrite>, String> {
        match self {
            Self::Url {
                url,
                key_b,
                protect,
            } => url_writes(size, url, key_b, *protect),
            Self::Block { block, data } => {
                if *block == 0 {
                    return Err("Block 0 holds the UID and cannot be written".into());
                }
                if *block >= size.blocks() {
                    return Err(format!("The tag has blocks 1 to {}", size.blocks() - 1));
                }
                if is_trailer(*block) {
                    return Err(format!(
                        "Block {block} holds the keys: use “Keys and access rights”"
                    ));
                }
                Ok(vec![SectorWrite {
                    sector: sector_of(*block),
                    data: vec![(*block, *data)],
                    trailer: None,
                }])
            }
            Self::Keys {
                sector,
                key_a,
                key_b,
                preset,
            } => {
                if *sector >= size.sectors() {
                    return Err(format!("The tag has sectors 0 to {}", size.sectors() - 1));
                }
                Ok(vec![SectorWrite {
                    sector: *sector,
                    data: Vec::new(),
                    trailer: Some(trailer(key_a, preset.access(), 0x69, key_b)),
                }])
            }
            Self::Reset => Ok((0..size.sectors())
                .map(|sector| {
                    let r = blocks(sector);
                    SectorWrite {
                        sector,
                        data: (r.start.max(1)..r.end - 1).map(|b| (b, [0; 16])).collect(),
                        trailer: Some(trailer(&FACTORY_KEY, Access::FACTORY, 0x69, &FACTORY_KEY)),
                    }
                })
                .collect()),
        }
    }
}

fn url_writes(
    size: Size,
    url: &str,
    key_b: &Key,
    protect: bool,
) -> Result<Vec<SectorWrite>, String> {
    let url = ndef::check_url(url)?;
    if url.contains(['{', '}']) {
        return Err(
            "MIFARE Classic does not insert dynamic data: no placeholders, and braces must be encoded (%7B %7D)"
                .into(),
        );
    }
    let (record, _) = ndef::uri_record(url);
    let (mut data, _) = ndef::tlv(&record, size.ndef_bytes())?;
    // Sectors needed, and the total size of their data.
    let mut total = 0;
    let mut used = Vec::new();
    for s in size.data_sectors() {
        if total >= data.len() {
            break;
        }
        total += data_bytes(s);
        used.push(s);
    }
    data.resize(total, 0);

    let write_b = Preset::WriteB.access();
    let (access, user) = if protect {
        (write_b, 0x43)
    } else {
        (Access([0, 0, 0, 0b011]), 0x40)
    };
    let mut out = Vec::new();
    let mut rest = data.as_chunks::<16>().0;
    for &sector in &used {
        let (chunk, next) = rest.split_at(data_bytes(sector) / 16);
        rest = next;
        out.push(SectorWrite {
            sector,
            data: (blocks(sector).start..)
                .zip(chunk.iter().copied())
                .collect(),
            trailer: Some(trailer(&NDEF_KEY, access, user, key_b)),
        });
    }
    // The MAD goes last: it declares valid the sectors already written. The
    // second part is needed only beyond sector 15.
    let mad2 = used.last().is_some_and(|s| *s > MAD2);
    let mad = |sector: usize, first: usize, len: usize| {
        // Byte 1: no sector is marked as the card publisher's.
        let mut mad = vec![0; len];
        for s in used.iter().filter(|s| **s > sector) {
            if let Some(e) = mad.get_mut((s - sector) * 2..(s - sector) * 2 + 2) {
                e.copy_from_slice(&NDEF_AID);
            }
        }
        mad[0] = mad_crc(&mad[1..]);
        let version = if mad2 { 0xC2 } else { 0xC1 };
        SectorWrite {
            sector,
            data: (first..).zip(mad.as_chunks().0.iter().copied()).collect(),
            trailer: Some(trailer(&MAD_KEY, write_b, version, key_b)),
        }
    };
    if mad2 {
        out.push(mad(MAD2, 64, 48));
    }
    out.push(mad(0, 1, 32));
    Ok(out)
}

impl Session<'_> {
    /// Authentication: `false` if the tag rejects the key.
    fn mfc_auth(&mut self, uid: &[u8], block: usize, b: bool, key: &Key) -> Result<bool, String> {
        let mut tx = vec![0x60 | b as u8, block as u8];
        tx.extend(key);
        // With 7-byte UIDs the last four bytes are used.
        tx.extend(&uid[uid.len().saturating_sub(4)..]);
        if self.t.transceive(&tx, Framing::Managed).is_ok() {
            return Ok(true);
        }
        // After a rejection the tag stays silent until it is selected again.
        match self.t.select() {
            Ok(Some(t)) if t.uid == uid => {}
            _ => self.reselect(uid)?,
        }
        Ok(false)
    }

    fn mfc_read(&mut self, block: usize) -> Result<Block, String> {
        let rx = self.t.transceive(&[0x30, block as u8], Framing::Managed)?;
        rx.try_into()
            .map_err(|_| format!("reading block {block} was refused"))
    }

    fn mfc_write(&mut self, block: usize, data: &Block) -> Result<(), String> {
        let mut tx = vec![0xA0, block as u8];
        tx.extend(data);
        let rx = self
            .t
            .transceive(&tx, Framing::Managed)
            .map_err(|e| format!("Writing block {block} failed: {e}"))?;
        match rx.first() {
            Some(b) if b & 0xF != 0xA => Err(format!("Writing block {block} was refused")),
            _ => Ok(()),
        }
    }

    fn find_key(
        &mut self,
        uid: &[u8],
        block: usize,
        b: bool,
        keys: &mut [Key],
    ) -> Result<Option<Key>, String> {
        for i in 0..keys.len() {
            if self.mfc_auth(uid, block, b, &keys[i])? {
                // Neighbouring sectors often use the same key.
                keys[..=i].rotate_right(1);
                return Ok(Some(keys[0]));
            }
        }
        Ok(None)
    }

    /// Finds the keys of a sector and reads its access conditions.
    fn open_sector(
        &mut self,
        uid: &[u8],
        sector: usize,
        keys: &mut [Key],
    ) -> Result<(Sector, Option<Block>), String> {
        let range = blocks(sector);
        let last = range.end - 1;
        let mut out = Sector {
            key_a: None,
            key_b: None,
            access: None,
            blocks: vec![None; range.len()],
        };
        let mut raw = None;
        out.key_a = self.find_key(uid, last, false, keys)?;
        if out.key_a.is_some() {
            raw = self.mfc_read(last).ok();
            if raw.is_none() {
                self.reselect(uid)?;
            }
        }
        out.access = raw.and_then(|t| Access::decode(&t[6..9]));
        if let (Some(t), Some(true)) = (raw, out.access.map(Access::key_b_readable)) {
            out.key_b = Some(t[10..].try_into().unwrap());
            return Ok((out, raw));
        }
        out.key_b = self.find_key(uid, last, true, keys)?;
        if raw.is_none() && out.key_b.is_some() {
            raw = self.mfc_read(last).ok();
            if raw.is_none() {
                self.reselect(uid)?;
            }
            out.access = raw.and_then(|t| Access::decode(&t[6..9]));
        }
        Ok((out, raw))
    }

    fn candidates(keys: &[Key]) -> Vec<Key> {
        let mut all = keys.to_vec();
        all.extend(KNOWN_KEYS);
        let mut unique = Vec::new();
        for k in all {
            if !unique.contains(&k) {
                unique.push(k);
            }
        }
        unique
    }

    pub(crate) fn read_classic(
        &mut self,
        target: Target,
        size: Size,
        keys: &[Key],
    ) -> Result<TagInfo, String> {
        let uid = target.uid.clone();
        let mut candidates = Self::candidates(keys);
        let mut sectors = Vec::new();
        for s in 0..size.sectors() {
            (self.progress)(
                "Finding keys and reading sectors…",
                (s as f32 + 0.5) / size.sectors() as f32,
            );
            let (mut sector, raw) = self.open_sector(&uid, s, &mut candidates)?;
            if let Some(access) = sector.access {
                let range = blocks(s);
                let mut active = None;
                for block in range.start..range.end - 1 {
                    let Some(key) = sector.key_for(access.read(s, block)) else {
                        continue;
                    };
                    if active != Some(key) && !self.mfc_auth(&uid, block, key.0, &key.1)? {
                        active = None;
                        continue;
                    }
                    active = Some(key);
                    match self.mfc_read(block) {
                        Ok(b) => sector.blocks[block - range.start] = Some(b),
                        Err(_) => {
                            active = None;
                            self.reselect(&uid)?;
                        }
                    }
                }
            }
            // Key A can never be read: report it if it is known.
            if let Some(mut t) = raw {
                if let Some(a) = sector.key_a {
                    t[..6].copy_from_slice(&a);
                }
                if let Some(b) = sector.key_b {
                    t[10..].copy_from_slice(&b);
                }
                *sector.blocks.last_mut().unwrap() = Some(t);
            }
            sectors.push(sector);
        }
        let info = ClassicInfo { size, sectors };
        Ok(TagInfo {
            target,
            records: ndef::parse(&info.ndef_memory()),
            details: Details::Classic(info),
        })
    }

    pub(crate) fn program_classic(
        &mut self,
        target: Target,
        size: Size,
        op: &ClassicOp,
        keys: &[Key],
    ) -> Result<TagInfo, String> {
        let uid = target.uid.clone();
        let writes = op.writes(size)?;
        let mut candidates = Self::candidates(keys);

        // --- Checks: nothing is written up to here --------------------
        let mut current = Vec::new();
        for (i, w) in writes.iter().enumerate() {
            (self.progress)(
                "Preliminary checks…",
                0.05 + 0.3 * i as f32 / writes.len() as f32,
            );
            let s = w.sector;
            let (sector, _) = self.open_sector(&uid, s, &mut candidates)?;
            let Some(access) = sector.access else {
                return Err(format!(
                    "Sector {s}: no known key opens it. Enter its keys and try again"
                ));
            };
            let trailer_key = sector.key_for(access.write_trailer());
            if w.trailer.is_some() && trailer_key.is_none() {
                return Err(match access.write_trailer() {
                    NOBODY => format!("Sector {s}: keys and access rights are locked forever"),
                    a => format!("Sector {s}: its key {} is needed", a.label()),
                });
            }
            let writable = w
                .data
                .iter()
                .all(|(b, _)| sector.key_for(access.write(s, *b)).is_some());
            if !writable && w.trailer.is_none() {
                return Err(format!(
                    "Sector {s}: the block cannot be written with the known keys"
                ));
            }
            current.push((sector, access, writable));
        }

        // --- Writing --------------------------------------------------
        for (i, (w, (mut sector, mut access, writable))) in writes.iter().zip(current).enumerate() {
            (self.progress)(
                "Writing sectors…",
                0.4 + 0.3 * i as f32 / writes.len() as f32,
            );
            let s = w.sector;
            let last = blocks(s).end - 1;
            if !writable {
                // Data is read-only but the trailer can be changed: go through
                // the factory state.
                let open = trailer(&FACTORY_KEY, Access::FACTORY, 0x69, &FACTORY_KEY);
                self.write_trailer(&uid, last, &sector, access, &open)?;
                access = Access::FACTORY;
                sector.key_a = Some(FACTORY_KEY);
                sector.key_b = Some(FACTORY_KEY);
            }
            for (block, data) in &w.data {
                let (b, key) = sector
                    .key_for(access.write(s, *block))
                    .ok_or("Write key not available")?;
                if !self.mfc_auth(&uid, *block, b, &key)? {
                    return Err(format!("Sector {s}: key rejected while writing"));
                }
                self.mfc_write(*block, data)?;
                if self.mfc_read(*block)? != *data {
                    return Err(format!("Verification failed: block {block} does not match"));
                }
            }
            if let Some(t) = &w.trailer {
                self.write_trailer(&uid, last, &sector, access, t)?;
            }
        }

        let mut keys = keys.to_vec();
        keys.extend(op.new_keys());
        self.reselect(&uid)?;
        self.read_classic(target, size, &keys)
    }

    fn write_trailer(
        &mut self,
        uid: &[u8],
        block: usize,
        sector: &Sector,
        access: Access,
        new: &Block,
    ) -> Result<(), String> {
        // Inconsistent access bits would lock the sector forever.
        let wanted = Access::decode(&new[6..9]).ok_or("invalid access conditions")?;
        let (b, key) = sector
            .key_for(access.write_trailer())
            .ok_or("Trailer key not available")?;
        if !self.mfc_auth(uid, block, b, &key)? {
            return Err(format!("Block {block}: key rejected"));
        }
        self.mfc_write(block, new)?;
        let key_a = new[..6].try_into().unwrap();
        let failed = || {
            format!(
                "Verification of the new keys failed on block {block}: A {}, B {}",
                hex(&new[..6]),
                hex(&new[10..])
            )
        };
        if !self.mfc_auth(uid, block, false, &key_a)? {
            return Err(failed());
        }
        let read = self.mfc_read(block)?;
        if Access::decode(&read[6..9]) != Some(wanted) {
            return Err(failed());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::SimClassic;
    use crate::tag::{Creds, Job, run};

    fn creds(keys: &[Key]) -> Creds {
        Creds {
            keys: keys.to_vec(),
            ..Creds::default()
        }
    }

    fn program(t: &mut SimClassic, op: ClassicOp, keys: &[Key]) -> Result<TagInfo, String> {
        let job = Job::Classic(t.size, op);
        run(t, |s| s.program(&job, &creds(keys)))
    }

    fn classic(i: &TagInfo) -> &ClassicInfo {
        match &i.details {
            Details::Classic(c) => c,
            d => panic!("{d:?}"),
        }
    }

    fn url(u: &str, key_b: Key, protect: bool) -> ClassicOp {
        ClassicOp::Url {
            url: u.into(),
            key_b,
            protect,
        }
    }

    #[test]
    fn access_bits() {
        assert_eq!(Access::FACTORY.encode(), [0xFF, 0x07, 0x80]);
        assert_eq!(Preset::WriteB.access().encode(), [0x78, 0x77, 0x88]);
        assert_eq!(Access([0, 0, 0, 3]).encode(), [0x7F, 0x07, 0x88]);
        for n in 0..4096u16 {
            let a = Access(std::array::from_fn(|i| (n >> (3 * i)) as u8 & 7));
            assert_eq!(Access::decode(&a.encode()), Some(a));
        }
        assert_eq!(Access::decode(&[0, 0, 0]), None);
    }

    #[test]
    fn layout_and_mad() {
        assert_eq!(
            [Size::Mini, Size::K1, Size::K4].map(Size::blocks),
            [20, 64, 256]
        );
        for b in 0..256 {
            assert!(blocks(sector_of(b)).contains(&b));
        }
        assert!(is_trailer(127) && is_trailer(143) && !is_trailer(131));
        // MAD with all 15 NDEF sectors: known CRC 0x14, info byte 0x01.
        let mut mad = vec![0x01];
        mad.extend(NDEF_AID.repeat(15));
        assert_eq!(mad_crc(&mad), 0x14);
    }

    #[test]
    fn url_lifecycle() {
        for size in [Size::Mini, Size::K1, Size::K4] {
            let mut t = SimClassic::new(size);
            let blank = t.mem.clone();
            let i = run(&mut t, |s| s.read(&Creds::default())).unwrap();
            assert!(i.records.is_empty() && classic(&i).factory_keys());

            let long = format!("https://example.com/{}", "a".repeat(80));
            let i = program(&mut t, url(&long, FACTORY_KEY, false), &[]).unwrap();
            assert_eq!(ndef::first_url(&i.records), Some(long.as_str()));
            assert_eq!(classic(&i).ndef_sectors(), [1, 2, 3]);

            // Rewrite with a private key B, then protected.
            let b = [1, 2, 3, 4, 5, 6];
            let i = program(&mut t, url("https://b.it", b, true), &[]).unwrap();
            assert_eq!(ndef::first_url(&i.records), Some("https://b.it"));
            let before = t.mem.clone();
            assert!(program(&mut t, url("https://c.it", b, true), &[]).is_err());
            assert!(program(&mut t, ClassicOp::Reset, &[]).is_err());
            assert_eq!(t.mem, before);
            // Anyone can still read the URL.
            let i = run(&mut t, |s| s.read(&Creds::default())).unwrap();
            assert_eq!(ndef::first_url(&i.records), Some("https://b.it"));

            let i = program(&mut t, ClassicOp::Reset, &[b]).unwrap();
            assert!(classic(&i).factory_keys());
            assert_eq!(t.mem, blank);
        }
    }

    /// URLs of any length fit, up to the whole memory of a 4K tag.
    #[test]
    fn second_directory() {
        assert_eq!(
            [Size::Mini, Size::K1, Size::K4].map(Size::ndef_bytes),
            [192, 720, 3360]
        );
        let mut t = SimClassic::new(Size::K4);
        for (n, last) in [
            (700, 15),
            (701, 15),
            (720, 17),
            (1420, 31),
            (1500, 32),
            (3331, 39),
        ] {
            let long = format!("https://example.com/{}", "a".repeat(n - 12));
            let i = program(&mut t, url(&long, FACTORY_KEY, false), &[]).unwrap();
            assert_eq!(ndef::first_url(&i.records), Some(long.as_str()), "{n}");
            assert_eq!(classic(&i).ndef_sectors().last(), Some(&last), "{n}");
            assert!(!classic(&i).ndef_sectors().contains(&MAD2));
        }
        let long = format!("https://example.com/{}", "a".repeat(3360));
        assert!(url(&long, FACTORY_KEY, false).check(Size::K4).is_err());
        let i = program(&mut t, ClassicOp::Reset, &[]).unwrap();
        assert!(classic(&i).factory_keys());
    }

    #[test]
    fn blocks_and_keys() {
        let mut t = SimClassic::new(Size::K1);
        let data = [0x5A; 16];
        let i = program(&mut t, ClassicOp::Block { block: 20, data }, &[]).unwrap();
        assert_eq!(classic(&i).sectors[5].blocks[0], Some(data));
        for block in [0, 3, 63, 64] {
            assert!(program(&mut t, ClassicOp::Block { block, data }, &[]).is_err());
        }
        let (key_a, key_b) = ([1; 6], [2; 6]);
        let keys = |preset| ClassicOp::Keys {
            sector: 5,
            key_a,
            key_b,
            preset,
        };
        program(&mut t, keys(Preset::ReadOnly), &[]).unwrap();
        // Without the keys the sector is closed, the others stay readable.
        let i = run(&mut t, |s| s.read(&Creds::default())).unwrap();
        assert_eq!(classic(&i).open_sectors(), 15);
        let write = ClassicOp::Block {
            block: 20,
            data: [0; 16],
        };
        assert!(program(&mut t, write.clone(), &[key_a, key_b]).is_err());
        program(&mut t, keys(Preset::WriteB), &[key_a, key_b]).unwrap();
        assert!(program(&mut t, write.clone(), &[key_a]).is_err());
        program(&mut t, write, &[key_a, key_b]).unwrap();
        program(&mut t, keys(Preset::ReadOnly), &[key_b]).unwrap();
        let i = program(&mut t, ClassicOp::Reset, &[key_b]).unwrap();
        assert!(classic(&i).factory_keys());
    }

    #[test]
    fn interrupted_writes_are_recoverable() {
        let b = [7; 6];
        for n in 0..40 {
            let mut t = SimClassic::new(Size::K1);
            t.writes_left = Some(n);
            let long = format!("https://example.com/{}", "a".repeat(80));
            let done = program(&mut t, url(&long, b, true), &[]).is_ok();
            t.writes_left = None;
            program(&mut t, ClassicOp::Reset, &[b]).unwrap();
            if done {
                return;
            }
        }
        panic!("never completed");
    }
}
