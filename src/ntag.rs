//! Memory map and configuration registers of NTAG213/215/216
//! (NXP NTAG213/215/216 datasheet, ch. 8).

use std::ops::RangeInclusive;

pub const USER_FIRST: u8 = 0x04;
pub const PAGE_STATIC_LOCK: u8 = 0x02;
pub const PAGE_CC: u8 = 0x03;
/// AUTH0 value that turns protection off.
pub const AUTH0_OFF: u8 = 0xFF;

/// The three chips share registers and commands: they differ in the amount of
/// memory and, as a result, in the position of the configuration pages.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Model {
    Ntag213,
    #[default]
    Ntag215,
    Ntag216,
}

impl Model {
    pub const ALL: [Self; 3] = [Self::Ntag213, Self::Ntag215, Self::Ntag216];

    pub fn label(self) -> &'static str {
        match self {
            Self::Ntag213 => "NTAG213",
            Self::Ntag215 => "NTAG215",
            Self::Ntag216 => "NTAG216",
        }
    }

    /// "Size" byte in the response to GET_VERSION.
    fn size_code(self) -> u8 {
        match self {
            Self::Ntag213 => 0x0F,
            Self::Ntag215 => 0x11,
            Self::Ntag216 => 0x13,
        }
    }

    pub fn from_version(v: &[u8]) -> Option<Self> {
        // Type and size: the rest varies with the revision.
        Self::ALL
            .into_iter()
            .find(|m| v.len() == 8 && v[2] == 0x04 && v[6] == m.size_code())
    }

    /// Response to GET_VERSION.
    pub fn version(self) -> [u8; 8] {
        [0x00, 0x04, 0x04, 0x02, 0x01, 0x00, self.size_code(), 0x03]
    }

    pub fn pages(self) -> usize {
        match self {
            Self::Ntag213 => 45,
            Self::Ntag215 => 135,
            Self::Ntag216 => 231,
        }
    }

    pub fn user_last(self) -> u8 {
        self.dyn_lock() - 1
    }
    pub fn user(self) -> RangeInclusive<u8> {
        USER_FIRST..=self.user_last()
    }
    pub fn user_pages(self) -> usize {
        self.user().count()
    }
    pub fn user_bytes(self) -> usize {
        self.user_pages() * 4
    }
    pub fn dyn_lock(self) -> u8 {
        self.cfg0() - 1
    }
    pub fn cfg0(self) -> u8 {
        (self.pages() - 4) as u8
    }
    pub fn cfg1(self) -> u8 {
        self.cfg0() + 1
    }
    pub fn pwd(self) -> u8 {
        self.cfg0() + 2
    }
    pub fn pack(self) -> u8 {
        self.cfg0() + 3
    }

    /// Capability Container: NDEF, version 1.0, read/write.
    pub fn cc(self) -> Page {
        let size = match self {
            Self::Ntag213 => 0x12,
            Self::Ntag215 => 0x3E,
            Self::Ntag216 => 0x6D,
        };
        [0xE1, 0x10, size, 0x00]
    }

    /// NDEF area declared in the Capability Container.
    pub fn ndef_bytes(self) -> usize {
        self.cc()[2] as usize * 8
    }

    /// Pages controlled by each dynamic lock bit.
    fn pages_per_lock(self) -> u8 {
        match self {
            Self::Ntag213 => 2,
            _ => 16,
        }
    }

    /// Dynamic locks with all the memory, and the locks themselves, locked.
    pub fn all_locked(self) -> Page {
        match self {
            Self::Ntag213 => [0xFF, 0x0F, 0x3F, 0x00],
            Self::Ntag215 => [0xFF, 0x00, 0x0F, 0x00],
            Self::Ntag216 => [0xFF, 0x3F, 0x7F, 0x00],
        }
    }

    /// Tells whether the lock bytes make the page read-only.
    pub fn page_locked(self, page: u8, static_lock: Page, dyn_lock: Page) -> bool {
        match page {
            3..=7 => static_lock[2] >> page & 1 == 1,
            8..=15 => static_lock[3] >> (page - 8) & 1 == 1,
            _ if page >= 16 && page <= self.user_last() => {
                let bits = u16::from_le_bytes([dyn_lock[0], dyn_lock[1]]);
                bits >> ((page - 16) / self.pages_per_lock()) & 1 == 1
            }
            _ => false,
        }
    }
}

pub type Page = [u8; 4];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mirror {
    #[default]
    None,
    Uid,
    Counter,
    UidCounter,
}

impl Mirror {
    /// Number of ASCII characters overwritten by the chip.
    pub fn len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Uid => 14,
            Self::Counter => 6,
            Self::UidCounter => 21,
        }
    }

    pub fn has_counter(self) -> bool {
        matches!(self, Self::Counter | Self::UidCounter)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::None => "Off",
            Self::Uid => "UID",
            Self::Counter => "Counter",
            Self::UidCounter => "UID + counter",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    pub mirror: Mirror,
    pub mirror_page: u8,
    pub mirror_byte: u8,
    pub strong_modulation: bool,
    /// First page protected by the password.
    pub auth0: u8,
    /// The password is needed for reading too, not only for writing.
    pub protect_read: bool,
    /// Permanently locks CFG0 and CFG1.
    pub config_lock: bool,
    pub counter: bool,
    pub counter_protected: bool,
    /// Wrong attempts allowed (0 = unlimited).
    pub auth_limit: u8,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mirror: Mirror::None,
            mirror_page: 0,
            mirror_byte: 0,
            strong_modulation: true,
            auth0: AUTH0_OFF,
            protect_read: false,
            config_lock: false,
            counter: false,
            counter_protected: false,
            auth_limit: 0,
        }
    }
}

impl Config {
    pub fn decode(cfg0: Page, cfg1: Page) -> Self {
        let bit = |v: u8, n: u8| v >> n & 1 == 1;
        Self {
            mirror: match cfg0[0] >> 6 {
                0 => Mirror::None,
                1 => Mirror::Uid,
                2 => Mirror::Counter,
                _ => Mirror::UidCounter,
            },
            mirror_byte: cfg0[0] >> 4 & 3,
            strong_modulation: bit(cfg0[0], 2),
            mirror_page: cfg0[2],
            auth0: cfg0[3],
            protect_read: bit(cfg1[0], 7),
            config_lock: bit(cfg1[0], 6),
            counter: bit(cfg1[0], 4),
            counter_protected: bit(cfg1[0], 3),
            auth_limit: cfg1[0] & 7,
        }
    }

    /// Encodes while preserving the reserved bits read from the tag.
    pub fn encode(&self, old0: Page, old1: Page) -> (Page, Page) {
        let mode = match self.mirror {
            Mirror::None => 0,
            Mirror::Uid => 1,
            Mirror::Counter => 2,
            Mirror::UidCounter => 3,
        };
        let mirror = mode << 6
            | (self.mirror_byte & 3) << 4
            | old0[0] & 0b1011
            | (self.strong_modulation as u8) << 2;
        let access = (self.protect_read as u8) << 7
            | (self.config_lock as u8) << 6
            | old1[0] & 0b10_0000
            | (self.counter as u8) << 4
            | (self.counter_protected as u8) << 3
            | self.auth_limit & 7;
        (
            [mirror, old0[1], self.mirror_page, self.auth0],
            [access, old1[1], old1[2], old1[3]],
        )
    }

    pub fn protected(&self, model: Model) -> bool {
        (self.auth0 as usize) < model.pages()
    }

    /// Memory bytes (from page 0) overwritten by the mirror on read.
    pub fn mirror_range(&self) -> std::ops::Range<usize> {
        if self.mirror == Mirror::None || self.mirror_page < USER_FIRST {
            return 0..0;
        }
        let start = self.mirror_page as usize * 4 + self.mirror_byte as usize;
        start..start + self.mirror.len()
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

pub fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s: String = s.chars().filter(|c| !matches!(c, ' ' | ':')).collect();
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_factory() {
        let (f0, f1) = ([4, 0, 0, 0xFF], [0, 5, 0, 0]);
        assert_eq!(Config::decode(f0, f1), Config::default());
        assert_eq!(Config::default().encode(f0, f1), (f0, f1));
        let c = Config {
            mirror: Mirror::UidCounter,
            mirror_page: 0x0A,
            mirror_byte: 3,
            strong_modulation: false,
            auth0: 4,
            protect_read: true,
            config_lock: true,
            counter: true,
            counter_protected: true,
            auth_limit: 5,
        };
        let (a, b) = c.encode(f0, f1);
        assert_eq!((a, b), ([0xF0, 0, 0x0A, 4], [0xDD, 5, 0, 0]));
        assert_eq!(Config::decode(a, b), c);
    }

    #[test]
    fn layout_matches_datasheet() {
        let map = |m: Model| {
            [
                m.user_last(),
                m.dyn_lock(),
                m.cfg0(),
                m.cfg1(),
                m.pwd(),
                m.pack(),
            ]
        };
        assert_eq!(map(Model::Ntag213), [0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C]);
        assert_eq!(map(Model::Ntag215), [0x81, 0x82, 0x83, 0x84, 0x85, 0x86]);
        assert_eq!(map(Model::Ntag216), [0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6]);
        assert_eq!(Model::ALL.map(Model::user_bytes), [144, 504, 888]);
        assert_eq!(Model::ALL.map(Model::ndef_bytes), [144, 496, 872]);
        for m in Model::ALL {
            assert_eq!(Model::from_version(&m.version()), Some(m));
        }
    }

    #[test]
    fn locks() {
        let m = Model::Ntag215;
        let dynamic = [0x80, 0, 0, 0];
        assert!(m.page_locked(0x80, [0; 4], dynamic));
        assert!(!m.page_locked(0x7F, [0; 4], dynamic));
        assert!(m.page_locked(4, [0, 0, 0x10, 0], [0; 4]));
        assert!(m.page_locked(15, [0, 0, 0, 0x80], [0; 4]));
        assert!(Model::Ntag213.page_locked(0x27, [0; 4], [0, 0x08, 0, 0]));
        assert!(!Model::Ntag213.page_locked(0x25, [0; 4], [0, 0x08, 0, 0]));
        assert!(Model::Ntag216.page_locked(0xE1, [0; 4], [0, 0x20, 0, 0]));
        for m in Model::ALL {
            assert!(
                m.user()
                    .all(|p| m.page_locked(p, [0, 0, 0xFF, 0xFF], m.all_locked()))
            );
        }
    }
}
