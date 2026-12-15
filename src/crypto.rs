//! AES-128 as used by NTAG424 DNA (AN12196): CBC, CMAC and CRC32. The same
//! operations with a chained IV, also with DES, for MIFARE DESFire.

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use cmac::{Cmac, KeyInit, Mac};
use des::TdesEde2;

pub type Key = [u8; 16];

fn xor(a: &mut [u8; 16], b: &[u8; 16]) {
    a.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

/// `data` must be a multiple of 16 bytes.
pub fn encrypt(key: &Key, iv: Key, data: &[u8]) -> Vec<u8> {
    let (blocks, rest) = data.as_chunks::<16>();
    assert!(rest.is_empty());
    let aes = Aes128::new(key.into());
    let mut last = iv;
    let mut out = Vec::with_capacity(data.len());
    for block in blocks {
        xor(&mut last, block);
        let mut b = last.into();
        aes.encrypt_block(&mut b);
        last = b.into();
        out.extend(last);
    }
    out
}

/// An incomplete tail, if any, is ignored.
pub fn decrypt(key: &Key, iv: Key, data: &[u8]) -> Vec<u8> {
    let aes = Aes128::new(key.into());
    let mut last = iv;
    let mut out = Vec::with_capacity(data.len());
    for block in data.as_chunks::<16>().0 {
        let mut b = (*block).into();
        aes.decrypt_block(&mut b);
        let mut plain: [u8; 16] = b.into();
        xor(&mut plain, &last);
        last = *block;
        out.extend(plain);
    }
    out
}

pub fn cmac(key: &Key, data: &[u8]) -> Key {
    let mut m = <Cmac<Aes128> as KeyInit>::new(key.into());
    m.update(data);
    m.finalize().into_bytes().into()
}

/// CMAC truncated to 8 bytes: those at odd positions.
pub fn cmac_short(key: &Key, data: &[u8]) -> [u8; 8] {
    let full = cmac(key, data);
    std::array::from_fn(|i| full[i * 2 + 1])
}

/// ISO/IEC 9797-1 padding, method 2.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let mut v = data.to_vec();
    v.push(0x80);
    v.resize(v.len().next_multiple_of(16), 0);
    v
}

/// CRC32 without the final inversion, as required by ChangeKey.
pub fn crc32(data: &[u8]) -> [u8; 4] {
    let mut crc = u32::MAX;
    for b in data {
        crc ^= *b as u32;
        for _ in 0..8 {
            crc = crc >> 1 ^ if crc & 1 == 1 { 0xEDB8_8320 } else { 0 };
        }
    }
    crc.to_le_bytes()
}

/// Block cipher of a DESFire key. Two-key Triple DES with equal halves is
/// plain DES.
#[derive(Clone)]
pub enum Cipher {
    Des(Box<TdesEde2>),
    Aes(Box<Aes128>),
}

impl Cipher {
    pub fn new(aes: bool, key: &Key) -> Self {
        if aes {
            Self::Aes(Box::new(Aes128::new(key.into())))
        } else {
            Self::Des(Box::new(TdesEde2::new(key.into())))
        }
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Des(_) => 8,
            Self::Aes(_) => 16,
        }
    }

    fn block(&self, b: &mut [u8], encrypt: bool) {
        match self {
            Self::Des(c) => {
                let b = b.try_into().expect("8-byte block");
                if encrypt {
                    c.encrypt_block(b)
                } else {
                    c.decrypt_block(b)
                }
            }
            Self::Aes(c) => {
                let b = b.try_into().expect("16-byte block");
                if encrypt {
                    c.encrypt_block(b)
                } else {
                    c.decrypt_block(b)
                }
            }
        }
    }

    /// CBC; `iv` becomes the last encrypted block. `data` must be a multiple
    /// of the block size.
    pub fn encrypt(&self, iv: &mut [u8], data: &[u8]) -> Vec<u8> {
        assert!(data.len().is_multiple_of(self.size()));
        let mut out = Vec::with_capacity(data.len());
        for block in data.chunks(self.size()) {
            iv.iter_mut().zip(block).for_each(|(a, b)| *a ^= b);
            self.block(iv, true);
            out.extend_from_slice(iv);
        }
        out
    }

    /// CBC; an incomplete tail, if any, is ignored.
    pub fn decrypt(&self, iv: &mut [u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for block in data.chunks_exact(self.size()) {
            let mut plain = block.to_vec();
            self.block(&mut plain, false);
            plain.iter_mut().zip(iv.iter()).for_each(|(a, b)| *a ^= b);
            iv.copy_from_slice(block);
            out.extend(plain);
        }
        out
    }

    /// CMAC starting from `iv`, which becomes the result.
    pub fn cmac(&self, iv: &mut [u8], data: &[u8]) {
        let n = self.size();
        let double = |v: &[u8]| -> Vec<u8> {
            let mut out: Vec<u8> = (0..n)
                .map(|i| v[i] << 1 | v.get(i + 1).map_or(0, |b| b >> 7))
                .collect();
            if v[0] & 0x80 != 0 {
                out[n - 1] ^= if n == 16 { 0x87 } else { 0x1B };
            }
            out
        };
        let mut subkey = vec![0; n];
        self.block(&mut subkey, true);
        subkey = double(&subkey);
        let mut data = data.to_vec();
        if data.is_empty() || !data.len().is_multiple_of(n) {
            data.push(0x80);
            data.resize(data.len().next_multiple_of(n), 0);
            subkey = double(&subkey);
        }
        let last = data.len() - n;
        data[last..]
            .iter_mut()
            .zip(&subkey)
            .for_each(|(a, b)| *a ^= b);
        self.encrypt(iv, &data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ntag::parse_hex;

    #[test]
    fn vectors() {
        // RFC 4493, examples 1 and 2.
        let k = parse_hex("2B7E151628AED2A6ABF7158809CF4F3C").unwrap();
        let m: Key = parse_hex("6BC1BEE22E409F96E93D7E117393172A").unwrap();
        assert_eq!(
            Some(cmac(&k, &[])),
            parse_hex("BB1D6929E95937287FA37D129B756746")
        );
        assert_eq!(
            Some(cmac(&k, &m)),
            parse_hex("070A16B46B4D4144F79BDD9DD04A287C")
        );
        // Check value of the standard CRC-32, without the final inversion.
        assert_eq!(!u32::from_le_bytes(crc32(b"123456789")), 0xCBF4_3926);
        let data = [7; 48];
        assert_eq!(decrypt(&k, m, &encrypt(&k, m, &data)), data);
    }

    /// NIST SP 800-38B, two-key Triple DES; AES against the `cmac` crate.
    #[test]
    fn chained_cmac() {
        let key = parse_hex("4CF15134A2850DD58A3D10BA80570D38").unwrap();
        let des = Cipher::new(false, &key);
        for (data, mac) in [
            ("", "BD2EBF9A3BA00361"),
            ("6BC1BEE22E409F96", "4FF2AB813C53CE83"),
        ] {
            let data: Vec<u8> = data
                .as_bytes()
                .chunks(2)
                .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
                .collect();
            let mut iv = vec![0; 8];
            des.cmac(&mut iv, &data);
            assert_eq!(crate::ntag::hex(&iv), mac);
        }
        let aes = Cipher::new(true, &key);
        for n in [0, 5, 16, 40] {
            let data = vec![0xA5; n];
            let mut iv = vec![0; 16];
            aes.cmac(&mut iv, &data);
            assert_eq!(iv, cmac(&key, &data));
        }
        let (mut a, mut b) = (vec![7; 16], vec![7; 16]);
        let secret = aes.encrypt(&mut a, &[3; 48]);
        assert_eq!(aes.decrypt(&mut b, &secret), [3; 48]);
        assert_eq!(a, b);
    }
}
