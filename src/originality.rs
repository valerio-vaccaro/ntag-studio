//! Verification of the NXP originality signature: ECDSA where the message is
//! the UID used directly as the hash. NTAG21x uses the secp128r1 curve,
//! NTAG424 DNA uses secp224r1.

use num_bigint::BigInt;

/// NXP public key for the NTAG21x family (AN11350).
const NXP_KEY: &str = "494E1A386D3D3CFE3DC10E5DE68A499B1C202DB5B132393E89ED19FE5BE8BC61";

/// NXP public key for NTAG424 DNA (AN12196).
const NXP_KEY_DNA: &str = "8A9B380AF2EE1B98DC417FECC263F8449C7625CECE82D9B916C992DA209D68422B81EC20B65A66B5102A61596AF3379200599316A00A1410";

type Point = Option<(BigInt, BigInt)>;

struct Curve {
    p: BigInt,
    a: BigInt,
    n: BigInt,
    g: Point,
}

fn int(hex: &str) -> BigInt {
    BigInt::parse_bytes(hex.as_bytes(), 16).expect("hexadecimal constant")
}

fn modulo(v: BigInt, m: &BigInt) -> BigInt {
    ((v % m) + m) % m
}

/// Inverse modulo a prime (Fermat's little theorem).
fn inverse(v: &BigInt, m: &BigInt) -> BigInt {
    modulo(v.clone(), m).modpow(&(m - 2), m)
}

impl Curve {
    fn secp128r1() -> Self {
        let p = int("FFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF");
        Self {
            a: &p - 3,
            n: int("FFFFFFFE0000000075A30D1B9038A115"),
            g: Some((
                int("161FF7528B899B2D0C28607CA52C5B86"),
                int("CF5AC8395BAFEB13C02DA292DDED7A83"),
            )),
            p,
        }
    }

    fn secp224r1() -> Self {
        let p = int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF000000000000000000000001");
        Self {
            a: &p - 3,
            n: int("FFFFFFFFFFFFFFFFFFFFFFFFFFFF16A2E0B8F03E13DD29455C5C2A3D"),
            g: Some((
                int("B70E0CBD6BB4BF7F321390B94A03C1D356C21122343280D6115C1D21"),
                int("BD376388B5F723FB4C22DFE6CD4375A05A07476444D5819985007E34"),
            )),
            p,
        }
    }

    fn add(&self, a: &Point, b: &Point) -> Point {
        let ((x1, y1), (x2, y2)) = match (a, b) {
            (None, q) | (q, None) => return q.clone(),
            (Some(a), Some(b)) => (a, b),
        };
        let zero = BigInt::from(0);
        let slope = if x1 == x2 {
            if modulo(y1 + y2, &self.p) == zero {
                return None;
            }
            (x1 * x1 * 3 + &self.a) * inverse(&(y1 * 2), &self.p)
        } else {
            (y2 - y1) * inverse(&(x2 - x1), &self.p)
        };
        let x = modulo(&slope * &slope - x1 - x2, &self.p);
        let y = modulo(slope * (x1 - &x) - y1, &self.p);
        Some((x, y))
    }

    fn mul(&self, k: &BigInt, p: &Point) -> Point {
        let mut acc = None;
        for i in (0..k.bits()).rev() {
            acc = self.add(&acc, &acc);
            if k.bit(i) {
                acc = self.add(&acc, p);
            }
        }
        acc
    }
}

/// Coordinates of a point written one after the other.
fn point(key: &str) -> (BigInt, BigInt) {
    let (x, y) = key.split_at(key.len() / 2);
    (int(x), int(y))
}

fn verify_with(c: &Curve, key: &str, uid: &[u8], sig: &[u8]) -> bool {
    let be = |b: &[u8]| BigInt::from_bytes_be(num_bigint::Sign::Plus, b);
    let (r, s) = sig.split_at(sig.len() / 2);
    let (r, s) = (be(r), be(s));
    let one = BigInt::from(1);
    if r < one || s < one || r >= c.n || s >= c.n {
        return false;
    }
    let q = Some(point(key));
    let w = inverse(&s, &c.n);
    let u1 = modulo(be(uid) * &w, &c.n);
    let u2 = modulo(&r * &w, &c.n);
    match c.add(&c.mul(&u1, &c.g), &c.mul(&u2, &q)) {
        Some((x, _)) => modulo(x, &c.n) == r,
        None => false,
    }
}

/// 32-byte signature of NTAG21x.
pub fn verify(uid: &[u8], sig: &[u8]) -> bool {
    sig.len() == 32 && verify_with(&Curve::secp128r1(), NXP_KEY, uid, sig)
}

/// 56-byte signature of NTAG424 DNA.
pub fn verify_dna(uid: &[u8], sig: &[u8]) -> bool {
    sig.len() == 56 && verify_with(&Curve::secp224r1(), NXP_KEY_DNA, uid, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_and_key_are_consistent() {
        for (c, b, key) in [
            (
                Curve::secp128r1(),
                "E87579C11079F43DD824993C2CEE5ED3",
                NXP_KEY,
            ),
            (
                Curve::secp224r1(),
                "B4050A850C04B3ABF54132565044B0B7D7BFD8BA270B39432355FFB4",
                NXP_KEY_DNA,
            ),
        ] {
            assert_eq!(c.mul(&c.n, &c.g), None);
            let (x, y) = point(key);
            assert_eq!(
                modulo(&y * &y, &c.p),
                modulo(&x * &x * &x + &c.a * &x + int(b), &c.p)
            );
        }
    }

    /// Vector generated with OpenSSL.
    #[test]
    fn openssl_vector() {
        let key = "935623490A8949D0864FE51645C72EAFB7458F744F0D9D02B84A1FC2264C1851";
        let sig = crate::ntag::parse_hex::<32>(
            "93BEE0F25EB91C46BB8658797F3C0607BA60ECE61DB76E57F64E76BD9FA05463",
        )
        .unwrap();
        let uid = [0x04, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6];
        let c = Curve::secp128r1();
        assert!(verify_with(&c, key, &uid, &sig));
        assert!(!verify_with(&c, key, &[0; 7], &sig));
        assert!(!verify(&uid, &sig));
    }
}
