//! P-384 host keys, user public keys and authorization policy
//! (`ecdsa-sha2-nistp384`, RFC 5656), on RustCrypto's `p384`.
//!
//! Keys are raw P-384 values: a 48-byte private key, and public keys as
//! 97-byte uncompressed points. Key file formats and storage are up to the
//! program embedding tinyssh.

use crate::kex::HOST_KEY_ALG;
use crate::sha384::sha384;
use crate::wire::{Buf, Count, Msg, Overflow, Put, Res};
use crate::{Error, rng};
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::elliptic_curve::sec1::ToSec1Point;
use std::fmt;

/// Length of a private key: a big-endian integer below the group order.
pub(crate) const SCALAR_LEN: usize = 48;
/// Length of a public key or key exchange value: an uncompressed SEC1 point
/// (0x04, then x and y, big-endian).
pub(crate) const POINT_LEN: usize = 97;
/// The curve's name in public key blobs (RFC 5656 §6.1).
const CURVE: &[u8] = b"nistp384";
/// Length of the SSH encoding of a public key.
const BLOB_LEN: usize = 4 + 19 + 4 + 8 + 4 + POINT_LEN;
/// Longest SSH encoding of a signature: r and s are `mpint`s of up to 49
/// bytes (with a zero byte when the top bit is set).
const SIG_BLOB_MAX: usize = 4 + 19 + 4 + 2 * (4 + 1 + SCALAR_LEN);
/// Attempts at drawing a private key below the group order from OS
/// randomness; each fails with a probability below 2^-189.
const KEY_ATTEMPTS: usize = 4;

/// The uncompressed encoding of `point`, which is not the identity.
pub(crate) fn point_bytes(point: &p384::AffinePoint) -> [u8; POINT_LEN] {
    <[u8; POINT_LEN]>::try_from(point.to_sec1_point(false).as_bytes()).unwrap_or([0; POINT_LEN])
}

/// An `ecdsa-sha2-nistp384` public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; POINT_LEN]);

impl PublicKey {
    /// A public key from its uncompressed SEC1 encoding (0x04, then x and y;
    /// the last 97 bytes of an OpenSSH key blob), or `None` if that is not a
    /// point on P-384.
    pub fn from_bytes(bytes: &[u8; POINT_LEN]) -> Option<Self> {
        VerifyingKey::from_sec1_bytes(bytes)
            .ok()
            .map(|_| Self(*bytes))
    }

    /// The uncompressed SEC1 encoding.
    pub const fn as_bytes(&self) -> &[u8; POINT_LEN] {
        &self.0
    }

    /// The SSH wire encoding: `string "ecdsa-sha2-nistp384" || string
    /// "nistp384" || string Q`. OpenSSH hashes these bytes for fingerprints
    /// and base64-encodes them in `.pub` and `authorized_keys` files.
    pub fn blob(&self) -> [u8; BLOB_LEN] {
        let mut out = [0; BLOB_LEN];
        let mut w = Buf::new(&mut out);
        // Cannot fail: the buffer is exactly the encoded size.
        let _ = w
            .put_string(HOST_KEY_ALG)
            .and_then(|()| w.put_string(CURVE))
            .and_then(|()| w.put_string(&self.0));
        out
    }

    /// Parses a binary SSH public key [blob](Self::blob), not base64 text.
    /// Returns `None` for other algorithms, invalid points or malformed
    /// encodings, including trailing bytes.
    pub fn from_blob(blob: &[u8]) -> Option<Self> {
        let mut m = Msg::new(blob);
        (m.string().ok()? == HOST_KEY_ALG).then_some(())?;
        (m.string().ok()? == CURVE).then_some(())?;
        let point = m.fixed_string::<POINT_LEN>().ok()?;
        m.end().ok()?;
        Self::from_bytes(&point)
    }

    /// Verifies an SSH signature blob over the concatenation of `parts`:
    /// ECDSA with SHA-384, with r and s minimally encoded and below the group
    /// order.
    pub(crate) fn verify(&self, parts: &[&[u8]], sig_blob: &[u8]) -> bool {
        let (Some(signature), Ok(key)) = (
            parse_signature(sig_blob),
            VerifyingKey::from_sec1_bytes(&self.0),
        ) else {
            return false;
        };
        key.verify_prehash(&sha384(parts), &signature).is_ok()
    }
}

/// Parses `string "ecdsa-sha2-nistp384" || string(mpint r || mpint s)`.
fn parse_signature(blob: &[u8]) -> Option<Signature> {
    let mut m = Msg::new(blob);
    (m.string().ok()? == HOST_KEY_ALG).then_some(())?;
    let mut rs = Msg::new(m.string().ok()?);
    m.end().ok()?;
    let r = rs.mpint::<SCALAR_LEN>().ok()?;
    let s = rs.mpint::<SCALAR_LEN>().ok()?;
    rs.end().ok()?;
    // Refuses zero, and values that are not below the group order.
    Signature::from_scalars(r, s).ok()
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

/// The server's `ecdsa-sha2-nistp384` host key.
pub struct HostKey {
    /// Wipes the private key when dropped.
    key: SigningKey,
    public: PublicKey,
}

impl HostKey {
    /// A host key from its 48-byte private key, a big-endian integer, or
    /// `None` unless that is between 1 and the group order minus 1.
    pub fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Option<Self> {
        let mut repr = p384::FieldBytes::from(*bytes);
        let key = SigningKey::from_bytes(&repr).ok();
        rng::wipe(repr.as_mut_slice());
        let key = key?;
        let public = PublicKey(point_bytes(key.verifying_key().as_affine()));
        Some(Self { key, public })
    }

    /// Generates a fresh host key from OS randomness.
    pub fn generate() -> Result<Self, Error> {
        for _ in 0..KEY_ATTEMPTS {
            let mut bytes = rng::array::<SCALAR_LEN>()?;
            let key = Self::from_bytes(&bytes);
            rng::wipe(&mut bytes);
            if let Some(key) = key {
                return Ok(key);
            }
        }
        Err(Error::Io(std::io::Error::other(
            "OS randomness gave no valid P-384 private key",
        )))
    }

    /// The 48-byte private key, for storing a generated key. Keep it secret.
    pub fn to_bytes(&self) -> [u8; SCALAR_LEN] {
        let mut repr = self.key.to_bytes();
        let bytes = <[u8; SCALAR_LEN]>::try_from(repr.as_slice()).unwrap_or([0; SCALAR_LEN]);
        rng::wipe(repr.as_mut_slice());
        bytes
    }

    /// The public half of the host key.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// Signs `data`, returning the SSH signature blob: ECDSA with SHA-384
    /// and deterministic nonces (RFC 6979).
    pub(crate) fn sign(&self, data: &[u8]) -> Result<SignatureBlob, Error> {
        const FAILED: Error = Error::Protocol("host key signature failed");
        let signature: Signature = self
            .key
            .sign_prehash(&sha384(&[data]))
            .map_err(|_| FAILED)?;
        let (r, s) = signature.split_bytes();
        SignatureBlob::new(&r, &s).ok_or(FAILED)
    }
}

impl fmt::Debug for HostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HostKey({:?})", self.public)
    }
}

/// An SSH signature blob: `string "ecdsa-sha2-nistp384" || string(mpint r
/// || mpint s)`.
pub(crate) struct SignatureBlob {
    bytes: [u8; SIG_BLOB_MAX],
    len: usize,
}

impl SignatureBlob {
    fn new(r: &[u8], s: &[u8]) -> Option<Self> {
        let mut rs = Count(0);
        rs.put_mpint(r).and_then(|()| rs.put_mpint(s)).ok()?;
        let mut bytes = [0; SIG_BLOB_MAX];
        let mut w = Buf::new(&mut bytes);
        let res: Res = (|| {
            w.put_string(HOST_KEY_ALG)?;
            w.put_u32(u32::try_from(rs.0).map_err(|_| Overflow)?)?;
            w.put_mpint(r)?;
            w.put_mpint(s)
        })();
        res.ok()?;
        let len = w.len();
        Some(Self { bytes, len })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Decides whether a user may log in with a public key.
///
/// Called for every `publickey` authentication attempt (also for the
/// signature-less queries clients send first), so it should be cheap.
pub trait Authorizer: Send + Sync {
    /// Returns `true` if `user` may authenticate with `key`.
    fn authorize(&self, user: &str, key: &PublicKey) -> bool;
}

impl<F: Fn(&str, &PublicKey) -> bool + Send + Sync> Authorizer for F {
    fn authorize(&self, user: &str, key: &PublicKey) -> bool {
        self(user, key)
    }
}

/// A list of keys allowed to log in as any user.
#[derive(Clone, Debug, Default)]
pub struct AuthorizedKeys {
    keys: Vec<PublicKey>,
}

impl AuthorizedKeys {
    /// Adds a key.
    pub fn push(&mut self, key: PublicKey) {
        self.keys.push(key);
    }

    /// The accepted keys.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

impl From<Vec<PublicKey>> for AuthorizedKeys {
    fn from(keys: Vec<PublicKey>) -> Self {
        Self { keys }
    }
}

impl Authorizer for AuthorizedKeys {
    fn authorize(&self, _user: &str, key: &PublicKey) -> bool {
        self.keys.contains(key)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p384::elliptic_curve::ff::PrimeField;

    pub(crate) fn hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        bytes.try_into().unwrap()
    }

    /// 0x04, x, y.
    pub(crate) fn point(x: &str, y: &str) -> [u8; POINT_LEN] {
        let mut out = [4; POINT_LEN];
        out[1..49].copy_from_slice(&hex::<48>(x));
        out[49..].copy_from_slice(&hex::<48>(y));
        out
    }

    /// The group order n, big-endian.
    const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                     581a0db248b0a77aecec196accc52973";

    /// `string(mpint r || mpint s)` of a signature blob, as (r, s) bytes.
    fn mpints(blob: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut m = Msg::new(blob);
        assert_eq!(m.string().unwrap(), HOST_KEY_ALG);
        let mut rs = Msg::new(m.string().unwrap());
        let (r, s) = (rs.string().unwrap(), rs.string().unwrap());
        (r.to_vec(), s.to_vec())
    }

    /// The contents of the minimal `mpint` for a big-endian value.
    fn mpint(value: &[u8]) -> Vec<u8> {
        let mut out = [0u8; 64];
        let mut w = Buf::new(&mut out);
        w.put_mpint(value).unwrap();
        let n = w.len();
        out[4..n].to_vec()
    }

    /// `mpint` contents (up to 49 bytes) as a 48-byte big-endian value.
    fn padded48(v: &[u8]) -> [u8; 48] {
        let digits = &v[v.len().saturating_sub(48)..];
        let mut out = [0u8; 48];
        out[48 - digits.len()..].copy_from_slice(digits);
        out
    }

    /// A signature blob with the given `mpint` contents for r and s.
    fn blob(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 512];
        let mut w = Buf::new(&mut out);
        let inner = 4 + r.len() + 4 + s.len();
        w.put_string(HOST_KEY_ALG).unwrap();
        w.put_u32(inner as u32).unwrap();
        w.put_string(r).unwrap();
        w.put_string(s).unwrap();
        let n = w.len();
        out.truncate(n);
        out
    }

    /// RFC 6979, section A.2.6: the P-384 key pair and the deterministic
    /// ECDSA signatures with SHA-384. Both r and s have their top bit set,
    /// so each `mpint` starts with a zero byte.
    #[test]
    fn rfc6979_vectors() {
        let key = HostKey::from_bytes(&hex(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
             96d5724e4c70a825f872c9ea60d2edf5",
        ))
        .unwrap();
        let public = point(
            "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
             def8f0ea9055866064a254515480bc13",
            "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
             288b231c3ae0d4fe7344fd2533264720",
        );
        assert_eq!(key.public_key().as_bytes(), &public);
        let signatures = [
            (
                "sample",
                "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
                 81a648152e44acf96e36dd1e80fabe46",
                "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
                 a329c145786e679e7b82c71a38628ac8",
            ),
            (
                "test",
                "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb\
                 0542a7f0812998da8f1dd3ca3cf023db",
                "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e0\
                 6a739f040649a667bf3b828246baa5a5",
            ),
        ];
        for (message, r, s) in signatures {
            let signature = key.sign(message.as_bytes()).unwrap();
            let r = [&[0][..], &hex::<48>(r)].concat();
            let s = [&[0][..], &hex::<48>(s)].concat();
            assert_eq!(signature.as_bytes(), blob(&r, &s));
            assert!(
                key.public_key()
                    .verify(&[message.as_bytes()], signature.as_bytes())
            );
        }
    }

    /// The OpenSSH encoding of a public key, and the checks on parsing one.
    #[test]
    fn public_key_blobs() {
        let key = HostKey::from_bytes(&[7; 48]).unwrap().public_key();
        let blob = key.blob();
        assert_eq!(
            &blob[..39],
            b"\0\0\0\x13ecdsa-sha2-nistp384\0\0\0\x08nistp384\0\0\0\x61"
        );
        assert_eq!(&blob[39..], key.as_bytes());
        assert_eq!(PublicKey::from_blob(&blob), Some(key));
        let mut bad = Vec::new();
        let mut other_curve = blob.to_vec();
        other_curve[27..35].copy_from_slice(b"nistp256");
        bad.push(other_curve);
        let mut other_type = blob.to_vec();
        other_type[4..23].copy_from_slice(b"ecdsa-sha2-nistp256");
        bad.push(other_type);
        bad.push(blob[..135].to_vec());
        bad.push([&blob[..], &[0]].concat());
        // A point that is not on the curve: y changed.
        let mut off_curve = blob.to_vec();
        off_curve[135] ^= 1;
        bad.push(off_curve);
        // The compressed form of the same point.
        let mut compressed = blob[..35].to_vec();
        compressed.extend_from_slice(&[0, 0, 0, 49, 2 | (key.as_bytes()[96] & 1)]);
        compressed.extend_from_slice(&key.as_bytes()[1..49]);
        bad.push(compressed);
        for blob in bad {
            assert_eq!(PublicKey::from_blob(&blob), None, "{blob:02x?}");
        }
        // Raw keys get the same checks: x = p is out of range.
        let p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
                 ffffffff0000000000000000ffffffff";
        let mut bad_x = *key.as_bytes();
        bad_x[1..49].copy_from_slice(&hex::<48>(p));
        assert!(PublicKey::from_bytes(&bad_x).is_none());
        let mut tag = *key.as_bytes();
        tag[0] = 6;
        assert!(PublicKey::from_bytes(&tag).is_none());
        assert!(PublicKey::from_bytes(&[0; POINT_LEN]).is_none());
    }

    /// Tampered signatures fail, and so do encodings of r and s that are not
    /// minimal or not in range. Either s of a signature is accepted
    /// (OpenSSH does not normalize it).
    #[test]
    fn rejects_bad_signatures() {
        let key = HostKey::from_bytes(&[3; 48]).unwrap();
        let public = key.public_key();
        let signature = key.sign(b"message").unwrap();
        let good = signature.as_bytes();
        assert!(public.verify(&[b"message"], good));
        assert!(public.verify(&[b"mes", b"", b"sage"], good));
        assert!(!public.verify(&[b"messagE"], good));
        let other = HostKey::from_bytes(&[4; 48]).unwrap().public_key();
        assert!(!other.verify(&[b"message"], good));
        for i in 0..good.len() {
            for bit in [0x01, 0x80] {
                let mut bad = good.to_vec();
                bad[i] ^= bit;
                assert!(!public.verify(&[b"message"], &bad), "byte {i} bit {bit:#x}");
            }
        }
        assert!(!public.verify(&[b"message"], &[good, &[0]].concat()));
        let (r, s) = mpints(good);
        assert!(public.verify(&[b"message"], &blob(&r, &s)));
        // n - s is the other valid s.
        let s_scalar = p384::Scalar::from_repr(padded48(&s).into()).unwrap();
        let other_s: [u8; 48] = (-s_scalar).to_repr().into();
        assert!(public.verify(&[b"message"], &blob(&r, &mpint(&other_s))));
        // A needless zero byte, a negative value, zero and n.
        let n = [&[0][..], &hex::<48>(N)].concat();
        let padded = |v: &[u8]| [&[0][..], v].concat();
        let negative = |v: &[u8]| {
            let digits = &v[v.iter().take_while(|&&b| b == 0).count()..];
            [&[0xff][..], digits].concat()
        };
        for (r, s) in [
            (padded(&r), s.clone()),
            (r.clone(), padded(&s)),
            (negative(&r), s.clone()),
            (Vec::new(), s.clone()),
            (r.clone(), Vec::new()),
            (n.clone(), s.clone()),
            (r.clone(), n.clone()),
        ] {
            assert!(!public.verify(&[b"message"], &blob(&r, &s)));
        }
        // Another curve's algorithm name.
        let mut renamed = good.to_vec();
        renamed[20..23].copy_from_slice(b"256");
        assert!(!public.verify(&[b"message"], &renamed));
    }

    /// Private keys must be between 1 and n - 1 and survive a round trip;
    /// generated keys sign.
    #[test]
    fn private_keys() {
        let n = hex::<48>(N);
        for bad in [[0; 48], n, [0xff; 48]] {
            assert!(HostKey::from_bytes(&bad).is_none());
        }
        let mut below = n;
        below[47] -= 1;
        assert_eq!(HostKey::from_bytes(&below).unwrap().to_bytes(), below);
        let mut one = [0; 48];
        one[47] = 1;
        // The generator (FIPS 186-4, D.1.2.4).
        let generator = point(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
             5502f25dbf55296c3a545e3872760ab7",
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
             0a60b1ce1d7e819d7a431d7c90ea0e5f",
        );
        assert_eq!(
            HostKey::from_bytes(&one).unwrap().public_key().as_bytes(),
            &generator
        );
        let key = HostKey::generate().unwrap();
        let copy = HostKey::from_bytes(&key.to_bytes()).unwrap();
        assert_eq!(copy.public_key(), key.public_key());
        let signature = copy.sign(b"data").unwrap();
        assert!(key.public_key().verify(&[b"data"], signature.as_bytes()));
        assert_eq!(
            format!("{key:?}"),
            format!("HostKey({:?})", key.public_key())
        );
    }

    /// r and s are as long as their values: 49 bytes with the top bit set,
    /// 48 without, and shorter with leading zero bytes, which are dropped.
    #[test]
    fn signature_lengths_follow_the_values() {
        let key = HostKey::from_bytes(&[5; 48]).unwrap();
        let mut seen = [false; 3];
        for i in 0..4000u32 {
            let message = i.to_be_bytes();
            let signature = key.sign(&message).unwrap();
            let (r, s) = mpints(signature.as_bytes());
            for v in [&r, &s] {
                // Non-negative and minimal: a zero byte only before a set top bit.
                assert!(
                    v[0] & 0x80 == 0 && (v[0] != 0 || v[1] & 0x80 != 0),
                    "{v:02x?}"
                );
                seen[49usize.saturating_sub(v.len()).min(2)] = true;
            }
            assert!(key.public_key().verify(&[&message], signature.as_bytes()));
            if seen == [true; 3] {
                return;
            }
        }
        panic!("no short r or s in 4000 signatures: {seen:?}");
    }
}
