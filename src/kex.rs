//! `ecdh-sha2-nistp384` key exchange (RFC 5656), algorithm negotiation and
//! key derivation (RFC 4253 §7).

use crate::Error;
use crate::cipher::Aead;
use crate::keys::{POINT_LEN, SCALAR_LEN, point_bytes};
use crate::rng;
use crate::sha384::Sha384;
use crate::wire::{Count, Hash, Msg, Overflow, Put, Res, first_name, has_name, msg};
use p384::elliptic_curve::point::AffineCoordinates;
use p384::elliptic_curve::zeroize::Zeroize;
use p384::{NonZeroScalar, ProjectivePoint};

pub(crate) const KEX: &[u8] = b"ecdh-sha2-nistp384";
pub(crate) const HOST_KEY_ALG: &[u8] = b"ecdsa-sha2-nistp384";
pub(crate) const CIPHER: &[u8] = b"aes128-gcm@openssh.com";
const COMPRESSION: &[u8] = b"none";
// OpenSSH strict KEX (Terrapin mitigation) markers; only valid in the first
// KEXINIT of a connection.
const STRICT_SERVER: &[u8] = b"kex-strict-s-v00@openssh.com";
const STRICT_CLIENT: &[u8] = b"kex-strict-c-v00@openssh.com";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Role {
    Server,
    #[cfg_attr(not(test), allow(dead_code))]
    Client,
}

/// Writes a KEXINIT payload that advertises exactly one suite.
pub(crate) fn write_kexinit(w: &mut impl Put, cookie: &[u8; 16], role: Role, initial: bool) -> Res {
    w.put_u8(msg::KEXINIT)?;
    w.put_raw(cookie)?;
    let marker = match role {
        Role::Server => STRICT_SERVER,
        Role::Client => STRICT_CLIENT,
    };
    match initial {
        true => {
            let len = KEX.len().saturating_add(1).saturating_add(marker.len());
            w.put_u32(u32::try_from(len).unwrap_or_default())?;
            w.put_raw(KEX)?;
            w.put_raw(b",")?;
            w.put_raw(marker)?;
        }
        false => w.put_string(KEX)?,
    }
    w.put_string(HOST_KEY_ALG)?;
    w.put_string(CIPHER)?;
    w.put_string(CIPHER)?;
    // An AEAD cipher carries its own MAC; OpenSSH, PuTTY and Go all skip MAC
    // negotiation for it, so no MAC is advertised.
    w.put_string(b"")?;
    w.put_string(b"")?;
    w.put_string(COMPRESSION)?;
    w.put_string(COMPRESSION)?;
    w.put_string(b"")?;
    w.put_string(b"")?;
    w.put_bool(false)?;
    w.put_u32(0)
}

/// Writes `string(KEXINIT payload)` without materializing the payload.
pub(crate) fn put_kexinit_string(
    w: &mut impl Put,
    cookie: &[u8; 16],
    role: Role,
    initial: bool,
) -> Res {
    let mut len = Count(0);
    write_kexinit(&mut len, cookie, role, initial)?;
    w.put_u32(u32::try_from(len.0).map_err(|_| Overflow)?)?;
    write_kexinit(w, cookie, role, initial)
}

/// What the peer's KEXINIT implies beyond the (fixed) algorithms.
pub(crate) struct PeerKexInit {
    /// Both sides support strict KEX (only set for the initial exchange).
    pub(crate) strict: bool,
    /// The peer sent a guessed KEX packet that must be ignored.
    pub(crate) wrong_guess: bool,
}

/// Checks that the peer's KEXINIT accepts our single suite.
pub(crate) fn negotiate(payload: &[u8], role: Role, initial: bool) -> Result<PeerKexInit, Error> {
    let mut m = Msg::new(payload);
    m.u8()?;
    m.bytes::<16>()?;
    let kex = m.string()?;
    let host_key = m.string()?;
    let cipher_cs = m.string()?;
    let cipher_sc = m.string()?;
    let _mac_cs = m.string()?;
    let _mac_sc = m.string()?;
    let comp_cs = m.string()?;
    let comp_sc = m.string()?;
    let _lang_cs = m.string()?;
    let _lang_sc = m.string()?;
    let follows = m.bool()?;
    m.u32()?;
    if !has_name(kex, KEX) {
        return Err(Error::Protocol(
            "no common key exchange (need ecdh-sha2-nistp384)",
        ));
    }
    if !has_name(host_key, HOST_KEY_ALG) {
        return Err(Error::Protocol(
            "no common host key algorithm (need ecdsa-sha2-nistp384)",
        ));
    }
    if !has_name(cipher_cs, CIPHER) || !has_name(cipher_sc, CIPHER) {
        return Err(Error::Protocol(
            "no common cipher (need aes128-gcm@openssh.com)",
        ));
    }
    if !has_name(comp_cs, COMPRESSION) || !has_name(comp_sc, COMPRESSION) {
        return Err(Error::Protocol("no common compression (need none)"));
    }
    let marker = match role {
        Role::Server => STRICT_CLIENT,
        Role::Client => STRICT_SERVER,
    };
    Ok(PeerKexInit {
        strict: initial && has_name(kex, marker),
        // RFC 4253 §7: a guess is right only if both preferred algorithms match.
        wrong_guess: follows && (first_name(kex) != KEX || first_name(host_key) != HOST_KEY_ALG),
    })
}

/// Length of the exchange hash H and so of the session identifier (SHA-384).
pub(crate) const HASH_LEN: usize = 48;
/// Attempts at drawing an ephemeral key below the group order from OS
/// randomness; each fails with a probability below 2^-189.
const KEY_ATTEMPTS: usize = 4;

/// Completes the exchange hash H with `Q_C`, `Q_S` and `K`.
pub(crate) fn finish_hash(
    mut h: Sha384,
    q_c: &[u8; POINT_LEN],
    q_s: &[u8; POINT_LEN],
    k: &Secret,
) -> Result<[u8; HASH_LEN], Error> {
    let res: Res = (|| {
        let mut w = Hash(&mut h);
        w.put_string(q_c)?;
        w.put_string(q_s)?;
        w.put_mpint(&k.0)
    })();
    res.map_err(|_| Error::Protocol("exchange hash"))?;
    Ok(h.finalize())
}

/// An ephemeral P-384 private key, wiped on drop.
pub(crate) struct Ephemeral(NonZeroScalar);

impl Ephemeral {
    /// The server's side of the exchange: a fresh key's public value, and the
    /// shared secret with the client's public value `peer`.
    pub(crate) fn exchange(peer: &[u8; POINT_LEN]) -> Result<([u8; POINT_LEN], Secret), Error> {
        let key = Self::random()?;
        let shared = key.agree(peer)?;
        Ok((key.public(), shared))
    }

    /// Generates a key and returns it with its public value (the client's
    /// side, which sends its public value first).
    #[cfg(test)]
    pub(crate) fn generate() -> Result<(Self, [u8; POINT_LEN]), Error> {
        let key = Self::random()?;
        let public = key.public();
        Ok((key, public))
    }

    /// The shared secret K: the x-coordinate of this key times `peer`, which
    /// must be a point on the curve (RFC 5656 §4). With a cofactor of 1, any
    /// such point has the group's prime order, so the product is never the
    /// point at infinity.
    pub(crate) fn agree(&self, peer: &[u8; POINT_LEN]) -> Result<Secret, Error> {
        let peer = p384::PublicKey::from_sec1_bytes(peer)
            .map_err(|_| Error::Protocol("invalid ecdh-sha2-nistp384 public key"))?;
        // `ProjectivePoint::mul` runs in constant time.
        let mut shared = ProjectivePoint::mul(&peer.to_projective(), &self.0).to_affine();
        let mut x = shared.x();
        let secret = <[u8; SCALAR_LEN]>::try_from(x.as_slice()).unwrap_or([0; SCALAR_LEN]);
        rng::wipe(x.as_mut_slice());
        shared.zeroize();
        Ok(Secret(secret))
    }

    /// A fresh key from OS randomness.
    fn random() -> Result<Self, Error> {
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

    /// The key with the big-endian value `bytes`, if that is between 1 and
    /// the group order minus 1.
    fn from_bytes(bytes: &[u8; SCALAR_LEN]) -> Option<Self> {
        let mut repr = p384::FieldBytes::from(*bytes);
        let key = NonZeroScalar::from_repr(repr).into_option().map(Self);
        rng::wipe(repr.as_mut_slice());
        key
    }

    /// The public value: the generator times this key, uncompressed.
    fn public(&self) -> [u8; POINT_LEN] {
        point_bytes(p384::PublicKey::from_secret_scalar(&self.0).as_affine())
    }
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The shared secret `K`, wiped on drop.
pub(crate) struct Secret(pub(crate) [u8; SCALAR_LEN]);

impl Drop for Secret {
    fn drop(&mut self) {
        rng::wipe(&mut self.0);
    }
}

/// `HASH(K || H || letter || session_id)` (RFC 4253 §7.2).
fn derive(
    k: &Secret,
    h: &[u8; HASH_LEN],
    letter: u8,
    session_id: &[u8; HASH_LEN],
) -> Result<[u8; HASH_LEN], Error> {
    let mut d = Sha384::new();
    Hash(&mut d)
        .put_mpint(&k.0)
        .map_err(|_| Error::Protocol("key derivation"))?;
    d.update(h);
    d.update(&[letter]);
    d.update(session_id);
    Ok(d.finalize())
}

/// Derives the (client-to-server, server-to-client) packet protection.
pub(crate) fn derive_keys(
    k: &Secret,
    h: &[u8; HASH_LEN],
    session_id: &[u8; HASH_LEN],
) -> Result<(Aead, Aead), Error> {
    let mut iv_cs = derive(k, h, b'A', session_id)?;
    let mut iv_sc = derive(k, h, b'B', session_id)?;
    let mut key_cs = derive(k, h, b'C', session_id)?;
    let mut key_sc = derive(k, h, b'D', session_id)?;
    let keys = match (
        key_cs.first_chunk::<16>(),
        iv_cs.first_chunk::<12>(),
        key_sc.first_chunk::<16>(),
        iv_sc.first_chunk::<12>(),
    ) {
        (Some(kc), Some(ic), Some(ks), Some(is)) => Ok((Aead::new(kc, *ic), Aead::new(ks, *is))),
        _ => Err(Error::Protocol("key derivation")),
    };
    for secret in [&mut iv_cs, &mut iv_sc, &mut key_cs, &mut key_sc] {
        rng::wipe(secret);
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::{hex, point};

    /// RFC 5903, section 8.2: ECDH on P-384, from both sides.
    #[test]
    fn rfc5903_vector() {
        let i = Ephemeral::from_bytes(&hex(
            "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655\
             e35b538041e649ee3faef896783ab194",
        ))
        .unwrap();
        let r = Ephemeral::from_bytes(&hex(
            "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942\
             e0308312916b8ed2960e4bd55a7448fc",
        ))
        .unwrap();
        let gi = point(
            "667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6\
             de3ac808acb4bdb4c88732aee95f41aa",
            "9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38e\
             eb9fcff3c2c947dae69b4c634573a81c",
        );
        let gr = point(
            "e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d\
             0d1ac43a0336def96fda41d0774a3571",
            "dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1ff\
             f83fa40142209dff5eaad96db9e6386c",
        );
        assert_eq!(i.public(), gi);
        assert_eq!(r.public(), gr);
        let girx: [u8; 48] = hex(
            "11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4\
             d603135569b9e9d09cf5d4a270f59746",
        );
        assert_eq!(i.agree(&gr).unwrap().0, girx);
        assert_eq!(r.agree(&gi).unwrap().0, girx);
    }

    /// Both sides of a random exchange agree; public values that are not
    /// uncompressed points on the curve are refused, and so are keys that are
    /// not below the group order.
    #[test]
    fn exchange_checks_the_peer() {
        let (client, q_c) = Ephemeral::generate().unwrap();
        let (q_s, k) = Ephemeral::exchange(&q_c).unwrap();
        assert_eq!(client.agree(&q_s).unwrap().0, k.0);
        let mut off_curve = q_c;
        off_curve[96] ^= 1;
        let mut compressed_tag = q_c;
        compressed_tag[0] = 2 | (q_c[96] & 1);
        let mut x_too_large = q_c;
        x_too_large[1..49].fill(0xff);
        for bad in [off_curve, compressed_tag, x_too_large, [0; POINT_LEN]] {
            assert!(matches!(
                Ephemeral::exchange(&bad),
                Err(Error::Protocol("invalid ecdh-sha2-nistp384 public key"))
            ));
        }
        assert!(Ephemeral::from_bytes(&[0; 48]).is_none());
        assert!(Ephemeral::from_bytes(&[0xff; 48]).is_none());
    }

    /// Median microseconds per call over 15 rounds of 50 calls.
    fn time_us(mut op: impl FnMut()) -> f64 {
        for _ in 0..20 {
            op();
        }
        let mut rounds: Vec<f64> = (0..15)
            .map(|_| {
                let start = std::time::Instant::now();
                for _ in 0..50 {
                    op();
                }
                start.elapsed().as_secs_f64() * 1e6 / 50.0
            })
            .collect();
        rounds.sort_by(f64::total_cmp);
        rounds[rounds.len() / 2]
    }

    /// The server's share of a login: the key exchange, the host key's
    /// signature and checking the user's signature (decoding the key first,
    /// as authentication does).
    /// `taskset -c 2 cargo test --release --lib -- --ignored --nocapture bench_p384`
    #[test]
    #[ignore = "benchmark"]
    fn bench_p384() {
        use crate::keys::{HostKey, PublicKey};
        use std::hint::black_box;
        let (_, q_c) = Ephemeral::generate().unwrap();
        let key = HostKey::from_bytes(&[3; 48]).unwrap();
        let h = [0x5a; HASH_LEN];
        let signature = key.sign(&h).unwrap();
        let blob = key.public_key().blob();
        let rows = [
            (
                "key exchange",
                time_us(|| _ = black_box(Ephemeral::exchange(black_box(&q_c)).unwrap())),
            ),
            (
                "sign",
                time_us(|| _ = black_box(key.sign(black_box(&h)).unwrap())),
            ),
            (
                "verify",
                time_us(|| {
                    let key = PublicKey::from_blob(black_box(&blob)).unwrap();
                    assert!(key.verify(&[&h], signature.as_bytes()));
                }),
            ),
        ];
        for (name, us) in rows {
            println!("p384 {name:<12} {us:>7.1} us");
        }
        let total: f64 = rows.iter().map(|(_, us)| us).sum();
        println!("p384 {:<12} {total:>7.1} us", "login");
    }
}
