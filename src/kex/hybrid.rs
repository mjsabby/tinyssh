//! `mlkem768x25519-sha256` (draft-ietf-sshm-mlkem-hybrid-kex): the
//! post-quantum ML-KEM-768 (FIPS 203) together with X25519 (RFC 7748).
//!
//! The client sends an ML-KEM encapsulation key and an X25519 public key;
//! the server answers with a ciphertext for the former and its own X25519
//! public key. The shared secret K is the SHA-256 hash of both results, so
//! it is as strong as the stronger of the two.
//!
//! ML-KEM comes from `libcrux-ml-kem`, which is formally verified (OpenSSH
//! uses the same code, translated to C), and X25519 from `curve25519-dalek`
//! with its fiat-crypto field arithmetic. Neither allocates.

use super::Secret;
use crate::sha256::sha256;
use crate::wire::{Buf, Put};
use crate::{Error, rng};
use curve25519_dalek::montgomery::MontgomeryPoint;
use libcrux_ml_kem::mlkem768::{self, MlKem768PublicKey};

/// Length of an ML-KEM-768 encapsulation key.
const ENCAPSULATION_KEY: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
const CIPHERTEXT: usize = 1088;
/// Length of an X25519 private key, public key or shared secret.
const X25519: usize = 32;
/// Length of the client's value `C_INIT`: its ML-KEM encapsulation key, then
/// its X25519 public key.
pub(crate) const INIT_LEN: usize = ENCAPSULATION_KEY + X25519;
/// Length of the server's value `S_REPLY`: the ML-KEM ciphertext, then the
/// server's X25519 public key.
pub(crate) const REPLY_LEN: usize = CIPHERTEXT + X25519;

pub(super) const INVALID: Error = Error::Protocol("invalid mlkem768x25519-sha256 public key");

/// The server's side of the exchange: `S_REPLY` and the shared secret K for
/// the client's `C_INIT`, made with fresh randomness from the OS.
pub(crate) fn respond(c_init: &[u8; INIT_LEN]) -> Result<([u8; REPLY_LEN], Secret), Error> {
    let (key, x_c) = c_init
        .split_first_chunk::<ENCAPSULATION_KEY>()
        .ok_or(INVALID)?;
    let x_c = <&[u8; X25519]>::try_from(x_c).map_err(|_| INVALID)?;
    // FIPS 203 §7.2: the key must be the encoding of coefficients below the
    // modulus.
    let key = MlKem768PublicKey::from(key);
    if !mlkem768::validate_public_key(&key) {
        return Err(INVALID);
    }
    let mut ephemeral = Ephemeral {
        scalar: [0; X25519],
        seed: [0; 32],
        k_cl: [0; X25519],
    };
    rng::fill(&mut ephemeral.scalar)?;
    rng::fill(&mut ephemeral.seed)?;
    let x_s = x25519_base(&ephemeral.scalar);
    if !x25519(&ephemeral.scalar, x_c, &mut ephemeral.k_cl) {
        return Err(INVALID);
    }
    // `encapsulate` wipes its copy of the seed and what it computes from it.
    // Its shared secret is wiped where it was returned to.
    let mut encapsulated = mlkem768::encapsulate(&key, ephemeral.seed);
    let k = combine(&encapsulated.1, &ephemeral.k_cl);
    rng::wipe(&mut encapsulated.1);
    let mut s_reply = [0; REPLY_LEN];
    let mut w = Buf::new(&mut s_reply);
    // Cannot fail: the buffer is exactly as long as both parts.
    let _ = w
        .put_raw(encapsulated.0.as_slice())
        .and_then(|()| w.put_raw(&x_s));
    Ok((s_reply, k))
}

/// The server's secrets of one exchange. They are made in place, because a
/// value that is moved leaves a copy behind, and wiped when dropped.
struct Ephemeral {
    /// The X25519 private key.
    scalar: [u8; X25519],
    /// The randomness of the ML-KEM encapsulation.
    seed: [u8; 32],
    /// The X25519 shared secret.
    k_cl: [u8; X25519],
}

impl Drop for Ephemeral {
    fn drop(&mut self) {
        rng::wipe(&mut self.scalar);
        rng::wipe(&mut self.seed);
        rng::wipe(&mut self.k_cl);
    }
}

/// K = SHA-256(K_PQ || K_CL): the ML-KEM shared secret, then X25519's, both
/// as they are.
fn combine(k_pq: &[u8; 32], k_cl: &[u8; X25519]) -> Secret {
    Secret::String(sha256(&[k_pq, k_cl]))
}

/// The X25519 public key of the private key `scalar` (RFC 7748 §6.1).
fn x25519_base(scalar: &[u8; X25519]) -> [u8; X25519] {
    MontgomeryPoint::mul_base_clamped(*scalar).to_bytes()
}

/// Writes X25519(`scalar`, `point`) to `shared`, in constant time. Returns
/// whether it is not all zero. It is all zero exactly when `point` is one of
/// the few of small order, and the key exchange must be aborted then
/// (RFC 8731 §3).
fn x25519(scalar: &[u8; X25519], point: &[u8; X25519], shared: &mut [u8; X25519]) -> bool {
    let mut product = MontgomeryPoint(*point).mul_clamped(*scalar);
    *shared = product.0;
    rng::wipe(&mut product.0);
    // Only whether the result is zero is revealed, not where it is nonzero.
    let any = shared.iter().fold(0, |acc, &b| acc | b);
    core::hint::black_box(any) != 0
}

/// The client's side of an exchange (for the in-memory test client): its
/// ML-KEM key pair, whose private key wipes itself when dropped, and its
/// X25519 private key.
#[cfg(test)]
pub(crate) struct Client {
    pair: mlkem768::MlKem768KeyPair,
    scalar: [u8; X25519],
}

#[cfg(test)]
impl Client {
    /// Generates the client's keys; returns them with `C_INIT`.
    pub(crate) fn generate() -> Result<(Self, [u8; INIT_LEN]), Error> {
        Ok(Self::from_seeds(rng::array()?, rng::array()?))
    }

    fn from_seeds(mlkem: [u8; 64], scalar: [u8; X25519]) -> (Self, [u8; INIT_LEN]) {
        let pair = mlkem768::generate_key_pair(mlkem);
        let mut c_init = [0; INIT_LEN];
        c_init[..ENCAPSULATION_KEY].copy_from_slice(pair.pk());
        c_init[ENCAPSULATION_KEY..].copy_from_slice(&x25519_base(&scalar));
        (Self { pair, scalar }, c_init)
    }

    /// The shared secret K, from the server's `S_REPLY`.
    pub(crate) fn agree(&self, s_reply: &[u8; REPLY_LEN]) -> Result<Secret, Error> {
        let (ciphertext, x_s) = s_reply.split_first_chunk::<CIPHERTEXT>().unwrap();
        let k_cl = shared_secret(&self.scalar, x_s.try_into().unwrap()).ok_or(INVALID)?;
        let k_pq = mlkem768::decapsulate(self.pair.private_key(), &ciphertext.into());
        Ok(combine(&k_pq, &k_cl))
    }
}

/// X25519(`scalar`, `point`), or `None` if it is all zero.
#[cfg(test)]
fn shared_secret(scalar: &[u8; X25519], point: &[u8; X25519]) -> Option<[u8; X25519]> {
    let mut shared = [0; X25519];
    x25519(scalar, point, &mut shared).then_some(shared)
}

#[cfg(test)]
impl Drop for Client {
    fn drop(&mut self) {
        rng::wipe(&mut self.scalar);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::tests::hex;
    use sha2::Digest;

    /// ML-KEM-768 against another implementation of FIPS 203, in the way of
    /// C2SP's CCTV: 10 000 rounds of key generation, encapsulation and
    /// decapsulation of a random (so invalid) ciphertext, with all inputs
    /// read from SHAKE-128 of the empty string, and the encapsulation key,
    /// the ciphertext and both shared secrets of each round hashed with
    /// SHAKE-128. The hash is the one in the tests of Go's `crypto/mlkem`
    /// (CCTV's own are for the draft of the standard).
    #[test]
    fn mlkem768_accumulated_vectors() {
        const ROUND: usize = 64 + 32 + CIPHERTEXT;
        let mut inputs = vec![0u8; 10_000 * ROUND];
        libcrux_sha3::shake128_ema(&mut inputs, &[]);
        let mut outputs = Vec::new();
        // https://github.com/rust-lang/rust/issues/165050 (as_chunks)
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for round in inputs.chunks_exact(ROUND) {
            let (seed, rest) = round.split_first_chunk::<64>().unwrap();
            let (message, random_ciphertext) = rest.split_first_chunk::<32>().unwrap();
            let pair = mlkem768::generate_key_pair(*seed);
            assert!(mlkem768::validate_public_key(pair.public_key()));
            let (ciphertext, k) = mlkem768::encapsulate(pair.public_key(), *message);
            assert_eq!(mlkem768::decapsulate(pair.private_key(), &ciphertext), k);
            let random_ciphertext = <&[u8; CIPHERTEXT]>::try_from(random_ciphertext).unwrap();
            let rejected = mlkem768::decapsulate(pair.private_key(), &random_ciphertext.into());
            outputs.extend_from_slice(pair.pk());
            outputs.extend_from_slice(ciphertext.as_slice());
            outputs.extend_from_slice(&k);
            outputs.extend_from_slice(&rejected);
        }
        assert_eq!(
            libcrux_sha3::shake128::<32>(&outputs),
            hex("8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc")
        );
    }

    /// RFC 7748, section 6.1 (Diffie-Hellman) and section 5.2 (the second
    /// vector's point has bit 255 set, which must be ignored).
    #[test]
    fn rfc7748_vectors() {
        let alice: [u8; 32] =
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob: [u8; 32] = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice_public: [u8; 32] =
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_public: [u8; 32] =
            hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assert_eq!(x25519_base(&alice), alice_public);
        assert_eq!(x25519_base(&bob), bob_public);
        let shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(shared_secret(&alice, &bob_public), Some(shared));
        assert_eq!(shared_secret(&bob, &alice_public), Some(shared));
        let vectors = [
            (
                "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
            ),
            (
                "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
                "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
                "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
            ),
        ];
        for (k, u, out) in vectors {
            assert_eq!(shared_secret(&hex(k), &hex(u)), Some(hex(out)));
        }
    }

    /// The X25519 public keys of small order, for which the shared secret
    /// is all zero whatever the private key: 0, 1, the two of order 8,
    /// p - 1, and the same points written as p, p + 1 and with bit 255 set.
    fn small_order_points() -> Vec<[u8; 32]> {
        let mut points: Vec<[u8; 32]> = [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ]
        .map(hex)
        .to_vec();
        for i in 0..points.len() {
            let mut high = points[i];
            high[31] |= 0x80;
            points.push(high);
        }
        points
    }

    #[test]
    fn x25519_refuses_points_of_small_order() {
        for point in small_order_points() {
            for scalar in [[0u8; 32], [0xff; 32], [0x42; 32]] {
                assert_eq!(shared_secret(&scalar, &point), None, "{point:02x?}");
            }
        }
        // The base point and its neighbours have large order.
        for u in [2u8, 9, 10] {
            let mut point = [0u8; 32];
            point[0] = u;
            assert!(shared_secret(&[0x42; 32], &point).is_some());
        }
    }

    /// Both sides agree on K, which is the SHA-256 hash (here from the `sha2`
    /// crate) of the ML-KEM shared secret followed by X25519's. The server's
    /// values are fresh each time.
    #[test]
    fn both_sides_agree() {
        let (client, c_init) = Client::from_seeds([0x11; 64], [0x22; 32]);
        let (s_reply, k) = respond(&c_init).unwrap();
        assert!(matches!(k, Secret::String(_)));
        assert_eq!(client.agree(&s_reply).unwrap().bytes(), k.bytes());
        let (ciphertext, x_s) = s_reply.split_first_chunk::<CIPHERTEXT>().unwrap();
        let k_pq = mlkem768::decapsulate(client.pair.private_key(), &ciphertext.into());
        let k_cl = shared_secret(&[0x22; 32], x_s.try_into().unwrap()).unwrap();
        let expected: [u8; 32] = sha2::Sha256::new()
            .chain_update(k_pq)
            .chain_update(k_cl)
            .finalize()
            .into();
        assert_eq!(k.bytes(), expected);
        let (again, k_again) = respond(&c_init).unwrap();
        assert_ne!(again, s_reply);
        assert_ne!(k_again.bytes(), k.bytes());
        // With random keys too.
        let (client, c_init) = Client::generate().unwrap();
        let (s_reply, k) = respond(&c_init).unwrap();
        assert_eq!(client.agree(&s_reply).unwrap().bytes(), k.bytes());
    }

    /// Encapsulation keys with a coefficient that is not below the modulus
    /// (3329) fail the check of FIPS 203, and X25519 public keys of small
    /// order are refused, on both sides.
    #[test]
    fn exchange_checks_the_peer() {
        let (client, c_init) = Client::generate().unwrap();
        let (s_reply, _) = respond(&c_init).unwrap();
        let refused = |c_init: &[u8; INIT_LEN]| {
            matches!(
                respond(c_init),
                Err(Error::Protocol("invalid mlkem768x25519-sha256 public key"))
            )
        };
        // Coefficients are 12 bits each, little-endian: the first one is
        // byte 0 and the low half of byte 1, the last one of the last
        // polynomial the high half of byte 1150 and byte 1151.
        let mut first = c_init;
        first[0] = 0x01;
        first[1] = (first[1] & 0xf0) | 0x0d; // 0xd01 = 3329
        assert!(refused(&first));
        let mut last = c_init;
        last[1150] |= 0xf0;
        last[1151] = 0xff; // 0xfff = 4095
        assert!(refused(&last));
        assert!(refused(&[0xff; INIT_LEN]));
        // The largest valid coefficient, 3328, is accepted, and so is any
        // seed for the matrix (the 32 bytes after the coefficients).
        let mut largest = c_init;
        largest[0] = 0x00;
        largest[1] = (largest[1] & 0xf0) | 0x0d; // 0xd00 = 3328
        largest[1152..1184].fill(0xff);
        assert!(respond(&largest).is_ok());
        for point in small_order_points() {
            let mut low_order = c_init;
            low_order[ENCAPSULATION_KEY..].copy_from_slice(&point);
            assert!(refused(&low_order), "{point:02x?}");
            let mut low_order = s_reply;
            low_order[CIPHERTEXT..].copy_from_slice(&point);
            assert!(client.agree(&low_order).is_err(), "{point:02x?}");
        }
        // A changed ciphertext gives another secret (implicit rejection).
        let (s_reply, k) = respond(&c_init).unwrap();
        let mut tampered = s_reply;
        tampered[0] ^= 1;
        assert_ne!(client.agree(&tampered).unwrap().bytes(), k.bytes());
    }
}
