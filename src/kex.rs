//! Key exchange (RFC 4253 §7): algorithm negotiation, the two key exchange
//! methods and key derivation.
//!
//! * `mlkem768x25519-sha256` ([`hybrid`]) is post-quantum and preferred.
//! * `ecdh-sha2-nistp384` ([`ecdh`]) is the classical alternative.
//!
//! The method used is the first on the client's list that the server
//! supports, so a client that knows both decides between them.

mod ecdh;
mod hybrid;

use crate::Error;
use crate::cipher::Aead;
use crate::keys::SCALAR_LEN;
use crate::rng;
use crate::sha256::Sha256;
use crate::sha384::Sha384;
use crate::wire::{Count, Msg, Overflow, Put, Res, first_name, has_name, msg};

/// The key exchange methods (see [`Method`]), preferred first.
pub(crate) const KEX_ALGS: &[u8] = b"mlkem768x25519-sha256,ecdh-sha2-nistp384";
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

/// A key exchange method.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Method {
    /// `mlkem768x25519-sha256`: ML-KEM-768 with X25519, and SHA-256.
    MlKem768X25519,
    /// `ecdh-sha2-nistp384`, with SHA-384.
    EcdhNistp384,
}

impl Method {
    /// The method called `name`.
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"mlkem768x25519-sha256" => Some(Self::MlKem768X25519),
            b"ecdh-sha2-nistp384" => Some(Self::EcdhNistp384),
            _ => None,
        }
    }

    /// The method to use: the first on the client's list that is also on
    /// the server's (RFC 4253 §7.1).
    pub(crate) fn choose(client: &[u8], server: &[u8]) -> Option<Self> {
        client
            .split(|&b| b == b',')
            .filter(|name| has_name(server, name))
            .find_map(Self::from_name)
    }

    /// The server's side of the exchange: its value for the reply (`S_REPLY`
    /// or `Q_S`) and the shared secret K, from the client's value (`C_INIT`
    /// or `Q_C`), which must have the method's length and hold valid public
    /// keys.
    pub(crate) fn respond(self, client: &[u8]) -> Result<(Value, Secret), Error> {
        match self {
            Self::MlKem768X25519 => {
                let c_init = client.try_into().map_err(|_| hybrid::INVALID)?;
                let (s_reply, k) = hybrid::respond(c_init)?;
                Ok((Value::new(&s_reply), k))
            }
            Self::EcdhNistp384 => {
                let q_c = client.try_into().map_err(|_| ecdh::INVALID)?;
                let (q_s, k) = ecdh::Ephemeral::exchange(q_c)?;
                Ok((Value::new(&q_s), k))
            }
        }
    }

    /// Starts the client's side of the exchange: its keys and the value it
    /// sends.
    #[cfg(test)]
    pub(crate) fn start(self) -> Result<(ClientExchange, Value), Error> {
        Ok(match self {
            Self::MlKem768X25519 => {
                let (client, c_init) = hybrid::Client::generate()?;
                (ClientExchange::MlKem768X25519(client), Value::new(&c_init))
            }
            Self::EcdhNistp384 => {
                let (key, q_c) = ecdh::Ephemeral::generate()?;
                (ClientExchange::EcdhNistp384(key), Value::new(&q_c))
            }
        })
    }
}

/// The client's keys while an exchange is in progress (the in-memory test
/// client).
// Boxing the ML-KEM key would allocate on every rekey.
#[allow(clippy::large_enum_variant)]
#[cfg(test)]
pub(crate) enum ClientExchange {
    MlKem768X25519(hybrid::Client),
    EcdhNistp384(ecdh::Ephemeral),
}

#[cfg(test)]
impl ClientExchange {
    /// The shared secret K, from the server's value.
    pub(crate) fn finish(&self, server: &[u8]) -> Result<Secret, Error> {
        const LENGTH: Error = Error::Protocol("server value of the wrong length");
        match self {
            Self::MlKem768X25519(client) => client.agree(server.try_into().map_err(|_| LENGTH)?),
            Self::EcdhNistp384(key) => key.agree(server.try_into().map_err(|_| LENGTH)?),
        }
    }
}

/// Longest key exchange value: `C_INIT` of `mlkem768x25519-sha256`.
const VALUE_MAX: usize = hybrid::INIT_LEN;

/// What one side contributes to the exchange, as it is sent: `C_INIT` or
/// `Q_C` from the client, `S_REPLY` or `Q_S` from the server.
pub(crate) struct Value {
    bytes: [u8; VALUE_MAX],
    len: usize,
}

impl Value {
    /// `value`, which is no longer than `VALUE_MAX`.
    fn new(value: &[u8]) -> Self {
        let mut bytes = [0; VALUE_MAX];
        let len = value.len().min(VALUE_MAX);
        for (dst, src) in bytes.iter_mut().zip(value) {
            *dst = *src;
        }
        Self { bytes, len }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// Writes a KEXINIT payload: both key exchange methods, and one algorithm
/// of every other kind.
pub(crate) fn write_kexinit(w: &mut impl Put, cookie: &[u8; 16], role: Role, initial: bool) -> Res {
    w.put_u8(msg::KEXINIT)?;
    w.put_raw(cookie)?;
    let marker = match role {
        Role::Server => STRICT_SERVER,
        Role::Client => STRICT_CLIENT,
    };
    match initial {
        true => {
            let len = KEX_ALGS
                .len()
                .saturating_add(1)
                .saturating_add(marker.len());
            w.put_u32(u32::try_from(len).unwrap_or_default())?;
            w.put_raw(KEX_ALGS)?;
            w.put_raw(b",")?;
            w.put_raw(marker)?;
        }
        false => w.put_string(KEX_ALGS)?,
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

/// What the peer's KEXINIT implies, together with ours.
pub(crate) struct PeerKexInit {
    /// The key exchange method to use.
    pub(crate) method: Method,
    /// Both sides support strict KEX (only set for the initial exchange).
    pub(crate) strict: bool,
    /// The peer sent a guessed KEX packet that must be ignored.
    pub(crate) wrong_guess: bool,
}

/// Checks that the peer's KEXINIT accepts our algorithms, and picks the key
/// exchange method.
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
    let (client, server, marker) = match role {
        Role::Server => (kex, KEX_ALGS, STRICT_CLIENT),
        Role::Client => (KEX_ALGS, kex, STRICT_SERVER),
    };
    let method = Method::choose(client, server).ok_or(Error::Protocol(
        "no common key exchange (need mlkem768x25519-sha256 or ecdh-sha2-nistp384)",
    ))?;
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
    Ok(PeerKexInit {
        method,
        strict: initial && has_name(kex, marker),
        // RFC 4253 §7: a guess is right only if both sides prefer the same
        // key exchange method and the same host key algorithm, whatever the
        // method that ends up being used.
        wrong_guess: follows
            && (first_name(kex) != first_name(KEX_ALGS) || first_name(host_key) != HOST_KEY_ALG),
    })
}

/// Length of the longest hash, SHA-384's.
const DIGEST_MAX: usize = 48;

/// A hash value: an exchange hash H, or the session identifier (the first H
/// of a connection). 32 bytes after `mlkem768x25519-sha256`, 48 after
/// `ecdh-sha2-nistp384`.
#[derive(Clone, Copy)]
pub(crate) struct Digest {
    bytes: [u8; DIGEST_MAX],
    len: usize,
}

impl Digest {
    /// Takes over `value`, which is wiped: derived keys are hash values too.
    fn take(value: &mut [u8]) -> Self {
        let mut bytes = [0; DIGEST_MAX];
        let len = value.len().min(DIGEST_MAX);
        for (dst, src) in bytes.iter_mut().zip(value.iter()) {
            *dst = *src;
        }
        rng::wipe(value);
        Self { bytes, len }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// A computation with the hash function of a key exchange method, which
/// makes the exchange hash and derives the keys. Encoded data can be written
/// straight into it.
pub(crate) enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Hasher {
    pub(crate) fn new(method: Method) -> Self {
        match method {
            Method::MlKem768X25519 => Self::Sha256(Sha256::new()),
            Method::EcdhNistp384 => Self::Sha384(Sha384::new()),
        }
    }

    fn finalize(self) -> Digest {
        match self {
            Self::Sha256(hash) => Digest::take(&mut hash.finalize()),
            Self::Sha384(hash) => Digest::take(&mut hash.finalize()),
        }
    }
}

impl Put for Hasher {
    fn put_raw(&mut self, bytes: &[u8]) -> Res {
        match self {
            Self::Sha256(hash) => hash.update(bytes),
            Self::Sha384(hash) => hash.update(bytes),
        }
        Ok(())
    }
}

/// The shared secret K in the form its method hashes it in, wiped on drop.
pub(crate) enum Secret {
    /// `ecdh-sha2-nistp384`: an `mpint`, the x-coordinate of the shared
    /// point (RFC 5656 §4).
    Mpint([u8; SCALAR_LEN]),
    /// `mlkem768x25519-sha256`: a `string`, the hash of both shared secrets.
    String([u8; 32]),
}

impl Secret {
    fn put(&self, w: &mut impl Put) -> Res {
        match self {
            Self::Mpint(k) => w.put_mpint(k),
            Self::String(k) => w.put_string(k),
        }
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Mpint(k) => k,
            Self::String(k) => k,
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        match self {
            Self::Mpint(k) => rng::wipe(k),
            Self::String(k) => rng::wipe(k),
        }
    }
}

/// Completes the exchange hash H with the client's value, the server's
/// value and `K`.
pub(crate) fn finish_hash(
    mut h: Hasher,
    client: &[u8],
    server: &[u8],
    k: &Secret,
) -> Result<Digest, Error> {
    let res: Res = (|| {
        h.put_string(client)?;
        h.put_string(server)?;
        k.put(&mut h)
    })();
    res.map_err(|_| Error::Protocol("exchange hash"))?;
    Ok(h.finalize())
}

/// `HASH(K || H || letter || session_id)` (RFC 4253 §7.2), with the hash
/// function of the method that made `K` and `H`.
fn derive(
    method: Method,
    k: &Secret,
    h: &Digest,
    letter: u8,
    session_id: &Digest,
) -> Result<Digest, Error> {
    let mut d = Hasher::new(method);
    let res: Res = (|| {
        k.put(&mut d)?;
        d.put_raw(h.as_bytes())?;
        d.put_u8(letter)?;
        d.put_raw(session_id.as_bytes())
    })();
    res.map_err(|_| Error::Protocol("key derivation"))?;
    Ok(d.finalize())
}

/// Derives the (client-to-server, server-to-client) packet protection.
pub(crate) fn derive_keys(
    method: Method,
    k: &Secret,
    h: &Digest,
    session_id: &Digest,
) -> Result<(Aead, Aead), Error> {
    let mut iv_cs = derive(method, k, h, b'A', session_id)?;
    let mut iv_sc = derive(method, k, h, b'B', session_id)?;
    let mut key_cs = derive(method, k, h, b'C', session_id)?;
    let mut key_sc = derive(method, k, h, b'D', session_id)?;
    let keys = match (
        key_cs.bytes.first_chunk::<16>(),
        iv_cs.bytes.first_chunk::<12>(),
        key_sc.bytes.first_chunk::<16>(),
        iv_sc.bytes.first_chunk::<12>(),
    ) {
        (Some(kc), Some(ic), Some(ks), Some(is)) => Ok((Aead::new(kc, *ic), Aead::new(ks, *is))),
        _ => Err(Error::Protocol("key derivation")),
    };
    for secret in [&mut iv_cs, &mut iv_sc, &mut key_cs, &mut key_sc] {
        rng::wipe(&mut secret.bytes);
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client's order decides, among the methods the server has.
    #[test]
    fn the_first_common_method_of_the_client_is_chosen() {
        use Method::{EcdhNistp384, MlKem768X25519};
        let cases: [(&[u8], Option<Method>); 8] = [
            (KEX_ALGS, Some(MlKem768X25519)),
            (
                b"ecdh-sha2-nistp384,mlkem768x25519-sha256",
                Some(EcdhNistp384),
            ),
            (b"mlkem768x25519-sha256", Some(MlKem768X25519)),
            (b"ecdh-sha2-nistp384", Some(EcdhNistp384)),
            // OpenSSH 10: the hybrids first, P-384 after Curve25519 and P-256.
            (
                b"mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,\
                  ecdh-sha2-nistp256,ecdh-sha2-nistp384,ext-info-c,kex-strict-c-v00@openssh.com",
                Some(MlKem768X25519),
            ),
            // OpenSSH 9.8 and older have no ML-KEM.
            (
                b"sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256,\
                  ecdh-sha2-nistp384,ecdh-sha2-nistp521,kex-strict-c-v00@openssh.com",
                Some(EcdhNistp384),
            ),
            (
                b"curve25519-sha256,ecdh-sha2-nistp256,mlkem768x25519-sha256x",
                None,
            ),
            (b"", None),
        ];
        for (client, method) in cases {
            assert_eq!(
                Method::choose(client, KEX_ALGS),
                method,
                "{}",
                String::from_utf8_lossy(client)
            );
        }
        // A server with only one of them.
        assert_eq!(
            Method::choose(KEX_ALGS, b"ecdh-sha2-nistp384"),
            Some(EcdhNistp384)
        );
        assert_eq!(Method::choose(KEX_ALGS, b"curve25519-sha256"), None);
        // The strict KEX markers are not methods.
        assert_eq!(Method::choose(STRICT_SERVER, STRICT_SERVER), None);
        // The names of the methods, in the order of preference.
        let names: Vec<&[u8]> = KEX_ALGS.split(|&b| b == b',').collect();
        assert_eq!(
            names
                .iter()
                .map(|n| Method::from_name(n))
                .collect::<Vec<_>>(),
            [Some(MlKem768X25519), Some(EcdhNistp384)]
        );
    }

    /// Both sides derive the same keys with either method; the hash and the
    /// encoding of K follow the method.
    #[test]
    fn both_methods_exchange_and_derive_keys() {
        for (method, hash_len, init_len, reply_len) in [
            (Method::MlKem768X25519, 32, 1216, 1120),
            (Method::EcdhNistp384, 48, 97, 97),
        ] {
            let (client, init) = method.start().unwrap();
            assert_eq!(init.as_bytes().len(), init_len);
            let (reply, k) = method.respond(init.as_bytes()).unwrap();
            assert_eq!(reply.as_bytes().len(), reply_len);
            let k_client = client.finish(reply.as_bytes()).unwrap();
            assert_eq!(k_client.bytes(), k.bytes());
            let hash = |k: &Secret| {
                let mut h = Hasher::new(method);
                h.put_string(b"both KEXINITs and the host key").unwrap();
                finish_hash(h, init.as_bytes(), reply.as_bytes(), k).unwrap()
            };
            let h = hash(&k);
            assert_eq!(h.as_bytes().len(), hash_len);
            assert_eq!(hash(&k_client).as_bytes(), h.as_bytes());
            // A packet sealed with the keys of one side opens with the
            // other's, in both directions.
            let (mut cs, mut sc) = derive_keys(method, &k, &h, &h).unwrap();
            let (mut cs_client, mut sc_client) = derive_keys(method, &k_client, &h, &h).unwrap();
            for (tx, rx) in [(&mut cs_client, &mut cs), (&mut sc, &mut sc_client)] {
                let mut packet = [0x5a; 4 + 32 + 16];
                tx.seal(&mut packet).unwrap();
                rx.open(&mut packet).unwrap();
                assert_eq!(packet[..36], [0x5a; 36]);
            }
            // Values of another length are refused by both sides.
            for len in [0, init_len - 1, init_len + 1] {
                assert!(matches!(
                    method.respond(&vec![4; len]),
                    Err(Error::Protocol(text)) if text.starts_with("invalid ")
                ));
            }
            assert!(client.finish(&reply.as_bytes()[1..]).is_err());
        }
    }

    /// The exchange hash ends with the client's value, the server's value
    /// and K, each with its length: K is a `string` after
    /// `mlkem768x25519-sha256` and an `mpint` after `ecdh-sha2-nistp384`.
    /// Against the `sha2` crate.
    #[test]
    fn exchange_hash_follows_the_method() {
        use sha2::Digest as _;
        let string = |s: &[u8]| [&(s.len() as u32).to_be_bytes()[..], s].concat();
        let start = b"both versions, both KEXINITs and the host key";

        let (c_init, s_reply) = ([0xc1; 1216], [0x51; 1120]);
        let mut h = Hasher::new(Method::MlKem768X25519);
        h.put_raw(start).unwrap();
        let k = Secret::String([0x80; 32]);
        let expected = sha2::Sha256::new()
            .chain_update(start)
            .chain_update(string(&c_init))
            .chain_update(string(&s_reply))
            .chain_update(string(&[0x80; 32]))
            .finalize();
        let digest = finish_hash(h, &c_init, &s_reply, &k).unwrap();
        assert_eq!(digest.as_bytes(), expected.as_slice());

        let (q_c, q_s) = ([0xc2; 97], [0x52; 97]);
        let mut h = Hasher::new(Method::EcdhNistp384);
        h.put_raw(start).unwrap();
        let k = Secret::Mpint([0x80; 48]);
        let expected = sha2::Sha384::new()
            .chain_update(start)
            .chain_update(string(&q_c))
            .chain_update(string(&q_s))
            .chain_update(string(&[&[0][..], &[0x80; 48]].concat()))
            .finalize();
        let digest = finish_hash(h, &q_c, &q_s, &k).unwrap();
        assert_eq!(digest.as_bytes(), expected.as_slice());
    }

    /// RFC 4253 §7.2 with SHA-256 and K as a `string`, and with SHA-384 and
    /// K as an `mpint`, against the `sha2` crate.
    #[test]
    fn key_derivation_follows_the_method() {
        use sha2::Digest as _;
        let h = Digest::take(&mut [0x11; 32]);
        let id = Digest::take(&mut [0x22; 48]);
        // A string is hashed as it is, with its length.
        let k = Secret::String([0x80; 32]);
        let expected = sha2::Sha256::new()
            .chain_update([0, 0, 0, 32])
            .chain_update([0x80; 32])
            .chain_update([0x11; 32])
            .chain_update(b"C")
            .chain_update([0x22; 48])
            .finalize();
        let derived = derive(Method::MlKem768X25519, &k, &h, b'C', &id).unwrap();
        assert_eq!(derived.as_bytes(), expected.as_slice());
        // An mpint drops leading zero bytes and gets one when its top bit is
        // set.
        for (k, encoded) in [
            ([0x80; 48], [&[0, 0, 0, 49, 0][..], &[0x80; 48]].concat()),
            (
                {
                    let mut k = [0x7f; 48];
                    k[0] = 0;
                    k
                },
                [&[0, 0, 0, 47][..], &[0x7f; 47]].concat(),
            ),
        ] {
            let expected = sha2::Sha384::new()
                .chain_update(&encoded)
                .chain_update([0x11; 32])
                .chain_update(b"D")
                .chain_update([0x22; 48])
                .finalize();
            let derived = derive(Method::EcdhNistp384, &Secret::Mpint(k), &h, b'D', &id).unwrap();
            assert_eq!(derived.as_bytes(), expected.as_slice());
        }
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

    /// The server's share of a login: the key exchange with either method,
    /// the host key's signature and checking the user's signature (decoding
    /// the key first, as authentication does).
    /// `taskset -c 2 cargo test --release --lib -- --ignored --nocapture bench_login`
    #[test]
    #[ignore = "benchmark"]
    fn bench_login() {
        use crate::keys::{HostKey, PublicKey};
        use std::hint::black_box;
        let key = HostKey::from_bytes(&[3; 48]).unwrap();
        let h = [0x5a; 48];
        let signature = key.sign(&h).unwrap();
        let blob = key.public_key().blob();
        let exchange = |method: Method| {
            let (_, init) = method.start().unwrap();
            time_us(|| _ = black_box(method.respond(black_box(init.as_bytes())).unwrap()))
        };
        let hybrid = exchange(Method::MlKem768X25519);
        let ecdh = exchange(Method::EcdhNistp384);
        let sign = time_us(|| _ = black_box(key.sign(black_box(&h)).unwrap()));
        let verify = time_us(|| {
            let key = PublicKey::from_blob(black_box(&blob)).unwrap();
            assert!(key.verify(&[&h], signature.as_bytes()));
        });
        for (name, us) in [
            ("mlkem768x25519-sha256", hybrid),
            ("ecdh-sha2-nistp384", ecdh),
            ("host key signature", sign),
            ("user signature check", verify),
            ("login, mlkem768x25519", hybrid + sign + verify),
            ("login, ecdh-nistp384", ecdh + sign + verify),
        ] {
            println!("{name:<22} {us:>7.1} us");
        }
    }
}
