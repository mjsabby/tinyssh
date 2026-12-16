//! SHA-256 (FIPS 180-4), for the `mlkem768x25519-sha256` key exchange. It
//! only hashes short inputs (key exchange data), so it is plain scalar code.

/// Round constants (FIPS 180-4, section 4.2.2).
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Initial hash value (FIPS 180-4, section 5.3.3).
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// An incremental SHA-256 computation.
pub(crate) struct Sha256 {
    state: [u32; 8],
    /// Input not yet compressed; always fewer than 64 bytes.
    block: [u8; 64],
    filled: usize,
    /// Bytes hashed so far.
    len: u64,
}

impl Sha256 {
    pub(crate) const fn new() -> Self {
        Self {
            state: H0,
            block: [0; 64],
            filled: 0,
            len: 0,
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let added = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.len = self.len.wrapping_add(added);
        let mut data = data;
        if self.filled > 0 {
            let free = self.block.get_mut(self.filled..).unwrap_or_default();
            let take = free.len().min(data.len());
            let (head, rest) = data.split_at_checked(take).unwrap_or((data, &[]));
            for (dst, src) in free.iter_mut().zip(head) {
                *dst = *src;
            }
            self.filled = self.filled.saturating_add(take);
            data = rest;
            if self.filled < self.block.len() {
                return;
            }
            compress(&mut self.state, &self.block);
            self.filled = 0;
        }
        // https://github.com/rust-lang/rust/issues/165050 (as_chunks)
        #[allow(clippy::chunks_exact_to_as_chunks)]
        let blocks = data.chunks_exact(64);
        let rest = blocks.remainder();
        for block in blocks {
            compress(&mut self.state, block);
        }
        for (dst, src) in self.block.iter_mut().zip(rest) {
            *dst = *src;
        }
        self.filled = rest.len();
    }

    pub(crate) fn finalize(mut self) -> [u8; 32] {
        // Padding: 0x80, zeros, and the 64-bit bit length in the last 8
        // bytes, spilling into a second block if fewer than 9 bytes are left.
        let mut tail = [0u8; 128];
        let pending = self.block.get(..self.filled).unwrap_or_default();
        for (dst, src) in tail.iter_mut().zip(pending) {
            *dst = *src;
        }
        if let Some(marker) = tail.get_mut(self.filled) {
            *marker = 0x80;
        }
        let blocks = match self.filled < 56 {
            true => 64,
            false => 128,
        };
        let padded = tail.get_mut(..blocks).unwrap_or_default();
        if let Some(length) = padded.last_chunk_mut::<8>() {
            *length = self.len.wrapping_mul(8).to_be_bytes();
        }
        // https://github.com/rust-lang/rust/issues/165050 (as_chunks)
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for block in padded.chunks_exact(64) {
            compress(&mut self.state, block);
        }
        crate::rng::wipe(&mut tail);
        let mut digest = [0u8; 32];
        // https://github.com/rust-lang/rust/issues/165050 (as_chunks)
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for (out, word) in digest.chunks_exact_mut(4).zip(self.state) {
            out.copy_from_slice(&word.to_be_bytes());
        }
        digest
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // The key exchange hashes the shared secrets.
        crate::rng::wipe(&mut self.state);
        crate::rng::wipe(&mut self.block);
    }
}

/// SHA-256 of the concatenation of `parts`.
pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize()
}

/// The SHA-256 compression function on one 64-byte block (a shorter `block`
/// is padded with zeros, which never happens).
fn compress(state: &mut [u32; 8], block: &[u8]) {
    // The message schedule, kept as a ring of the last 16 words.
    let mut w = [0u32; 16];
    // https://github.com/rust-lang/rust/issues/165050 (as_chunks)
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for (word, bytes) in w.iter_mut().zip(block.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().unwrap_or_default());
    }
    let at = |w: &[u32; 16], i: usize| w.get(i & 15).copied().unwrap_or(0);
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (t, k) in K.iter().enumerate() {
        let word = match t < 16 {
            true => at(&w, t),
            false => {
                // W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]
                let w15 = at(&w, t.wrapping_add(1));
                let w2 = at(&w, t.wrapping_add(14));
                let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
                let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
                let next = at(&w, t)
                    .wrapping_add(s0)
                    .wrapping_add(at(&w, t.wrapping_add(9)))
                    .wrapping_add(s1);
                if let Some(slot) = w.get_mut(t & 15) {
                    *slot = next;
                }
                next
            }
        };
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(*k)
            .wrapping_add(word);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
        (d, c, b, a) = (c, b, a, t1.wrapping_add(s0.wrapping_add(maj)));
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
    // The schedule is a function of the input, which can be secret.
    crate::rng::wipe(&mut w);
}

#[cfg(test)]
mod tests {
    use super::sha256;
    use sha2::Digest;

    fn hex(digest: [u8; 32]) -> String {
        digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The examples of FIPS 180-4 / NIST, including padding that spills into
    /// a second block and a million-byte message fed in uneven pieces.
    #[test]
    fn nist_examples() {
        let cases: [(&[u8], &str); 4] = [
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for (message, digest) in cases {
            assert_eq!(hex(sha256(&[message])), digest);
        }
        let a = vec![b'a'; 1_000_000];
        let parts: Vec<&[u8]> = a.chunks(997).collect();
        assert_eq!(
            hex(sha256(&parts)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// Every length up to 300 bytes, split at every point, against `sha2`.
    #[test]
    fn matches_sha2() {
        let data: Vec<u8> = (0..300u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for len in 0..=data.len() {
            let message = &data[..len];
            let expected: [u8; 32] = sha2::Sha256::digest(message).into();
            for split in 0..=len {
                let (a, b) = message.split_at(split);
                assert_eq!(sha256(&[a, b]), expected, "length {len}, split at {split}");
            }
        }
    }
}
