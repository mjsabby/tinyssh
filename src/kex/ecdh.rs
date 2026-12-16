//! `ecdh-sha2-nistp384` (RFC 5656), for clients without
//! `mlkem768x25519-sha256`, on RustCrypto's `p384`.

use super::Secret;
use crate::keys::{POINT_LEN, SCALAR_LEN, point_bytes};
use crate::{Error, rng};
use p384::elliptic_curve::point::AffineCoordinates;
use p384::elliptic_curve::zeroize::Zeroize;
use p384::{NonZeroScalar, ProjectivePoint};

pub(super) const INVALID: Error = Error::Protocol("invalid ecdh-sha2-nistp384 public key");
/// Attempts at drawing an ephemeral key below the group order from OS
/// randomness; each fails with a probability below 2^-189.
const KEY_ATTEMPTS: usize = 4;

/// An ephemeral P-384 private key, wiped on drop.
pub(crate) struct Ephemeral(NonZeroScalar);

impl Ephemeral {
    /// The server's side of the exchange: a fresh key's public value `Q_S`,
    /// and the shared secret with the client's public value `peer`.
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
        let peer = p384::PublicKey::from_sec1_bytes(peer).map_err(|_| INVALID)?;
        // `ProjectivePoint::mul` runs in constant time.
        let mut shared = ProjectivePoint::mul(&peer.to_projective(), &self.0).to_affine();
        let mut x = shared.x();
        let secret = <[u8; SCALAR_LEN]>::try_from(x.as_slice()).unwrap_or([0; SCALAR_LEN]);
        rng::wipe(x.as_mut_slice());
        shared.zeroize();
        Ok(Secret::Mpint(secret))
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
        assert_eq!(i.agree(&gr).unwrap().bytes(), girx);
        assert_eq!(r.agree(&gi).unwrap().bytes(), girx);
    }

    /// Both sides of a random exchange agree; public values that are not
    /// uncompressed points on the curve are refused, and so are keys that are
    /// not below the group order.
    #[test]
    fn exchange_checks_the_peer() {
        let (client, q_c) = Ephemeral::generate().unwrap();
        let (q_s, k) = Ephemeral::exchange(&q_c).unwrap();
        assert!(matches!(k, Secret::Mpint(_)));
        assert_eq!(client.agree(&q_s).unwrap().bytes(), k.bytes());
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
}
