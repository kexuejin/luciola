//! Static (identity-derived) WAN link secrets.
//!
//! A rendezvous PSK used to exist only if a pairing invite was approved: the
//! product minted 32 random bytes, showed them as a QR code, and the phone
//! stored the same bytes. That is fine as a *transport* for a secret, but it
//! makes "two devices already trust each other" and "two devices can meet
//! across networks" two unrelated facts — the second one silently missing for
//! every pair that was trusted through LAN discovery.
//!
//! This module removes the second fact: the PSK is a pure function of the two
//! identities, so any pair of devices that hold each other's Ed25519 public
//! keys already shares it, and no bytes have to travel for it.
//!
//! Construction (must stay byte-for-byte identical across hosts — that is why
//! it lives here and not in each shell, AGENTS.md R9):
//!
//! 1. `a = clamp(SHA-512(seed)[0..32])` — the scalar Ed25519 already uses for
//!    this seed, so no new key material is introduced.
//! 2. `A_mont = a·B` in Montgomery form; the peer's Ed25519 public key is
//!    decompressed and converted the same way (`u = (1+y)/(1-y)`).
//! 3. `s = X25519(a, peer_mont)` — equal to `X25519(b, own_mont)` on the peer.
//! 4. `PSK = HKDF-SHA256(ikm = s, salt = "firefly/wan-link/v1",
//!    info = "wan-psk" || fp_low || fp_high)` with the two fingerprints sorted
//!    as strings, so both sides feed HKDF the same bytes in the same order.
//!
//! Properties that matter: the signalling room is still derived from the PSK
//! *and* both public keys, so a server sees an opaque room id and cannot
//! compute the AEAD key even though it knows every public key. Dropping the
//! trust entry drops the ability to derive, which is what revocation should
//! mean. Rotating an identity (`identity_from_seed` of a new seed) rotates
//! every derived link with it.

use curve25519_dalek::edwards::CompressedEdwardsY;
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

/// Domain separator for the HKDF salt. Changing it silently breaks every
/// deployed link, so it is versioned.
pub const WAN_LINK_SALT: &[u8] = b"firefly/wan-link/v1";

/// HKDF `info` prefix. The two sorted fingerprints are appended.
pub const WAN_LINK_INFO: &[u8] = b"wan-psk";

/// Errors raised while deriving a static link.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WanLinkError {
    /// The seed is not 32 bytes.
    #[error("identity seed must be 32 bytes, got {0}")]
    BadSeed(usize),
    /// The peer key is not 32 bytes.
    #[error("peer public key must be 32 bytes, got {0}")]
    BadPeerKey(usize),
    /// The peer key does not decompress to an Ed25519 point (bit 255 set, or
    /// not on the curve). Fail closed rather than derive from garbage.
    #[error("peer public key is not a valid Ed25519 point")]
    BadPeerPoint,
    /// The peer key is a small-order point, so the shared secret is all zeros
    /// regardless of our scalar. X25519 refuses these; so do we.
    #[error("peer public key has small order; refusing a zero shared secret")]
    LowOrderPeerKey,
}

/// The Montgomery u-coordinate of an Ed25519 public key, wrapped in the
/// `PublicKey` newtype `StaticSecret::diffie_hellman` expects.
fn edwards_to_montgomery(public_key: &[u8]) -> Result<x25519_dalek::PublicKey, WanLinkError> {
    if public_key.len() != 32 {
        return Err(WanLinkError::BadPeerKey(public_key.len()));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(public_key);
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .ok_or(WanLinkError::BadPeerPoint)?;
    Ok(x25519_dalek::PublicKey::from(
        point.to_montgomery().to_bytes(),
    ))
}

/// Derive the static rendezvous PSK shared by `identity_seed`'s owner and the
/// holder of `peer_public_key`.
///
/// The result is 32 bytes and is treated as secret: it derives the signalling
/// room and the signalling AEAD key.
pub fn derive_wan_link_psk(
    identity_seed: &[u8],
    peer_public_key: &[u8],
) -> Result<[u8; 32], WanLinkError> {
    if identity_seed.len() != 32 {
        return Err(WanLinkError::BadSeed(identity_seed.len()));
    }
    let peer_mont = edwards_to_montgomery(peer_public_key)?;

    // Clamping is what `StaticSecret::from` does too; doing it here keeps the
    // scalar we document the scalar we use.
    let digest = Zeroizing::new(Sha512::digest(identity_seed).to_vec());
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&digest[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    let secret = StaticSecret::from(*scalar);
    drop(digest);
    drop(scalar);

    let shared = secret.diffie_hellman(&peer_mont);
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err(WanLinkError::LowOrderPeerKey);
    }

    // Both sides must feed HKDF the same bytes. Sort the two fingerprints, and
    // include ours as well as the peer's so the output is bound to the pair,
    // not just to one end.
    let own_fingerprint = crate::trust::fingerprint(&own_ed25519_public(identity_seed));
    let peer_fingerprint = crate::trust::fingerprint(peer_public_key);
    let (low, high) = if own_fingerprint <= peer_fingerprint {
        (own_fingerprint, peer_fingerprint)
    } else {
        (peer_fingerprint, own_fingerprint)
    };
    let mut info = Vec::with_capacity(WAN_LINK_INFO.len() + low.len() + high.len());
    info.extend_from_slice(WAN_LINK_INFO);
    info.extend_from_slice(low.as_bytes());
    info.extend_from_slice(high.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(WAN_LINK_SALT), shared.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out)
        .map_err(|_| WanLinkError::BadPeerKey(peer_public_key.len()))?;
    Ok(out)
}

/// The Ed25519 public key belonging to a 32-byte seed.
fn own_ed25519_public(seed: &[u8]) -> Vec<u8> {
    crate::trust::identity_from_seed(seed).public_key
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(byte: u8) -> crate::trust::DeviceIdentity {
        crate::trust::identity_from_seed(&[byte; 32])
    }

    /// The whole point: both ends compute the same PSK without exchanging
    /// anything beyond the public keys they already pin.
    #[test]
    fn both_ends_derive_the_same_psk() {
        let a = identity(1);
        let b = identity(2);
        let from_a = derive_wan_link_psk(&a.seed, &b.public_key).unwrap();
        let from_b = derive_wan_link_psk(&b.seed, &a.public_key).unwrap();
        assert_eq!(from_a, from_b);
        assert_ne!(from_a, [0u8; 32]);
    }

    #[test]
    fn different_peers_get_different_psks() {
        let a = identity(1);
        let b = identity(2);
        let c = identity(3);
        let ab = derive_wan_link_psk(&a.seed, &b.public_key).unwrap();
        let ac = derive_wan_link_psk(&a.seed, &c.public_key).unwrap();
        assert_ne!(ab, ac);
    }

    /// A third device that knows both public keys but neither seed cannot
    /// produce the pair's PSK.
    #[test]
    fn a_third_party_cannot_derive_the_pair_psk() {
        let a = identity(1);
        let b = identity(2);
        let eve = identity(9);
        let pair = derive_wan_link_psk(&a.seed, &b.public_key).unwrap();
        assert_ne!(derive_wan_link_psk(&eve.seed, &b.public_key).unwrap(), pair);
        assert_ne!(derive_wan_link_psk(&eve.seed, &a.public_key).unwrap(), pair);
    }

    #[test]
    fn rejecting_bad_inputs() {
        let a = identity(1);
        assert_eq!(
            derive_wan_link_psk(&[0u8; 31], &a.public_key),
            Err(WanLinkError::BadSeed(31))
        );
        assert_eq!(
            derive_wan_link_psk(&a.seed, &[0u8; 16]),
            Err(WanLinkError::BadPeerKey(16))
        );
        // 0x02 is not a square on the curve: no valid x exists for that y.
        assert!(
            matches!(
                derive_wan_link_psk(&a.seed, &[0x02u8; 32]),
                Err(WanLinkError::BadPeerPoint)
            ),
            "expected the point check to reject y=2"
        );
        // The identity point (y = 1, sign 0) is small order: X25519 on it is
        // the all-zero shared secret.
        let mut small = [0u8; 32];
        small[0] = 1;
        assert_eq!(
            derive_wan_link_psk(&a.seed, &small),
            Err(WanLinkError::LowOrderPeerKey)
        );
    }

    /// The salt and info are contract, not implementation detail: a shell that
    /// re-implemented this would drift silently, so the bytes are pinned.
    #[test]
    fn derivation_vector_is_stable() {
        let a = crate::trust::identity_from_seed(&[7u8; 32]);
        let b = crate::trust::identity_from_seed(&[8u8; 32]);
        let psk = derive_wan_link_psk(&a.seed, &b.public_key).unwrap();
        let hex = psk.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex.len(), 64);
        assert_eq!(
            hex,
            include_str!("../../tests/fixtures/wan_link_psk.hex").trim(),
            "the static-link derivation vector changed; every deployed link would break"
        );
    }
}
