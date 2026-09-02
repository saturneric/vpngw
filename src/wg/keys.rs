//! WireGuard key handling.
//!
//! WireGuard keys are Curve25519. We generate them with `x25519-dalek` and encode
//! as standard base64 (the format `wg` uses), so keys are interoperable with any
//! WireGuard client/config.

use base64::prelude::*;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

/// A base64-encoded WireGuard keypair.
#[derive(Debug, Clone)]
pub struct KeyPair {
    pub private: String,
    pub public: String,
}

impl KeyPair {
    /// Generate a fresh keypair.
    pub fn generate() -> KeyPair {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        KeyPair {
            private: BASE64_STANDARD.encode(secret.to_bytes()),
            public: BASE64_STANDARD.encode(public.to_bytes()),
        }
    }

    /// Derive the public key for an existing base64 private key.
    pub fn public_from_private(private_b64: &str) -> anyhow::Result<String> {
        let bytes = decode_key(private_b64)?;
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Ok(BASE64_STANDARD.encode(public.to_bytes()))
    }
}

/// Generate a fresh 32-byte pre-shared key (base64).
pub fn generate_preshared() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    BASE64_STANDARD.encode(bytes)
}

/// Decode and validate a base64 WireGuard key into its raw 32 bytes.
pub fn decode_key(b64: &str) -> anyhow::Result<[u8; 32]> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|e| anyhow::anyhow!("invalid base64 key: {e}"))?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("key must be 32 bytes, got {}", raw.len()))?;
    Ok(arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamping_a_private_key_does_not_change_which_device_it_identifies() {
        // WireGuard clamps a private key when it accepts one, and `KeyPair::generate` does not
        // pre-clamp (x25519-dalek clamps at use). So the 32 bytes read back from the kernel are
        // not the 32 bytes written, and a device configured perfectly correctly compared byte
        // for byte looks permanently stale. The public key is the identity that survives, which
        // is what `actors::wireguard::observe` compares.
        let mut raw = decode_key(&KeyPair::generate().private).expect("valid key");
        // Force a shape the kernel will definitely alter, so this cannot pass by luck on a key
        // that happened to come out already clamped.
        raw[0] |= 0x07;
        raw[31] &= 0x3f;

        let mut clamped = raw;
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        assert_ne!(raw, clamped, "the test key must actually need clamping");

        assert_eq!(
            KeyPair::public_from_private(&BASE64_STANDARD.encode(raw)).expect("derives"),
            KeyPair::public_from_private(&BASE64_STANDARD.encode(clamped)).expect("derives"),
            "clamping changes the secret, never the device it identifies"
        );
    }

    #[test]
    fn generate_roundtrips_public() {
        let kp = KeyPair::generate();
        let derived = KeyPair::public_from_private(&kp.private).unwrap();
        assert_eq!(kp.public, derived, "public must derive from private");
        // Keys are 32 bytes → 44 base64 chars ending in '='.
        assert_eq!(kp.private.len(), 44);
        assert_eq!(kp.public.len(), 44);
    }

    #[test]
    fn rejects_bad_key() {
        assert!(decode_key("not-base64!!").is_err());
        assert!(decode_key("YWJj").is_err()); // 3 bytes, too short
    }

    #[test]
    fn generated_keypairs_are_distinct() {
        let a = KeyPair::generate();
        let b = KeyPair::generate();
        assert_ne!(a.private, b.private, "each keypair must be unique");
        assert_ne!(a.public, b.public);
    }

    #[test]
    fn public_derivation_is_deterministic() {
        let kp = KeyPair::generate();
        let p1 = KeyPair::public_from_private(&kp.private).unwrap();
        let p2 = KeyPair::public_from_private(&kp.private).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1, kp.public);
    }

    #[test]
    fn public_from_private_trims_whitespace() {
        let kp = KeyPair::generate();
        let padded = format!("  {}\n", kp.private);
        assert_eq!(KeyPair::public_from_private(&padded).unwrap(), kp.public);
    }

    #[test]
    fn public_from_private_rejects_garbage() {
        assert!(KeyPair::public_from_private("!!!not base64!!!").is_err());
        assert!(KeyPair::public_from_private("YWJj").is_err()); // wrong length
    }

    #[test]
    fn preshared_keys_are_32_bytes_and_unique() {
        let a = generate_preshared();
        let b = generate_preshared();
        assert_ne!(a, b);
        assert_eq!(decode_key(&a).unwrap().len(), 32);
        assert_eq!(a.len(), 44); // 32 bytes base64
    }

    #[test]
    fn decode_key_accepts_valid_and_roundtrips() {
        let kp = KeyPair::generate();
        let bytes = decode_key(&kp.private).unwrap();
        assert_eq!(BASE64_STANDARD.encode(bytes), kp.private);
    }

    #[test]
    fn decode_key_rejects_too_long() {
        let too_long = BASE64_STANDARD.encode([0u8; 40]);
        assert!(decode_key(&too_long).is_err());
    }
}
