//! Content hashing for evidence.
//!
//! Every artifact a run references — a snapshot, a plan, a readback, the event stream itself —
//! is recorded with its hash, so a reader can tell "this is the state the controller saw" from
//! "this is a file that happens to sit in the bundle directory".
//!
//! # Canonical form
//!
//! Hashes are taken over compact `serde_json` output, which is deterministic here because the
//! schema types obey three rules, checked by the golden serialization test:
//!
//! * struct fields serialize in declaration order (serde derive does this);
//! * every map or set is a `BTreeMap`/`BTreeSet`, never a `HashMap`;
//! * no floating-point fields anywhere.
//!
//! This is not general-purpose JSON canonicalization: a value that took a detour through
//! `serde_json::Value` could reorder object keys. Hash the typed record, not a re-parse of it.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A hash in `sha256:<hex>` form. Self-describing so a future algorithm change is visible in
/// old evidence rather than silently reinterpreted.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentHash(pub String);

impl ContentHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lower-case hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let out = h.finalize();
    let mut s = String::with_capacity(out.len() * 2);
    for b in out {
        // Hand-rolled rather than pulling in `hex` for sixteen characters of table lookup.
        const HEX: &[u8; 16] = b"0123456789abcdef";
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// The hash of raw bytes, tagged.
pub fn hash_bytes(bytes: &[u8]) -> ContentHash {
    ContentHash(format!("sha256:{}", sha256_hex(bytes)))
}

/// The hash of a value's canonical JSON encoding.
///
/// Errors only if the value itself cannot serialize, which for the schema types cannot happen;
/// callers treat it as a bug rather than a run outcome.
pub fn content_hash<T: Serialize>(value: &T) -> Result<ContentHash, serde_json::Error> {
    Ok(hash_bytes(&serde_json::to_vec(value)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_empty_digest_is_the_known_sha256() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn the_abc_digest_is_the_known_sha256() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_content_hash_is_tagged_and_stable() {
        #[derive(Serialize)]
        struct V {
            a: u32,
            b: &'static str,
        }
        let h = content_hash(&V { a: 1, b: "x" }).unwrap();
        assert!(h.as_str().starts_with("sha256:"));
        assert_eq!(h, content_hash(&V { a: 1, b: "x" }).unwrap());
        assert_ne!(h, content_hash(&V { a: 2, b: "x" }).unwrap());
    }
}
