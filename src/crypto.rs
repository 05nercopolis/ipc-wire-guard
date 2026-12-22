//! Cryptographic primitives for authenticated, reflection-resistant `IPC` framing.
//!
//! Provides:
//! - [`Direction`] domain separation (`client_to_server` vs `server_to_client`).
//! - [`SessionSecret`] and [`DirectionalKeys`] with `ZeroizeOnDrop` and redacted [`fmt::Debug`].
//! - `HKDF-SHA256` per-session directional subkey derivation.
//! - Recursive canonical `JSON` serialization via [`BTreeMap`] for deterministic signing.
//! - Length-prefixed `HMAC-SHA256` signing and constant-time verification via `subtle`.

use std::collections::BTreeMap;
use std::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::WireError;

type HmacSha256 = Hmac<Sha256>;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Authenticated traffic direction across a bidirectional `IPC` channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Frames sent from the client peer to the server peer.
    ClientToServer,
    /// Frames sent from the server peer to the client peer.
    ServerToClient,
}

impl Direction {
    /// Returns the canonical `snake_case` identifier for this traffic direction.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "client_to_server",
            Self::ServerToClient => "server_to_client",
        }
    }

    /// Returns the `HKDF` and `HMAC` domain-separation label for this direction.
    #[must_use]
    pub const fn info_label(self) -> &'static [u8] {
        match self {
            Self::ClientToServer => b"ipc-wire-guard/v1/client->server",
            Self::ServerToClient => b"ipc-wire-guard/v1/server->client",
        }
    }

    /// Returns the opposite traffic direction.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }
}

/// 32-byte shared secret zeroized on drop and redacted in [`fmt::Debug`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionSecret([u8; 32]);

impl fmt::Debug for SessionSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSecret([REDACTED])")
    }
}

impl SessionSecret {
    /// Wraps a raw 32-byte shared secret.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Decodes a 64-character hexadecimal string into a 32-byte [`SessionSecret`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidHex`] if `hex_str` is not valid even-length ASCII hex,
    /// or [`WireError::InvalidSecretLength`] if the decoded byte length is not 32.
    pub fn from_hex(hex_str: &str) -> Result<Self, WireError> {
        let mut decoded = decode_hex(hex_str)?;
        if decoded.len() != 32 {
            let len = decoded.len();
            decoded.zeroize();
            return Err(WireError::InvalidSecretLength(len));
        }

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        Ok(Self(bytes))
    }

    /// Returns the raw 32-byte secret key slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the secret key as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }
}

/// Pair of `HKDF-SHA256` directional `HMAC` subkeys, zeroized on drop and redacted in debug output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DirectionalKeys {
    client_to_server: [u8; 32],
    server_to_client: [u8; 32],
}

impl fmt::Debug for DirectionalKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectionalKeys([REDACTED])")
    }
}

impl DirectionalKeys {
    /// Returns the 32-byte `HMAC-SHA256` key dedicated to `dir`.
    #[must_use]
    pub const fn key_for(&self, dir: Direction) -> &[u8; 32] {
        match dir {
            Direction::ClientToServer => &self.client_to_server,
            Direction::ServerToClient => &self.server_to_client,
        }
    }
}

/// Generates a fresh 32-byte shared secret using the operating system `CSPRNG`.
///
/// # Errors
///
/// Returns [`WireError::RandomFailed`] if the OS `CSPRNG` fails to fill the buffer.
pub fn generate_shared_secret() -> Result<SessionSecret, WireError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|err| WireError::RandomFailed(err.to_string()))?;
    Ok(SessionSecret(bytes))
}

/// Generates a 128-bit session identifier encoded as 32 lowercase hexadecimal characters.
///
/// # Errors
///
/// Returns [`WireError::RandomFailed`] if the OS `CSPRNG` fails to fill the buffer.
pub fn generate_session_id() -> Result<String, WireError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| WireError::RandomFailed(err.to_string()))?;
    Ok(encode_hex(&bytes))
}

/// Derives two domain-separated 32-byte `HMAC-SHA256` subkeys via `HKDF-SHA256`.
///
/// Uses `session_id` as the `HKDF` salt and each [`Direction::info_label`] as the
/// expansion context so frames authenticated in one direction or session cannot be
/// reflected or transplanted into another.
#[must_use]
pub fn derive_directional_keys(secret: &SessionSecret, session_id: &str) -> DirectionalKeys {
    let hkdf = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), secret.as_bytes());
    DirectionalKeys {
        client_to_server: expand_subkey(&hkdf, Direction::ClientToServer.info_label()),
        server_to_client: expand_subkey(&hkdf, Direction::ServerToClient.info_label()),
    }
}

/// Serializes `value` into deterministic `JSON` bytes by recursively sorting all object keys.
///
/// Object key order is canonicalized via [`BTreeMap`] at every nesting depth (including
/// objects nested inside arrays), while array ordering, primitive types, and values are
/// preserved verbatim.
#[must_use]
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    serialize_canonical(value)
}

/// Computes the 64-character lowercase hex `HMAC-SHA256` tag for a wire frame.
///
/// Authenticates length-prefixed (`u64::to_be_bytes`) canonical encodings of `version`,
/// `direction.info_label()`, `session_id`, `seq`, `kind`, and `canonical_json_bytes(payload)`
/// under `keys.key_for(direction)`.
#[must_use]
pub fn sign_frame_mac(
    keys: &DirectionalKeys,
    direction: Direction,
    version: u8,
    session_id: &str,
    seq: u64,
    kind: &str,
    payload: &Value,
) -> String {
    let tag = compute_frame_mac(keys, direction, version, session_id, seq, kind, payload);
    encode_hex(&tag)
}

/// Verifies a hex-encoded `HMAC-SHA256` frame tag in constant time.
///
/// # Errors
///
/// Returns [`WireError::MacMismatch`] if `mac_hex` does not decode to 32 bytes or fails
/// constant-time equality verification against the expected directional tag.
#[allow(clippy::too_many_arguments)]
pub fn verify_frame_mac(
    keys: &DirectionalKeys,
    direction: Direction,
    version: u8,
    session_id: &str,
    seq: u64,
    kind: &str,
    payload: &Value,
    mac_hex: &str,
) -> Result<(), WireError> {
    let Ok(provided) = decode_hex(mac_hex) else {
        return Err(WireError::MacMismatch);
    };
    let Ok(provided_tag): Result<[u8; 32], _> = provided.try_into() else {
        return Err(WireError::MacMismatch);
    };

    let expected_tag = compute_frame_mac(keys, direction, version, session_id, seq, kind, payload);
    if bool::from(expected_tag.ct_eq(&provided_tag)) {
        Ok(())
    } else {
        Err(WireError::MacMismatch)
    }
}

/// Encodes raw bytes as a lowercase ASCII hexadecimal string.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decodes an even-length ASCII hexadecimal string into raw bytes.
///
/// Accepts both lowercase (`0-9`, `a-f`) and uppercase (`A-F`) hex digits.
///
/// # Errors
///
/// Returns [`WireError::InvalidHex`] if `s` has an odd byte length or contains any
/// non-hexadecimal character.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, WireError> {
    let raw = s.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(WireError::InvalidHex(format!(
            "odd hex length: {} bytes",
            raw.len()
        )));
    }

    let mut out = Vec::with_capacity(raw.len() / 2);
    for (pair_idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_nibble(pair[0], pair_idx * 2)?;
        let lo = decode_nibble(pair[1], pair_idx * 2 + 1)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn expand_subkey(hkdf: &Hkdf<Sha256>, info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf.expand(info, &mut out)
        .expect("32-byte HKDF-SHA256 expansion always fits within 255 * 32 bytes");
    out
}

fn compute_frame_mac(
    keys: &DirectionalKeys,
    direction: Direction,
    version: u8,
    session_id: &str,
    seq: u64,
    kind: &str,
    payload: &Value,
) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(keys.key_for(direction))
        .expect("HMAC-SHA256 accepts keys of any length");

    update_len_prefixed(&mut mac, &[version]);
    update_len_prefixed(&mut mac, direction.info_label());
    update_len_prefixed(&mut mac, session_id.as_bytes());
    update_len_prefixed(&mut mac, &seq.to_be_bytes());
    update_len_prefixed(&mut mac, kind.as_bytes());
    let payload_bytes = canonical_json_bytes(payload);
    update_len_prefixed(&mut mac, &payload_bytes);

    let finalized = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&finalized);
    tag
}

fn update_len_prefixed(mac: &mut HmacSha256, field: &[u8]) {
    let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
    mac.update(&len.to_be_bytes());
    mac.update(field);
}

struct CanonicalValue<'a>(&'a Value);

impl Serialize for CanonicalValue<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&CanonicalValue(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let sorted: BTreeMap<&str, CanonicalValue<'_>> = map
                    .iter()
                    .map(|(k, v)| (k.as_str(), CanonicalValue(v)))
                    .collect();
                sorted.serialize(serializer)
            }
            other => other.serialize(serializer),
        }
    }
}

fn serialize_canonical(value: &Value) -> Vec<u8> {
    serde_json::to_vec(&CanonicalValue(value))
        .expect("serializing serde_json::Value into a Vec<u8> is infallible")
}

fn decode_nibble(byte: u8, offset: usize) -> Result<u8, WireError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(WireError::InvalidHex(format!(
            "invalid hex byte 0x{other:02x} at offset {offset}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn direction_metadata_and_serde_roundtrip() {
        assert_eq!(Direction::ClientToServer.as_str(), "client_to_server");
        assert_eq!(Direction::ServerToClient.as_str(), "server_to_client");
        assert_eq!(
            Direction::ClientToServer.info_label(),
            b"ipc-wire-guard/v1/client->server"
        );
        assert_eq!(
            Direction::ServerToClient.info_label(),
            b"ipc-wire-guard/v1/server->client"
        );
        assert_eq!(
            Direction::ClientToServer.opposite(),
            Direction::ServerToClient
        );
        assert_eq!(
            Direction::ServerToClient.opposite(),
            Direction::ClientToServer
        );

        let serialized = serde_json::to_string(&Direction::ClientToServer).unwrap();
        assert_eq!(serialized, "\"client_to_server\"");
        let parsed: Direction = serde_json::from_str(&serialized).unwrap();
        assert_eq!(parsed, Direction::ClientToServer);
    }

    #[test]
    fn debug_output_redacts_secret_and_directional_keys() {
        let secret = SessionSecret::from_bytes([0xab; 32]);
        let secret_hex = secret.to_hex();
        let keys = derive_directional_keys(&secret, "session-redact-check");

        let secret_dbg = format!("{secret:?}");
        let secret_pretty = format!("{secret:#?}");
        assert_eq!(secret_dbg, "SessionSecret([REDACTED])");
        assert_eq!(secret_pretty, "SessionSecret([REDACTED])");
        assert!(!secret_dbg.contains(&secret_hex[..8]));

        let keys_dbg = format!("{keys:?}");
        let keys_pretty = format!("{keys:#?}");
        assert_eq!(keys_dbg, "DirectionalKeys([REDACTED])");
        assert_eq!(keys_pretty, "DirectionalKeys([REDACTED])");
        assert!(!keys_dbg.contains(&encode_hex(keys.key_for(Direction::ClientToServer))[..8]));
        assert!(!keys_dbg.contains(&encode_hex(keys.key_for(Direction::ServerToClient))[..8]));
    }

    #[test]
    fn hex_roundtrip_and_secret_parsing() {
        let all_bytes: Vec<u8> = (0..=u8::MAX).collect();
        let encoded = encode_hex(&all_bytes);
        assert_eq!(encoded.len(), 512);
        assert_eq!(decode_hex(&encoded).unwrap(), all_bytes);
        assert_eq!(
            decode_hex(&encoded.to_ascii_uppercase()).unwrap(),
            all_bytes
        );
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());

        assert!(matches!(decode_hex("abc"), Err(WireError::InvalidHex(_))));
        assert!(matches!(decode_hex("zzzz"), Err(WireError::InvalidHex(_))));

        let secret = SessionSecret::from_bytes([0x42; 32]);
        let parsed = SessionSecret::from_hex(&secret.to_hex().to_ascii_uppercase()).unwrap();
        assert_eq!(parsed.as_bytes(), secret.as_bytes());

        assert_eq!(
            SessionSecret::from_hex("aabb").unwrap_err(),
            WireError::InvalidSecretLength(2)
        );
        assert!(matches!(
            SessionSecret::from_hex("not-hex!"),
            Err(WireError::InvalidHex(_))
        ));
    }

    #[test]
    fn csprng_helpers_produce_valid_distinct_values() {
        let s1 = generate_shared_secret().unwrap();
        let s2 = generate_shared_secret().unwrap();
        assert_ne!(s1.as_bytes(), &[0u8; 32]);
        assert_ne!(s1.as_bytes(), s2.as_bytes());

        let id1 = generate_session_id().unwrap();
        let id2 = generate_session_id().unwrap();
        assert_eq!(id1.len(), 32);
        assert!(id1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(decode_hex(&id1).unwrap().len(), 16);
        assert_ne!(id1, id2);
    }

    #[test]
    fn hkdf_domain_separation_isolates_directions_sessions_and_secrets() {
        let secret_a = SessionSecret::from_bytes([0x11; 32]);
        let secret_b = SessionSecret::from_bytes([0x22; 32]);

        let keys_s1 = derive_directional_keys(&secret_a, "session-1");
        let keys_s1_again = derive_directional_keys(&secret_a, "session-1");
        let keys_s2 = derive_directional_keys(&secret_a, "session-2");
        let keys_other_secret = derive_directional_keys(&secret_b, "session-1");

        assert_eq!(
            keys_s1.key_for(Direction::ClientToServer),
            keys_s1_again.key_for(Direction::ClientToServer)
        );
        assert_ne!(
            keys_s1.key_for(Direction::ClientToServer),
            keys_s1.key_for(Direction::ServerToClient)
        );
        assert_ne!(
            keys_s1.key_for(Direction::ClientToServer),
            keys_s2.key_for(Direction::ClientToServer)
        );
        assert_ne!(
            keys_s1.key_for(Direction::ClientToServer),
            keys_other_secret.key_for(Direction::ClientToServer)
        );
    }

    #[test]
    fn canonical_json_normalizes_object_keys_only() {
        let a = json!({
            "z": 1,
            "a": [{"b": true, "a": null}, {"y": "hi", "x": 2}],
            "m": {"d": 4, "c": 3}
        });
        let b = json!({
            "m": {"c": 3, "d": 4},
            "a": [{"a": null, "b": true}, {"x": 2, "y": "hi"}],
            "z": 1
        });
        let reordered_array = json!({
            "m": {"c": 3, "d": 4},
            "a": [{"x": 2, "y": "hi"}, {"a": null, "b": true}],
            "z": 1
        });
        let changed_type = json!({
            "m": {"c": 3, "d": 4},
            "a": [{"a": null, "b": true}, {"x": 2, "y": "hi"}],
            "z": "1"
        });

        assert_eq!(canonical_json_bytes(&a), canonical_json_bytes(&b));
        assert_ne!(
            canonical_json_bytes(&a),
            canonical_json_bytes(&reordered_array)
        );
        assert_ne!(
            canonical_json_bytes(&a),
            canonical_json_bytes(&changed_type)
        );
    }

    #[test]
    fn mac_blocks_reflection_and_header_tampering() {
        let secret = SessionSecret::from_bytes([0x7f; 32]);
        let keys = derive_directional_keys(&secret, "sess-42");
        let payload = json!({"b": [1, 2], "a": {"y": true, "x": "ok"}});
        let reordered = json!({"a": {"x": "ok", "y": true}, "b": [1, 2]});

        let tag = sign_frame_mac(
            &keys,
            Direction::ClientToServer,
            1,
            "sess-42",
            7,
            "status",
            &payload,
        );
        assert_eq!(tag.len(), 64);
        assert!(tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        assert_eq!(
            verify_frame_mac(
                &keys,
                Direction::ClientToServer,
                1,
                "sess-42",
                7,
                "status",
                &reordered,
                &tag,
            ),
            Ok(())
        );

        let tampered_cases = [
            (Direction::ServerToClient, 1, "sess-42", 7, "status"),
            (Direction::ClientToServer, 2, "sess-42", 7, "status"),
            (Direction::ClientToServer, 1, "sess-99", 7, "status"),
            (Direction::ClientToServer, 1, "sess-42", 8, "status"),
            (Direction::ClientToServer, 1, "sess-42", 7, "other"),
        ];
        for (dir, ver, sid, seq, kind) in tampered_cases {
            assert_eq!(
                verify_frame_mac(&keys, dir, ver, sid, seq, kind, &payload, &tag),
                Err(WireError::MacMismatch)
            );
        }

        let tampered_payload = json!({"b": [1, 3], "a": {"y": true, "x": "ok"}});
        assert_eq!(
            verify_frame_mac(
                &keys,
                Direction::ClientToServer,
                1,
                "sess-42",
                7,
                "status",
                &tampered_payload,
                &tag,
            ),
            Err(WireError::MacMismatch)
        );
    }

    #[test]
    fn mac_rejects_bit_flip_and_malformed_tags() {
        let secret = SessionSecret::from_bytes([0x7f; 32]);
        let keys = derive_directional_keys(&secret, "sess-42");
        let payload = json!({"ok": true});
        let tag = sign_frame_mac(
            &keys,
            Direction::ClientToServer,
            1,
            "sess-42",
            1,
            "ping",
            &payload,
        );

        let mut flipped = decode_hex(&tag).unwrap();
        flipped[0] ^= 0x01;
        let flipped_hex = encode_hex(&flipped);

        for bad_tag in [flipped_hex.as_str(), "deadbeef", "not-hex", ""] {
            assert_eq!(
                verify_frame_mac(
                    &keys,
                    Direction::ClientToServer,
                    1,
                    "sess-42",
                    1,
                    "ping",
                    &payload,
                    bad_tag,
                ),
                Err(WireError::MacMismatch)
            );
        }
    }
}
