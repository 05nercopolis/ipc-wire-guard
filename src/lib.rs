//! Replay-proof, reflection-proof, direction-authenticated local `NDJSON` `IPC` framing
//! protocol in pure safe Rust (`unsafe_code = "deny"`).
//!
//! Defends local daemon-to-UI and sidecar pipes against reflection, replay, sequence gaps,
//! cross-session frame transplants, unknown-field smuggling, and oversized-frame `DoS`:
//! 1. [`crypto`]: `HKDF-SHA256` directional subkeys (`client->server` vs `server->client`),
//!    `ZeroizeOnDrop` key material, canonical payload hashing, and constant-time `HMAC-SHA256`.
//! 2. [`policy`]: Per-direction message-kind allowlists and hard maximum frame byte budgets.
//! 3. [`session`]: Stateful [`ChannelEndpoint`] enforcing protocol version `1`, `session_id`,
//!    strictly monotonic `seq`, `#[serde(deny_unknown_fields)]`, and `NDJSON` framing.
//! 4. [`schema`]: `JSON` Schema Draft 2020-12 export for cross-language wire validation.

pub mod crypto;
pub mod policy;
pub mod schema;
pub mod session;

use thiserror::Error;

pub use crypto::{
    Direction, DirectionalKeys, SessionSecret, canonical_json_bytes, decode_hex,
    derive_directional_keys, encode_hex, generate_session_id, generate_shared_secret,
    sign_frame_mac, verify_frame_mac,
};
pub use policy::{DEFAULT_MAX_FRAME_BYTES, MessagePolicy};
pub use schema::wire_frame_json_schema;
pub use session::{ChannelEndpoint, PROTOCOL_VERSION, WireFrame};

/// Errors returned while constructing, signing, framing, or verifying `IPC` wire frames.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    #[error("OS CSPRNG unavailable: {0}")]
    RandomFailed(String),
    #[error("invalid secret key length (expected 32 bytes, got {0})")]
    InvalidSecretLength(usize),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid session_id: must be non-empty printable ASCII without whitespace")]
    InvalidSessionId,
    #[error("frame size {actual} bytes exceeds maximum {max} bytes")]
    FrameTooLarge { actual: usize, max: usize },
    #[error("NDJSON frame contains embedded newline")]
    EmbeddedNewline,
    #[error("malformed frame JSON: {0}")]
    InvalidJson(String),
    #[error("unsupported protocol version {0} (expected 1)")]
    UnsupportedVersion(u8),
    #[error("session_id mismatch")]
    SessionMismatch,
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("sequence counter exhausted")]
    SequenceExhausted,
    #[error("message kind `{kind}` is not permitted in direction `{direction}`")]
    DisallowedKind {
        kind: String,
        direction: &'static str,
    },
    #[error("HMAC authentication failed (tampered, wrong key, or reflected frame)")]
    MacMismatch,
}
