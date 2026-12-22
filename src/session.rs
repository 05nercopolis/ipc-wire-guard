//! Stateful `NDJSON` `IPC` channel endpoint and stateless single-frame framing helpers.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::WireError;
use crate::crypto::{
    Direction, DirectionalKeys, SessionSecret, derive_directional_keys, sign_frame_mac,
    verify_frame_mac,
};
use crate::policy::MessagePolicy;

/// Wire protocol version enforced by [`ChannelEndpoint`], [`seal_stateless`], and
/// [`verify_stateless`].
pub const PROTOCOL_VERSION: u8 = 1;

/// Authenticated `NDJSON` wire frame exchanged over a local `IPC` channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireFrame {
    /// Protocol version (must equal [`PROTOCOL_VERSION`]).
    pub v: u8,
    /// Session identifier binding this frame to a specific channel instance.
    pub session_id: String,
    /// Strictly monotonic 1-based sequence counter within the frame's direction.
    pub seq: u64,
    /// Application message kind validated against [`MessagePolicy`].
    pub kind: String,
    /// Arbitrary `JSON` payload authenticated via canonical serialization.
    pub payload: Value,
    /// Lowercase 64-character hex-encoded `HMAC-SHA256` authentication tag.
    pub mac: String,
}

/// Stateful endpoint for a bidirectional, replay-proof, reflection-proof `NDJSON` `IPC` channel.
///
/// Tracks independent monotonic sequence counters for outbound (`next_send_seq`) and inbound
/// (`expected_recv_seq`) traffic, derives distinct `HKDF-SHA256` directional subkeys, and only
/// advances sequence state after all framing, policy, and `HMAC-SHA256` checks succeed.
#[derive(Debug)]
pub struct ChannelEndpoint {
    send_dir: Direction,
    recv_dir: Direction,
    session_id: String,
    keys: DirectionalKeys,
    policy: MessagePolicy,
    next_send_seq: u64,
    expected_recv_seq: u64,
}

impl ChannelEndpoint {
    /// Creates a new channel endpoint with the given outbound [`Direction`].
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidSessionId`] if `session_id` is empty or contains any byte
    /// outside printable non-whitespace `ASCII` (`0x21..=0x7E`).
    pub fn new(
        send_dir: Direction,
        session_id: impl Into<String>,
        secret: &SessionSecret,
        policy: MessagePolicy,
    ) -> Result<Self, WireError> {
        let session_id = session_id.into();
        validate_session_id(&session_id)?;
        let keys = derive_directional_keys(secret, &session_id);
        Ok(Self {
            send_dir,
            recv_dir: send_dir.opposite(),
            session_id,
            keys,
            policy,
            next_send_seq: 1,
            expected_recv_seq: 1,
        })
    }

    /// Creates a client-side endpoint (`send_dir = Direction::ClientToServer`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidSessionId`] if `session_id` is empty or contains invalid bytes.
    pub fn new_client(
        session_id: impl Into<String>,
        secret: &SessionSecret,
        policy: MessagePolicy,
    ) -> Result<Self, WireError> {
        Self::new(Direction::ClientToServer, session_id, secret, policy)
    }

    /// Creates a server-side endpoint (`send_dir = Direction::ServerToClient`).
    ///
    /// # Errors
    ///
    /// Returns [`WireError::InvalidSessionId`] if `session_id` is empty or contains invalid bytes.
    pub fn new_server(
        session_id: impl Into<String>,
        secret: &SessionSecret,
        policy: MessagePolicy,
    ) -> Result<Self, WireError> {
        Self::new(Direction::ServerToClient, session_id, secret, policy)
    }

    /// Returns the validated `session_id` bound to this endpoint.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the next outbound sequence number (`0` indicates the counter is exhausted).
    #[must_use]
    pub const fn next_send_seq(&self) -> u64 {
        self.next_send_seq
    }

    /// Returns the next expected inbound sequence number (`0` indicates the counter is exhausted).
    #[must_use]
    pub const fn expected_recv_seq(&self) -> u64 {
        self.expected_recv_seq
    }

    /// Authenticates and serializes an outbound message as a single-line `NDJSON` frame
    /// without a trailing newline.
    ///
    /// The outbound sequence counter only advances if policy, serialization, newline, and
    /// `max_frame_bytes` checks all pass.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::DisallowedKind`] if `kind` is not allowed in the outbound direction,
    /// [`WireError::SequenceExhausted`] if the outbound sequence counter is exhausted,
    /// [`WireError::InvalidJson`] if serialization fails, [`WireError::EmbeddedNewline`] if the
    /// serialized frame contains `\n` or `\r`, or [`WireError::FrameTooLarge`] if the serialized
    /// line exceeds the policy byte budget.
    pub fn seal_ndjson(&mut self, kind: &str, payload: Value) -> Result<String, WireError> {
        self.policy.check_kind(self.send_dir, kind)?;
        let seq = self.next_send_seq;
        let line = seal_with_keys(
            &self.keys,
            &self.session_id,
            self.send_dir,
            seq,
            kind,
            payload,
            self.policy.max_frame_bytes(),
        )?;
        self.next_send_seq = seq.checked_add(1).unwrap_or(0);
        Ok(line)
    }

    /// Parses and verifies an inbound `NDJSON` wire frame.
    ///
    /// Accepts an optional single trailing `\n` or `\r\n`, rejects embedded newlines and
    /// oversized lines before `JSON` deserialization, validates protocol version, `session_id`,
    /// directional message policy, exact sequence number, and `HMAC-SHA256` tag, and advances
    /// `expected_recv_seq` only if every check passes.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] if any framing, size, schema, version, session, policy, sequence,
    /// or `HMAC-SHA256` verification check fails.
    pub fn verify_ndjson(&mut self, raw_line: &str) -> Result<WireFrame, WireError> {
        let frame = verify_with_keys(
            &self.keys,
            &self.session_id,
            self.recv_dir,
            self.expected_recv_seq,
            &self.policy,
            raw_line,
        )?;
        self.expected_recv_seq = self.expected_recv_seq.checked_add(1).unwrap_or(0);
        Ok(frame)
    }
}

/// Seals a single `NDJSON` wire frame at an explicit sequence number without endpoint state.
///
/// # Errors
///
/// Returns [`WireError`] if `session_id` is invalid, `kind` violates `policy`, `seq` is `0`,
/// serialization fails, an embedded newline is present, or the encoded frame exceeds
/// `policy.max_frame_bytes()`.
pub fn seal_stateless(
    secret: &SessionSecret,
    session_id: &str,
    send_dir: Direction,
    seq: u64,
    kind: &str,
    payload: Value,
    policy: &MessagePolicy,
) -> Result<String, WireError> {
    validate_session_id(session_id)?;
    policy.check_kind(send_dir, kind)?;
    let keys = derive_directional_keys(secret, session_id);
    seal_with_keys(
        &keys,
        session_id,
        send_dir,
        seq,
        kind,
        payload,
        policy.max_frame_bytes(),
    )
}

/// Verifies a single `NDJSON` wire frame without maintaining stateful endpoint counters.
///
/// Enforces identical framing, byte-budget, schema, version, `session_id`, directional
/// [`MessagePolicy`], sequence, and `HMAC-SHA256` checks as [`ChannelEndpoint::verify_ndjson`].
///
/// # Errors
///
/// Returns [`WireError`] if `session_id` is invalid or any framing, size, schema, version,
/// session, policy, sequence, or `HMAC-SHA256` check fails.
pub fn verify_stateless(
    secret: &SessionSecret,
    session_id: &str,
    recv_dir: Direction,
    expected_seq: u64,
    policy: &MessagePolicy,
    raw_line: &str,
) -> Result<WireFrame, WireError> {
    validate_session_id(session_id)?;
    let keys = derive_directional_keys(secret, session_id);
    verify_with_keys(&keys, session_id, recv_dir, expected_seq, policy, raw_line)
}

/// Validates that `session_id` is non-empty printable `ASCII` without whitespace (`0x21..=0x7E`).
fn validate_session_id(session_id: &str) -> Result<(), WireError> {
    if !session_id.is_empty() && session_id.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        Ok(())
    } else {
        Err(WireError::InvalidSessionId)
    }
}

/// Strips a single optional trailing `\n` (and preceding `\r`) and rejects any remaining
/// newline or carriage return bytes.
fn strip_ndjson_line(raw_line: &str) -> Result<&str, WireError> {
    let stripped = match raw_line.strip_suffix('\n') {
        Some(without_lf) => without_lf.strip_suffix('\r').unwrap_or(without_lf),
        None => raw_line,
    };
    if stripped.contains(['\n', '\r']) {
        return Err(WireError::EmbeddedNewline);
    }
    Ok(stripped)
}

fn seal_with_keys(
    keys: &DirectionalKeys,
    session_id: &str,
    send_dir: Direction,
    seq: u64,
    kind: &str,
    payload: Value,
    max_frame_bytes: usize,
) -> Result<String, WireError> {
    if seq == 0 {
        return Err(WireError::SequenceExhausted);
    }
    let mac = sign_frame_mac(
        keys,
        send_dir,
        PROTOCOL_VERSION,
        session_id,
        seq,
        kind,
        &payload,
    );
    let frame = WireFrame {
        v: PROTOCOL_VERSION,
        session_id: session_id.to_owned(),
        seq,
        kind: kind.to_owned(),
        payload,
        mac,
    };
    let line =
        serde_json::to_string(&frame).map_err(|err| WireError::InvalidJson(err.to_string()))?;
    if line.contains(['\n', '\r']) {
        return Err(WireError::EmbeddedNewline);
    }
    if line.len() > max_frame_bytes {
        return Err(WireError::FrameTooLarge {
            actual: line.len(),
            max: max_frame_bytes,
        });
    }
    Ok(line)
}

fn verify_with_keys(
    keys: &DirectionalKeys,
    session_id: &str,
    recv_dir: Direction,
    expected_seq: u64,
    policy: &MessagePolicy,
    raw_line: &str,
) -> Result<WireFrame, WireError> {
    let line = strip_ndjson_line(raw_line)?;
    let max = policy.max_frame_bytes();
    if line.len() > max {
        return Err(WireError::FrameTooLarge {
            actual: line.len(),
            max,
        });
    }
    let frame: WireFrame =
        serde_json::from_str(line).map_err(|err| WireError::InvalidJson(err.to_string()))?;
    if frame.v != PROTOCOL_VERSION {
        return Err(WireError::UnsupportedVersion(frame.v));
    }
    if frame.session_id != session_id {
        return Err(WireError::SessionMismatch);
    }
    policy.check_kind(recv_dir, &frame.kind)?;
    if expected_seq == 0 {
        return Err(WireError::SequenceExhausted);
    }
    if frame.seq != expected_seq {
        return Err(WireError::SequenceMismatch {
            expected: expected_seq,
            got: frame.seq,
        });
    }
    verify_frame_mac(
        keys,
        recv_dir,
        frame.v,
        &frame.session_id,
        frame.seq,
        &frame.kind,
        &frame.payload,
        &frame.mac,
    )?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn test_secret() -> SessionSecret {
        SessionSecret::from_bytes([0x5a; 32])
    }

    #[test]
    fn session_id_validation_rejects_empty_whitespace_and_non_ascii() {
        let secret = test_secret();
        for invalid in [
            "",
            " ",
            "has space",
            "line\nbreak",
            "tab\tid",
            "utf8-\u{00e9}",
        ] {
            assert_eq!(
                ChannelEndpoint::new_client(invalid, &secret, MessagePolicy::new()).unwrap_err(),
                WireError::InvalidSessionId
            );
        }
        let ok =
            ChannelEndpoint::new_client("sess_01-OK!~", &secret, MessagePolicy::new()).unwrap();
        assert_eq!(ok.session_id(), "sess_01-OK!~");
        assert_eq!(ok.next_send_seq(), 1);
        assert_eq!(ok.expected_recv_seq(), 1);
    }

    #[test]
    fn bidirectional_exchange_and_trailing_newline_handling() {
        let secret = test_secret();
        let policy = MessagePolicy::new()
            .allow_client_to_server(["ping", "cmd"])
            .allow_server_to_client(["pong", "evt"]);

        let mut client = ChannelEndpoint::new_client("sess-bi", &secret, policy.clone()).unwrap();
        let mut server = ChannelEndpoint::new_server("sess-bi", &secret, policy).unwrap();

        let c1 = client.seal_ndjson("ping", json!({"n": 1})).unwrap();
        assert_eq!(client.next_send_seq(), 2);
        let f1 = server.verify_ndjson(&format!("{c1}\n")).unwrap();
        assert_eq!(f1.seq, 1);
        assert_eq!(f1.kind, "ping");
        assert_eq!(server.expected_recv_seq(), 2);

        let s1 = server.seal_ndjson("pong", json!({"ok": true})).unwrap();
        let rf1 = client.verify_ndjson(&format!("{s1}\r\n")).unwrap();
        assert_eq!(rf1.seq, 1);
        assert_eq!(rf1.kind, "pong");
        assert_eq!(client.expected_recv_seq(), 2);

        let c2 = client.seal_ndjson("cmd", json!({"op": "sync"})).unwrap();
        let f2 = server.verify_ndjson(&c2).unwrap();
        assert_eq!(f2.seq, 2);
        assert_eq!(server.expected_recv_seq(), 3);
    }

    #[test]
    fn rejects_replay_gaps_reflection_and_preserves_sequence_state() {
        let secret = test_secret();
        let mut client =
            ChannelEndpoint::new_client("sess-sec", &secret, MessagePolicy::new()).unwrap();
        let mut server =
            ChannelEndpoint::new_server("sess-sec", &secret, MessagePolicy::new()).unwrap();

        let line1 = client.seal_ndjson("msg", json!({"i": 1})).unwrap();
        let line2 = client.seal_ndjson("msg", json!({"i": 2})).unwrap();

        // Reflection back to sender fails MAC and does not advance expected_recv_seq.
        assert_eq!(client.verify_ndjson(&line1), Err(WireError::MacMismatch));
        assert_eq!(client.expected_recv_seq(), 1);

        // Sequence gap (2 when expecting 1) fails without advancing expected_recv_seq.
        assert_eq!(
            server.verify_ndjson(&line2),
            Err(WireError::SequenceMismatch {
                expected: 1,
                got: 2
            })
        );
        assert_eq!(server.expected_recv_seq(), 1);

        // Valid seq 1 succeeds, then replaying seq 1 fails.
        assert_eq!(server.verify_ndjson(&line1).unwrap().seq, 1);
        assert_eq!(server.expected_recv_seq(), 2);
        assert_eq!(
            server.verify_ndjson(&line1),
            Err(WireError::SequenceMismatch {
                expected: 2,
                got: 1
            })
        );
        assert_eq!(server.expected_recv_seq(), 2);

        // Seq 2 now succeeds cleanly.
        assert_eq!(server.verify_ndjson(&line2).unwrap().seq, 2);
        assert_eq!(server.expected_recv_seq(), 3);
    }

    #[test]
    fn rejects_embedded_newlines_oversize_unknown_fields_and_wrong_metadata() {
        let secret = test_secret();
        let policy = MessagePolicy::new().with_max_frame_bytes(256);
        let mut client = ChannelEndpoint::new_client("sess-a", &secret, policy.clone()).unwrap();
        let mut server = ChannelEndpoint::new_server("sess-a", &secret, policy).unwrap();

        let valid = client.seal_ndjson("ping", json!({})).unwrap();
        assert_eq!(
            server.verify_ndjson(&format!("{valid}\n\n")),
            Err(WireError::EmbeddedNewline)
        );
        assert_eq!(
            server.verify_ndjson(&format!("{valid}\r")),
            Err(WireError::EmbeddedNewline)
        );
        assert_eq!(
            server.verify_ndjson(&format!("{valid}\n{valid}")),
            Err(WireError::EmbeddedNewline)
        );

        // Oversized malformed payload fails FrameTooLarge BEFORE JSON parsing.
        let giant_garbage = "not-json!".repeat(40);
        assert!(matches!(
            server.verify_ndjson(&giant_garbage),
            Err(WireError::FrameTooLarge { max: 256, .. })
        ));

        // Unknown top-level field smuggling fails InvalidJson via deny_unknown_fields.
        let mut smuggled_map: serde_json::Map<String, Value> =
            serde_json::from_str(&valid).unwrap();
        smuggled_map.insert("admin".to_owned(), json!(true));
        let smuggled = serde_json::to_string(&smuggled_map).unwrap();
        assert!(matches!(
            server.verify_ndjson(&smuggled),
            Err(WireError::InvalidJson(_))
        ));

        // Wrong protocol version and session transplant fail with specific variants.
        let mut parsed: serde_json::Map<String, Value> = serde_json::from_str(&valid).unwrap();
        parsed.insert("v".to_owned(), json!(2));
        let bad_ver = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            server.verify_ndjson(&bad_ver),
            Err(WireError::UnsupportedVersion(2))
        );

        parsed.insert("v".to_owned(), json!(1));
        parsed.insert("session_id".to_owned(), json!("sess-b"));
        let bad_sess = serde_json::to_string(&parsed).unwrap();
        assert_eq!(
            server.verify_ndjson(&bad_sess),
            Err(WireError::SessionMismatch)
        );
        assert_eq!(server.expected_recv_seq(), 1);
    }

    #[test]
    fn failed_seal_never_advances_send_sequence() {
        let secret = test_secret();
        let policy = MessagePolicy::new()
            .with_max_frame_bytes(160)
            .allow_client_to_server(["ok"]);
        let mut client = ChannelEndpoint::new_client("sess-lim", &secret, policy).unwrap();

        assert!(matches!(
            client.seal_ndjson("forbidden", json!({})),
            Err(WireError::DisallowedKind { .. })
        ));
        assert_eq!(client.next_send_seq(), 1);

        assert!(matches!(
            client.seal_ndjson("ok", json!({"blob": "x".repeat(200)})),
            Err(WireError::FrameTooLarge { max: 160, .. })
        ));
        assert_eq!(client.next_send_seq(), 1);

        let frame_line = client.seal_ndjson("ok", json!({})).unwrap();
        let frame: WireFrame = serde_json::from_str(&frame_line).unwrap();
        assert_eq!(frame.seq, 1);
        assert_eq!(client.next_send_seq(), 2);
    }

    #[test]
    fn sequence_exhaustion_blocks_wraparound_to_zero() {
        let secret = test_secret();
        let mut client =
            ChannelEndpoint::new_client("sess-max", &secret, MessagePolicy::new()).unwrap();
        let mut server =
            ChannelEndpoint::new_server("sess-max", &secret, MessagePolicy::new()).unwrap();

        client.next_send_seq = u64::MAX;
        server.expected_recv_seq = u64::MAX;

        let last_line = client.seal_ndjson("fin", json!({})).unwrap();
        assert_eq!(client.next_send_seq(), 0);
        assert_eq!(
            client.seal_ndjson("after", json!({})),
            Err(WireError::SequenceExhausted)
        );

        let last_frame = server.verify_ndjson(&last_line).unwrap();
        assert_eq!(last_frame.seq, u64::MAX);
        assert_eq!(server.expected_recv_seq(), 0);

        let forged_zero = json!({
            "v": 1,
            "session_id": "sess-max",
            "seq": 0,
            "kind": "fin",
            "payload": {},
            "mac": "0".repeat(64)
        })
        .to_string();
        assert_eq!(
            server.verify_ndjson(&forged_zero),
            Err(WireError::SequenceExhausted)
        );
    }

    #[test]
    fn stateless_seal_and_verify_roundtrip() {
        let secret = test_secret();
        let policy = MessagePolicy::new().allow_client_to_server(["status"]);
        let line = seal_stateless(
            &secret,
            "sess-cli",
            Direction::ClientToServer,
            42,
            "status",
            json!({"ready": true}),
            &policy,
        )
        .unwrap();

        let frame = verify_stateless(
            &secret,
            "sess-cli",
            Direction::ClientToServer,
            42,
            &policy,
            &line,
        )
        .unwrap();
        assert_eq!(frame.seq, 42);
        assert_eq!(frame.kind, "status");
        assert_eq!(frame.payload, json!({"ready": true}));

        assert_eq!(
            verify_stateless(
                &secret,
                "sess-cli",
                Direction::ServerToClient,
                42,
                &MessagePolicy::new(),
                &line,
            ),
            Err(WireError::MacMismatch)
        );
    }
}
