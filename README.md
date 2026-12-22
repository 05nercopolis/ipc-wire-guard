# ipc-wire-guard

[![CI](https://github.com/05nercopolis/ipc-wire-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/05nercopolis/ipc-wire-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Replay-proof, reflection-proof, direction-authenticated local `NDJSON` `IPC` framing protocol in pure safe Rust (`edition = "2024"`, `unsafe_code = "deny"`).

Built to harden local daemon-to-UI, sidecar, and worker pipes (stdio, named pipes, Unix domain sockets) against frame spoofing, replay, gaps, direction reflection, cross-session frame transplants, unknown-field smuggling, and oversized-frame `DoS`.

## Wire Format Specification

Each frame is transmitted as a single compact `NDJSON` line (no embedded `\n` or `\r`; verification accepts an optional single trailing `\n` or `\r\n`):

```json
{
  "v": 1,
  "session_id": "9f8c2a1b4d6e7f0123456789abcdef01",
  "seq": 1,
  "kind": "ping",
  "payload": {"a": 1, "b": true},
  "mac": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

| Field | Type | Constraints |
|---|---|---|
| `v` | `u8` | Protocol version; pinned to `1` (`PROTOCOL_VERSION`). |
| `session_id` | `string` | Non-empty printable ASCII without whitespace (`0x21..=0x7E`). |
| `seq` | `u64` | Strictly monotonic 1-based counter per traffic direction (`>= 1`). |
| `kind` | `string` | Non-empty application message type validated against `MessagePolicy`. |
| `payload` | `JSON` | Any valid JSON value; canonicalized recursively by sorted object keys for MAC computation. |
| `mac` | `string` | Lowercase 64-character hex-encoded `HMAC-SHA256` tag. |

Unknown top-level fields are unconditionally rejected via `#[serde(deny_unknown_fields)]` and mirrored by `additionalProperties: false` in the exported JSON Schema Draft 2020-12 document.

### HKDF-SHA256 Directional Key Derivation

From a 32-byte OS-CSPRNG shared `SessionSecret` and a per-channel `session_id`, both endpoints derive two independent 32-byte `HMAC-SHA256` subkeys using `HKDF-SHA256`:

```text
PRK = HKDF-Extract(salt = session_id.as_bytes(), IKM = session_secret[0..32])

K_c2s = HKDF-Expand(PRK, info = b"ipc-wire-guard/v1/client->server", L = 32)
K_s2c = HKDF-Expand(PRK, info = b"ipc-wire-guard/v1/server->client", L = 32)
```

- `client_to_server` frames are signed and verified exclusively with `K_c2s`.
- `server_to_client` frames are signed and verified exclusively with `K_s2c`.

### MAC Transcript Layout

`mac` is computed as `hex(HMAC-SHA256(K_dir, transcript))` where every field is framed with an 8-byte big-endian unsigned byte length prefix (`u64::to_be_bytes`) to eliminate canonicalization ambiguity:

```text
transcript =
    len64_be(1)                 || [v]
 || len64_be(len(info_label))   || info_label
 || len64_be(len(session_id))   || session_id.as_bytes()
 || len64_be(8)                 || seq.to_be_bytes()
 || len64_be(len(kind))         || kind.as_bytes()
 || len64_be(len(canon_payload))|| canonical_json_bytes(payload)
```

`canonical_json_bytes` recursively sorts every JSON object's keys via `BTreeMap` while preserving array ordering and primitive types. Tag verification runs in constant time via `subtle::ConstantTimeEq`.

## Security Guarantees

| Threat | Defense Mechanism | Enforcement Behavior |
|---|---|---|
| **Replay (`seq < expected`)** | Strictly monotonic 1-based inbound sequence counter | Returns `WireError::SequenceMismatch`; does not advance `expected_recv_seq` |
| **Sequence Gap / Reorder (`seq > expected`)** | Exact next-sequence check (`frame.seq == expected_recv_seq`) | Returns `WireError::SequenceMismatch`; preserves state for valid next frame |
| **Direction Reflection** | Distinct `HKDF-SHA256` subkeys + direction `info_label` in MAC transcript | Feeding an endpoint's own frame back fails with `WireError::MacMismatch` |
| **Cross-Session Transplant** | `session_id` checked on wire, used as `HKDF` salt, and bound in MAC transcript | Original frame fails `WireError::SessionMismatch`; forged `session_id` fails `WireError::MacMismatch` |
| **Unknown-Field Smuggling** | `#[serde(deny_unknown_fields)]` + Draft 2020-12 `additionalProperties: false` | Any injected top-level property fails with `WireError::InvalidJson` |
| **Oversized-Frame DoS & Line Injection** | Pre-parse byte-length check (`max_frame_bytes`, default 64 KiB) + newline scan | Oversized lines fail `WireError::FrameTooLarge` before `serde_json`; embedded `\n`/`\r` fails `WireError::EmbeddedNewline` |
| **Directional Privilege Escalation** | Per-direction `MessagePolicy` kind allowlists | Disallowed kinds rejected on both `seal_ndjson` and `verify_ndjson` with `WireError::DisallowedKind` |
| **Key Material Exposure** | `ZeroizeOnDrop` and redacted `Debug` on `SessionSecret` and `DirectionalKeys` | Keys are wiped on drop and formatted as `[REDACTED]` |

> **Scope note:** `ipc-wire-guard` provides message authenticity, integrity, directional isolation, and replay protection—not payload confidentiality. Combine with OS pipe/socket ACLs or an AEAD layer if confidentiality against same-user observers is required.

## CLI Quick Start

Build or install the `ipc-wire-guard` binary:

```bash
cargo build --release
```

Generate a fresh 256-bit secret and 128-bit session ID:

```bash
ipc-wire-guard keygen
# {"secret":"<64-hex>","session_id":"<32-hex>"}
```

Sign a `client_to_server` frame at sequence `1`:

```bash
LINE=$(ipc-wire-guard sign \
  --secret "$SECRET" \
  --session "$SESSION_ID" \
  --direction client_to_server \
  --seq 1 \
  --kind ping \
  --payload '{"b":2,"a":1}')
```

Verify the frame with directional allowlist and exact expected sequence:

```bash
ipc-wire-guard verify \
  --secret "$SECRET" \
  --session "$SESSION_ID" \
  --direction client_to_server \
  --expected-seq 1 \
  --allow-kind ping \
  --max-bytes 65536 \
  --line "$LINE"
# {"frame":{...},"valid":true}  (exit 0)
```

Export the strict JSON Schema Draft 2020-12 contract:

```bash
ipc-wire-guard schema
```

Exit codes: `0` on success / valid frame, `1` on verification failure (`{"valid":false,"error":"..."}`) or CSPRNG error, `2` on invalid CLI arguments or unknown subcommand.

## Rust Library Usage

```rust
use ipc_wire_guard::{
    ChannelEndpoint, MessagePolicy, generate_session_id, generate_shared_secret,
};
use serde_json::json;

fn main() -> Result<(), ipc_wire_guard::WireError> {
    let secret = generate_shared_secret()?;
    let session_id = generate_session_id()?;

    let policy = MessagePolicy::new()
        .with_max_frame_bytes(16 * 1024)
        .allow_client_to_server(["request", "heartbeat"])
        .allow_server_to_client(["response", "event"]);

    let mut client = ChannelEndpoint::new_client(&session_id, &secret, policy.clone())?;
    let mut server = ChannelEndpoint::new_server(&session_id, &secret, policy)?;

    let wire_line = client.seal_ndjson("request", json!({"action": "status"}))?;
    let verified = server.verify_ndjson(&wire_line)?;
    assert_eq!(verified.seq, 1);
    assert_eq!(verified.kind, "request");

    let reply_line = server.seal_ndjson("response", json!({"ok": true}))?;
    let reply = client.verify_ndjson(&reply_line)?;
    assert_eq!(reply.seq, 1);
    assert_eq!(reply.payload, json!({"ok": true}));
    Ok(())
}
```

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
```

## Security & License

- Threat model and vulnerability disclosure policy: [SECURITY.md](SECURITY.md)
- License: [MIT](LICENSE)
