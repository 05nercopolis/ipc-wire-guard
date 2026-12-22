# Security Policy

## Defensive Scope

`ipc-wire-guard` is a purely defensive cryptographic framing library and CLI designed to authenticate and harden local `IPC` pipes (`NDJSON` over stdio, named pipes, or Unix domain sockets) between desktop agents, daemons, and UI processes.

## Supported Versions

| Version | Supported |
|---|---|
| `0.1.x` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

To report a cryptographic verification flaw, key-derivation domain-separation bug, replay/reflection bypass, sequence-counter edge case, or parser DoS:

1. Submit a private report via **Security -> Advisories -> Report a vulnerability** on `05nercopolis/ipc-wire-guard`.
2. Include the affected commit/version, minimal reproducing frame or Rust test, expected error, and actual behavior.

### Response Targets

- **Acknowledgement:** within 48 hours.
- **Triage:** within 7 calendar days.
- **Patch & regression test:** target within 30 calendar days.

## Threat Model (STRIDE Summary)

| Threat | Local IPC Attack Vector | `ipc-wire-guard` Control | Caller Responsibility |
|---|---|---|---|
| **Spoofing** | Rogue local process injecting unsigned frames over pipe/socket | `HMAC-SHA256` with 32-byte OS CSPRNG shared secret | Deliver the ephemeral session secret over an inherited pipe/ACL-restricted channel |
| **Tampering** | Modifying payload fields, `kind`, `seq`, or injecting unknown JSON keys | Canonical key-sorted length-prefixed MAC input + `#[serde(deny_unknown_fields)]` | Validate application-level payload semantics after wire authentication |
| **Repudiation / Replay** | Replaying an old `allow` frame, reflecting a peer's own frame back, or transplanting across sessions | `HKDF-SHA256` directional subkeys + random `session_id` + strictly monotonic `seq` (no gaps, no replays) | Bind each new process/pipe connection to a fresh secret and `session_id` |
| **Information Disclosure** | Secret key material lingering in process memory | `ZeroizeOnDrop` on `SessionSecret` and `DirectionalKeys` | Note: `ipc-wire-guard` provides integrity/authenticity, not transport encryption; use OS pipe ACLs or AEAD if confidentiality against same-user observers is required |
| **Denial of Service** | Giant `NDJSON` lines exhausting memory before parsing | Hard `max_frame_bytes` byte-length check before `serde_json` deserialization | Apply read timeouts and per-connection frame rate limits |
| **Elevation of Privilege** | Compromised UI process invoking daemon-only control verbs | Per-direction `MessagePolicy` allowlists enforced before returning verified frames | Run UI and privileged/action processes with distinct directional allowlists |
