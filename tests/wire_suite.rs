//! Integration, adversarial, CLI smoke, and property test suite for `ipc-wire-guard`.

use std::process::{Command, Output};

use ipc_wire_guard::session::{seal_stateless, verify_stateless};
use ipc_wire_guard::{
    ChannelEndpoint, Direction, MessagePolicy, PROTOCOL_VERSION, SessionSecret, WireError,
    decode_hex, encode_hex, wire_frame_json_schema,
};
use proptest::prelude::*;
use serde_json::{Value, json};

const TEST_SESSION_A: &str = "session-alpha-01";
const TEST_SESSION_B: &str = "session-beta-02";

fn test_secret(fill: u8) -> SessionSecret {
    SessionSecret::from_bytes([fill; 32])
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ipc-wire-guard")
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(cli_bin())
        .args(args)
        .output()
        .expect("failed to execute ipc-wire-guard binary")
}

fn parse_json(raw: &str) -> Value {
    serde_json::from_str(raw).expect("expected valid JSON")
}

fn mutate_first_hex_char(mac: &str) -> String {
    let mut chars = mac.chars();
    let first = chars.next().expect("non-empty mac");
    let replacement = if first == '0' { '1' } else { '0' };
    let mut out = String::with_capacity(mac.len());
    out.push(replacement);
    out.push_str(chars.as_str());
    out
}

#[test]
fn bidirectional_happy_path_client_and_server() {
    let secret = test_secret(0x11);
    let mut client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let mut server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();

    assert_eq!(client.session_id(), TEST_SESSION_A);
    assert_eq!(server.session_id(), TEST_SESSION_A);

    let c1 = client.seal_ndjson("ping", json!({"n": 1})).unwrap();
    let c2 = client.seal_ndjson("work", json!({"n": 2})).unwrap();
    let c3 = client.seal_ndjson("done", json!({"n": 3})).unwrap();
    assert_eq!(client.next_send_seq(), 4);

    let f1 = server.verify_ndjson(&c1).unwrap();
    let f2 = server.verify_ndjson(&format!("{c2}\n")).unwrap();
    let f3 = server.verify_ndjson(&format!("{c3}\r\n")).unwrap();
    assert_eq!(server.expected_recv_seq(), 4);

    assert_eq!(f1.v, PROTOCOL_VERSION);
    assert_eq!(f1.seq, 1);
    assert_eq!(f1.kind, "ping");
    assert_eq!(f1.payload, json!({"n": 1}));
    assert_eq!(f1.mac.len(), 64);
    assert_eq!(f2.seq, 2);
    assert_eq!(f3.seq, 3);

    let s1 = server.seal_ndjson("ack", json!({"ok": true})).unwrap();
    let s2 = server.seal_ndjson("event", json!({"code": 200})).unwrap();
    assert_eq!(server.next_send_seq(), 3);

    let sf1 = client.verify_ndjson(&s1).unwrap();
    let sf2 = client.verify_ndjson(&s2).unwrap();
    assert_eq!(client.expected_recv_seq(), 3);
    assert_eq!(sf1.seq, 1);
    assert_eq!(sf1.kind, "ack");
    assert_eq!(sf2.seq, 2);
    assert_eq!(sf2.payload, json!({"code": 200}));
}

#[test]
fn replay_rejection_does_not_advance_expected_seq() {
    let secret = test_secret(0x22);
    let mut client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let mut server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();

    let c1 = client.seal_ndjson("approve", json!({"id": 1})).unwrap();
    let c2 = client.seal_ndjson("approve", json!({"id": 2})).unwrap();

    assert_eq!(server.verify_ndjson(&c1).unwrap().seq, 1);
    assert_eq!(server.expected_recv_seq(), 2);

    assert_eq!(
        server.verify_ndjson(&c1),
        Err(WireError::SequenceMismatch {
            expected: 2,
            got: 1,
        })
    );
    assert_eq!(server.expected_recv_seq(), 2);

    assert_eq!(server.verify_ndjson(&c2).unwrap().seq, 2);
    assert_eq!(server.expected_recv_seq(), 3);
}

#[test]
fn gap_rejection_preserves_state_and_allows_seq_1_afterwards() {
    let secret = test_secret(0x33);
    let mut client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let mut server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();

    let c1 = client.seal_ndjson("step", json!({"step": 1})).unwrap();
    let c2 = client.seal_ndjson("step", json!({"step": 2})).unwrap();

    assert_eq!(
        server.verify_ndjson(&c2),
        Err(WireError::SequenceMismatch {
            expected: 1,
            got: 2,
        })
    );
    assert_eq!(server.expected_recv_seq(), 1);

    assert_eq!(server.verify_ndjson(&c1).unwrap().seq, 1);
    assert_eq!(server.expected_recv_seq(), 2);
    assert_eq!(server.verify_ndjson(&c2).unwrap().seq, 2);
    assert_eq!(server.expected_recv_seq(), 3);
}

#[test]
fn direction_reflection_defense_rejects_reflected_frames() {
    let secret = test_secret(0x44);
    let mut client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let mut server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();

    let client_frame = client.seal_ndjson("cmd", json!({"op": "run"})).unwrap();
    assert_eq!(
        client.verify_ndjson(&client_frame),
        Err(WireError::MacMismatch)
    );
    assert_eq!(client.expected_recv_seq(), 1);

    let server_frame = server.seal_ndjson("cmd", json!({"op": "run"})).unwrap();
    assert_eq!(
        server.verify_ndjson(&server_frame),
        Err(WireError::MacMismatch)
    );
    assert_eq!(server.expected_recv_seq(), 1);
}

#[test]
fn cross_session_transplant_and_forged_session_id_rejected() {
    let shared_secret = test_secret(0x55);
    let mut client_a =
        ChannelEndpoint::new_client(TEST_SESSION_A, &shared_secret, MessagePolicy::new()).unwrap();
    let mut server_b =
        ChannelEndpoint::new_server(TEST_SESSION_B, &shared_secret, MessagePolicy::new()).unwrap();

    let frame_a = client_a.seal_ndjson("hello", json!({"from": "a"})).unwrap();

    assert_eq!(
        server_b.verify_ndjson(&frame_a),
        Err(WireError::SessionMismatch)
    );
    assert_eq!(server_b.expected_recv_seq(), 1);

    let mut forged = parse_json(&frame_a);
    forged["session_id"] = Value::String(TEST_SESSION_B.to_owned());
    let forged_line = serde_json::to_string(&forged).unwrap();

    assert_eq!(
        server_b.verify_ndjson(&forged_line),
        Err(WireError::MacMismatch)
    );
    assert_eq!(server_b.expected_recv_seq(), 1);
}

#[test]
fn unknown_field_smuggling_rejected_including_empty_payload() {
    let secret = test_secret(0x66);
    let mut client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let mut server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();

    for payload in [json!({}), json!({"ok": true})] {
        let valid_line = client.seal_ndjson("ping", payload).unwrap();
        let mut obj = parse_json(&valid_line);
        obj.as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(1));
        let smuggled = serde_json::to_string(&obj).unwrap();

        assert!(matches!(
            server.verify_ndjson(&smuggled),
            Err(WireError::InvalidJson(_))
        ));
        assert_eq!(server.expected_recv_seq(), 1);
    }
}

#[test]
fn per_direction_message_policy_allowlist_enforced() {
    let secret = test_secret(0x77);
    let strict_policy = MessagePolicy::new()
        .allow_client_to_server(["client_req"])
        .allow_server_to_client(["server_evt"]);

    let mut strict_client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, strict_policy.clone()).unwrap();
    let mut strict_server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, strict_policy).unwrap();

    assert_eq!(
        strict_client.seal_ndjson("server_evt", json!({})),
        Err(WireError::DisallowedKind {
            kind: "server_evt".to_owned(),
            direction: "client_to_server",
        })
    );
    assert_eq!(strict_client.next_send_seq(), 1);

    let mut rogue_client =
        ChannelEndpoint::new_client(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let rogue_line = rogue_client.seal_ndjson("server_evt", json!({})).unwrap();
    assert_eq!(
        strict_server.verify_ndjson(&rogue_line),
        Err(WireError::DisallowedKind {
            kind: "server_evt".to_owned(),
            direction: "client_to_server",
        })
    );
    assert_eq!(strict_server.expected_recv_seq(), 1);

    assert_eq!(
        strict_server.seal_ndjson("client_req", json!({})),
        Err(WireError::DisallowedKind {
            kind: "client_req".to_owned(),
            direction: "server_to_client",
        })
    );
    assert_eq!(strict_server.next_send_seq(), 1);

    let mut rogue_server =
        ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
    let rogue_srv_line = rogue_server.seal_ndjson("client_req", json!({})).unwrap();
    assert_eq!(
        strict_client.verify_ndjson(&rogue_srv_line),
        Err(WireError::DisallowedKind {
            kind: "client_req".to_owned(),
            direction: "server_to_client",
        })
    );
    assert_eq!(strict_client.expected_recv_seq(), 1);
}

#[test]
fn oversized_frame_embedded_newline_and_unsupported_version_rejected() {
    let secret = test_secret(0x88);
    let policy = MessagePolicy::new().with_max_frame_bytes(256);
    let mut client = ChannelEndpoint::new_client(TEST_SESSION_A, &secret, policy.clone()).unwrap();
    let mut server = ChannelEndpoint::new_server(TEST_SESSION_A, &secret, policy).unwrap();

    // Invalid JSON exceeding max_frame_bytes must fail with FrameTooLarge BEFORE JSON parsing.
    let malformed_giant = format!("{{not-json:{}", "x".repeat(300));
    assert_eq!(
        server.verify_ndjson(&malformed_giant),
        Err(WireError::FrameTooLarge {
            actual: malformed_giant.len(),
            max: 256,
        })
    );
    assert!(matches!(
        client.seal_ndjson("big", json!({"blob": "a".repeat(300)})),
        Err(WireError::FrameTooLarge { max: 256, .. })
    ));
    assert_eq!(client.next_send_seq(), 1);

    let valid = client.seal_ndjson("ping", json!({})).unwrap();
    assert_eq!(
        server.verify_ndjson(&format!("{valid}\n{valid}")),
        Err(WireError::EmbeddedNewline)
    );
    assert_eq!(
        server.verify_ndjson(&format!("{valid}\r{valid}")),
        Err(WireError::EmbeddedNewline)
    );

    let mut wrong_version = parse_json(&valid);
    wrong_version["v"] = json!(2);
    let wrong_version_line = serde_json::to_string(&wrong_version).unwrap();
    assert_eq!(
        server.verify_ndjson(&wrong_version_line),
        Err(WireError::UnsupportedVersion(2))
    );
    assert_eq!(server.expected_recv_seq(), 1);
}

#[test]
fn canonical_json_invariance_and_field_tampering_detection() {
    let secret = test_secret(0x99);
    let policy = MessagePolicy::new();
    let mut client = ChannelEndpoint::new_client(TEST_SESSION_A, &secret, policy.clone()).unwrap();
    let mut server = ChannelEndpoint::new_server(TEST_SESSION_A, &secret, policy.clone()).unwrap();

    let line1 = client
        .seal_ndjson(
            "nested",
            json!({"z": 1, "a": [{"d": 4, "c": 3}, {"y": "hi", "x": true}]}),
        )
        .unwrap();
    let parsed1 = parse_json(&line1);
    let mac1 = parsed1["mac"].as_str().unwrap().to_owned();
    let reordered = format!(
        r#"{{"v":1,"session_id":"{TEST_SESSION_A}","seq":1,"kind":"nested","payload":{{"a":[{{"c":3,"d":4}},{{"x":true,"y":"hi"}}],"z":1}},"mac":"{mac1}"}}"#
    );
    assert_eq!(server.verify_ndjson(&reordered).unwrap().seq, 1);

    let line2 = client
        .seal_ndjson("alpha", json!({"n": 7, "msg": "ok"}))
        .unwrap();
    let base = parse_json(&line2);

    let mut bad_payload = base.clone();
    bad_payload["payload"]["n"] = json!(8);
    assert_eq!(
        server.verify_ndjson(&serde_json::to_string(&bad_payload).unwrap()),
        Err(WireError::MacMismatch)
    );

    let mut bad_kind = base.clone();
    bad_kind["kind"] = json!("beta");
    assert_eq!(
        server.verify_ndjson(&serde_json::to_string(&bad_kind).unwrap()),
        Err(WireError::MacMismatch)
    );

    let mut bad_seq = base.clone();
    bad_seq["seq"] = json!(3);
    let bad_seq_line = serde_json::to_string(&bad_seq).unwrap();
    assert_eq!(
        verify_stateless(
            &secret,
            TEST_SESSION_A,
            Direction::ClientToServer,
            3,
            &policy,
            &bad_seq_line,
        ),
        Err(WireError::MacMismatch)
    );

    let mut bad_mac = base;
    let mutated_mac = mutate_first_hex_char(bad_mac["mac"].as_str().unwrap());
    bad_mac["mac"] = Value::String(mutated_mac);
    assert_eq!(
        server.verify_ndjson(&serde_json::to_string(&bad_mac).unwrap()),
        Err(WireError::MacMismatch)
    );

    assert_eq!(server.verify_ndjson(&line2).unwrap().seq, 2);
}

#[test]
fn json_schema_draft_2020_12_enforces_strict_wire_contract() {
    let schema = wire_frame_json_schema();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);

    let required: Vec<&str> = schema["required"]
        .as_array()
        .expect("required array")
        .iter()
        .map(|item| item.as_str().expect("string field name"))
        .collect();
    assert_eq!(
        required,
        vec!["v", "session_id", "seq", "kind", "payload", "mac"]
    );

    assert_eq!(schema["properties"]["v"]["const"], PROTOCOL_VERSION);
    assert_eq!(schema["properties"]["seq"]["minimum"], 1);
    assert_eq!(schema["properties"]["mac"]["pattern"], "^[0-9a-f]{64}$");
    assert_eq!(schema["properties"]["session_id"]["minLength"], 1);
    assert_eq!(schema["properties"]["session_id"]["pattern"], "^[!-~]+$");
    assert_eq!(schema["properties"]["kind"]["minLength"], 1);
}

#[test]
fn cli_keygen_sign_verify_and_rejection_smoke() {
    let keygen = run_cli(&["keygen"]);
    assert_eq!(keygen.status.code(), Some(0));
    let key_doc = parse_json(&String::from_utf8(keygen.stdout).unwrap());
    let secret = key_doc["secret"].as_str().unwrap();
    let session_id = key_doc["session_id"].as_str().unwrap();
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(session_id.len(), 32);
    assert!(session_id.bytes().all(|b| b.is_ascii_hexdigit()));

    let signed = run_cli(&[
        "sign",
        "--secret",
        secret,
        "--session",
        session_id,
        "--direction",
        "client_to_server",
        "--seq",
        "1",
        "--kind",
        "ping",
        "--payload",
        r#"{"b":2,"a":1}"#,
    ]);
    assert_eq!(signed.status.code(), Some(0));
    let line = String::from_utf8(signed.stdout).unwrap();
    let line = line.trim();

    let ok_verify = run_cli(&[
        "verify",
        "--secret",
        secret,
        "--session",
        session_id,
        "--direction",
        "client_to_server",
        "--expected-seq",
        "1",
        "--allow-kind",
        "ping",
        "--line",
        line,
    ]);
    assert_eq!(ok_verify.status.code(), Some(0));
    let ok_doc = parse_json(&String::from_utf8(ok_verify.stdout).unwrap());
    assert_eq!(ok_doc["valid"], true);
    assert_eq!(ok_doc["frame"]["seq"], 1);
    assert_eq!(ok_doc["frame"]["kind"], "ping");

    let reflected = run_cli(&[
        "verify",
        "--secret",
        secret,
        "--session",
        session_id,
        "--direction",
        "server_to_client",
        "--expected-seq",
        "1",
        "--line",
        line,
    ]);
    assert_eq!(reflected.status.code(), Some(1));
    let reflected_doc = parse_json(&String::from_utf8(reflected.stdout).unwrap());
    assert_eq!(reflected_doc["valid"], false);

    let wrong_seq = run_cli(&[
        "verify",
        "--secret",
        secret,
        "--session",
        session_id,
        "--direction",
        "client_to_server",
        "--expected-seq",
        "2",
        "--line",
        line,
    ]);
    assert_eq!(wrong_seq.status.code(), Some(1));
    let wrong_seq_doc = parse_json(&String::from_utf8(wrong_seq.stdout).unwrap());
    assert_eq!(wrong_seq_doc["valid"], false);
}

#[test]
fn cli_schema_and_invalid_subcommand_smoke() {
    let schema_out = run_cli(&["schema"]);
    assert_eq!(schema_out.status.code(), Some(0));
    let printed = parse_json(&String::from_utf8(schema_out.stdout).unwrap());
    assert_eq!(printed, wire_frame_json_schema());

    let invalid = run_cli(&["unknown-subcommand"]);
    assert_eq!(invalid.status.code(), Some(2));

    let missing = run_cli(&[]);
    assert_eq!(missing.status.code(), Some(2));
}

proptest! {
    #[test]
    fn prop_any_mac_bit_flip_always_fails_verification(
        kind in "[a-z][a-z0-9_]{0,15}",
        text in "[ -~]{0,32}",
        num in any::<i64>(),
        byte_idx in 0usize..32,
        bit_mask in 1u8..=u8::MAX,
    ) {
        let secret = test_secret(0xa1);
        let policy = MessagePolicy::new();
        let mut client = ChannelEndpoint::new_client(TEST_SESSION_A, &secret, policy.clone()).unwrap();
        let mut server = ChannelEndpoint::new_server(TEST_SESSION_A, &secret, policy).unwrap();

        let line = client.seal_ndjson(&kind, json!({"t": text, "n": num})).unwrap();
        let mut frame = parse_json(&line);
        let mut mac_bytes = decode_hex(frame["mac"].as_str().unwrap()).unwrap();
        mac_bytes[byte_idx] ^= bit_mask;
        frame["mac"] = Value::String(encode_hex(&mac_bytes));

        let tampered = serde_json::to_string(&frame).unwrap();
        prop_assert_eq!(server.verify_ndjson(&tampered), Err(WireError::MacMismatch));
        prop_assert_eq!(server.expected_recv_seq(), 1);
    }

    #[test]
    fn prop_any_payload_string_or_number_mutation_always_fails(
        orig_str in "[ -~]{0,24}",
        alt_str in "[ -~]{0,24}",
        orig_num in any::<i64>(),
        delta in 1i64..=10_000,
    ) {
        let secret = test_secret(0xb2);
        let policy = MessagePolicy::new();
        let mut client = ChannelEndpoint::new_client(TEST_SESSION_A, &secret, policy.clone()).unwrap();
        let mut server = ChannelEndpoint::new_server(TEST_SESSION_A, &secret, policy).unwrap();

        let line = client
            .seal_ndjson("event", json!({"s": orig_str, "n": orig_num}))
            .unwrap();
        let base = parse_json(&line);

        let mut num_mut = base.clone();
        num_mut["payload"]["n"] = json!(orig_num.wrapping_add(delta));
        let num_line = serde_json::to_string(&num_mut).unwrap();
        prop_assert_eq!(server.verify_ndjson(&num_line), Err(WireError::MacMismatch));

        if alt_str != orig_str {
            let mut str_mut = base;
            str_mut["payload"]["s"] = Value::String(alt_str);
            let str_line = serde_json::to_string(&str_mut).unwrap();
            prop_assert_eq!(server.verify_ndjson(&str_line), Err(WireError::MacMismatch));
        }
        prop_assert_eq!(server.expected_recv_seq(), 1);
    }

    #[test]
    fn prop_any_replay_or_gap_sequence_always_fails(
        expected in 2u64..100_000,
        replay_step in 1u64..100_000,
        gap_step in 1u64..100_000,
    ) {
        let secret = test_secret(0xc3);
        let policy = MessagePolicy::new();
        let replay_seq = expected.saturating_sub(replay_step).max(1);
        let gap_seq = expected.saturating_add(gap_step);

        let replay_line = seal_stateless(
            &secret,
            TEST_SESSION_A,
            Direction::ClientToServer,
            replay_seq,
            "ping",
            json!({}),
            &policy,
        )
        .unwrap();
        let gap_line = seal_stateless(
            &secret,
            TEST_SESSION_A,
            Direction::ClientToServer,
            gap_seq,
            "ping",
            json!({}),
            &policy,
        )
        .unwrap();

        prop_assert_eq!(
            verify_stateless(
                &secret,
                TEST_SESSION_A,
                Direction::ClientToServer,
                expected,
                &policy,
                &replay_line,
            ),
            Err(WireError::SequenceMismatch {
                expected,
                got: replay_seq,
            })
        );
        prop_assert_eq!(
            verify_stateless(
                &secret,
                TEST_SESSION_A,
                Direction::ClientToServer,
                expected,
                &policy,
                &gap_line,
            ),
            Err(WireError::SequenceMismatch {
                expected,
                got: gap_seq,
            })
        );
    }

    #[test]
    fn prop_arbitrary_strings_never_panic_verify_ndjson(raw in any::<String>()) {
        let secret = test_secret(0xd4);
        let mut server =
            ChannelEndpoint::new_server(TEST_SESSION_A, &secret, MessagePolicy::new()).unwrap();
        let result = server.verify_ndjson(&raw);
        prop_assert!(result.is_err());
        prop_assert_eq!(server.expected_recv_seq(), 1);
    }
}
