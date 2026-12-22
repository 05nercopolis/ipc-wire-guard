//! Command-line interface for `ipc-wire-guard`.

use std::env;
use std::process::ExitCode;

use ipc_wire_guard::session::{seal_stateless, verify_stateless};
use ipc_wire_guard::{
    Direction, MessagePolicy, SessionSecret, generate_session_id, generate_shared_secret,
    wire_frame_json_schema,
};
use serde_json::{Value, json};

const USAGE: &str = "\
Usage:
  ipc-wire-guard keygen
  ipc-wire-guard sign --secret <hex> --session <id> --direction <client_to_server|server_to_client> --seq <n> --kind <kind> --payload <json>
  ipc-wire-guard verify --secret <hex> --session <id> --direction <client_to_server|server_to_client> --expected-seq <n> [--allow-kind <kind>...] [--max-bytes <n>] --line <ndjson>
  ipc-wire-guard schema
  ipc-wire-guard [--help | -h | help | --version | -V]";

const EXIT_INVALID_ARGS: u8 = 2;

struct SignArgs {
    secret: SessionSecret,
    session_id: String,
    direction: Direction,
    seq: u64,
    kind: String,
    payload: Value,
    max_bytes: Option<usize>,
}

struct VerifyArgs {
    secret: SessionSecret,
    session_id: String,
    direction: Direction,
    expected_seq: u64,
    allow_kinds: Vec<String>,
    max_bytes: Option<usize>,
    line: String,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    run_cli(&args)
}

fn run_cli(args: &[String]) -> ExitCode {
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("error: missing subcommand\n\n{USAGE}");
        return ExitCode::from(EXIT_INVALID_ARGS);
    };

    match cmd.as_str() {
        "--help" | "-h" | "help" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        "--version" | "-V" => {
            println!("ipc-wire-guard {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "keygen" => run_keygen(rest),
        "sign" => run_sign(rest),
        "verify" => run_verify(rest),
        "schema" => run_schema(rest),
        other => {
            eprintln!("error: unknown subcommand `{other}`\n\n{USAGE}");
            ExitCode::from(EXIT_INVALID_ARGS)
        }
    }
}

fn run_keygen(args: &[String]) -> ExitCode {
    if let Some(code) = check_no_extra_args("keygen", args) {
        return code;
    }

    let secret = match generate_shared_secret() {
        Ok(secret) => secret,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let session_id = match generate_session_id() {
        Ok(id) => id,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let output = json!({
        "secret": secret.to_hex(),
        "session_id": session_id,
    });
    println!("{output}");
    ExitCode::SUCCESS
}

fn run_schema(args: &[String]) -> ExitCode {
    if let Some(code) = check_no_extra_args("schema", args) {
        return code;
    }

    let schema = wire_frame_json_schema();
    let pretty =
        serde_json::to_string_pretty(&schema).expect("serializing static JSON schema never fails");
    println!("{pretty}");
    ExitCode::SUCCESS
}

fn run_sign(args: &[String]) -> ExitCode {
    if is_help_request(args) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let parsed = match parse_sign_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(EXIT_INVALID_ARGS);
        }
    };

    let mut policy = MessagePolicy::new();
    if let Some(max_bytes) = parsed.max_bytes {
        policy = policy.with_max_frame_bytes(max_bytes);
    }

    match seal_stateless(
        &parsed.secret,
        &parsed.session_id,
        parsed.direction,
        parsed.seq,
        &parsed.kind,
        parsed.payload,
        &policy,
    ) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(EXIT_INVALID_ARGS)
        }
    }
}

fn run_verify(args: &[String]) -> ExitCode {
    if is_help_request(args) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let parsed = match parse_verify_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(EXIT_INVALID_ARGS);
        }
    };

    let mut policy = MessagePolicy::new();
    if let Some(max_bytes) = parsed.max_bytes {
        policy = policy.with_max_frame_bytes(max_bytes);
    }
    if !parsed.allow_kinds.is_empty() {
        policy = match parsed.direction {
            Direction::ClientToServer => policy.allow_client_to_server(parsed.allow_kinds),
            Direction::ServerToClient => policy.allow_server_to_client(parsed.allow_kinds),
        };
    }

    match verify_stateless(
        &parsed.secret,
        &parsed.session_id,
        parsed.direction,
        parsed.expected_seq,
        &policy,
        &parsed.line,
    ) {
        Ok(frame) => {
            println!("{}", json!({ "valid": true, "frame": frame }));
            ExitCode::SUCCESS
        }
        Err(err) => {
            println!("{}", json!({ "valid": false, "error": err.to_string() }));
            ExitCode::FAILURE
        }
    }
}

fn is_help_request(args: &[String]) -> bool {
    args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h")
}

fn check_no_extra_args(subcommand: &str, args: &[String]) -> Option<ExitCode> {
    if args.is_empty() {
        return None;
    }
    if is_help_request(args) {
        println!("{USAGE}");
        return Some(ExitCode::SUCCESS);
    }
    eprintln!(
        "error: `{subcommand}` does not accept arguments: {}",
        args.join(" ")
    );
    Some(ExitCode::from(EXIT_INVALID_ARGS))
}

fn parse_sign_args(args: &[String]) -> Result<SignArgs, String> {
    let mut secret_hex: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut direction_str: Option<String> = None;
    let mut seq_str: Option<String> = None;
    let mut kind: Option<String> = None;
    let mut payload_str: Option<String> = None;
    let mut max_bytes_str: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        let (flag, value) = take_flag_value(args, &mut idx)?;
        match flag {
            "--secret" => secret_hex = Some(value),
            "--session" => session_id = Some(value),
            "--direction" => direction_str = Some(value),
            "--seq" => seq_str = Some(value),
            "--kind" => kind = Some(value),
            "--payload" => payload_str = Some(value),
            "--max-bytes" => max_bytes_str = Some(value),
            other => return Err(format!("unknown flag `{other}` for `sign`")),
        }
    }

    let secret = parse_secret(&required_flag(secret_hex, "--secret")?)?;
    let session_id = required_flag(session_id, "--session")?;
    let direction = parse_direction(&required_flag(direction_str, "--direction")?)?;
    let seq = parse_u64(&required_flag(seq_str, "--seq")?, "--seq")?;
    if seq == 0 {
        return Err("`--seq` must be >= 1".to_owned());
    }
    let kind = required_flag(kind, "--kind")?;
    if kind.trim().is_empty() {
        return Err("`--kind` must be non-empty".to_owned());
    }
    let payload_raw = required_flag(payload_str, "--payload")?;
    let payload: Value = serde_json::from_str(&payload_raw)
        .map_err(|err| format!("invalid `--payload` JSON: {err}"))?;
    let max_bytes = max_bytes_str
        .map(|raw| parse_usize(&raw, "--max-bytes"))
        .transpose()?;

    Ok(SignArgs {
        secret,
        session_id,
        direction,
        seq,
        kind,
        payload,
        max_bytes,
    })
}

fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, String> {
    let mut secret_hex: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut direction_str: Option<String> = None;
    let mut expected_seq_str: Option<String> = None;
    let mut allow_kinds: Vec<String> = Vec::new();
    let mut max_bytes_str: Option<String> = None;
    let mut line: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        let (flag, value) = take_flag_value(args, &mut idx)?;
        match flag {
            "--secret" => secret_hex = Some(value),
            "--session" => session_id = Some(value),
            "--direction" => direction_str = Some(value),
            "--expected-seq" => expected_seq_str = Some(value),
            "--allow-kind" => allow_kinds.push(value),
            "--max-bytes" => max_bytes_str = Some(value),
            "--line" => line = Some(value),
            other => return Err(format!("unknown flag `{other}` for `verify`")),
        }
    }

    let secret = parse_secret(&required_flag(secret_hex, "--secret")?)?;
    let session_id = required_flag(session_id, "--session")?;
    let direction = parse_direction(&required_flag(direction_str, "--direction")?)?;
    let expected_seq = parse_u64(
        &required_flag(expected_seq_str, "--expected-seq")?,
        "--expected-seq",
    )?;
    let max_bytes = max_bytes_str
        .map(|raw| parse_usize(&raw, "--max-bytes"))
        .transpose()?;
    let line = required_flag(line, "--line")?;

    Ok(VerifyArgs {
        secret,
        session_id,
        direction,
        expected_seq,
        allow_kinds,
        max_bytes,
        line,
    })
}

fn take_flag_value<'a>(args: &'a [String], idx: &mut usize) -> Result<(&'a str, String), String> {
    let token = &args[*idx];
    if let Some((flag, inline_value)) = token.split_once('=') {
        *idx += 1;
        return Ok((flag, inline_value.to_owned()));
    }
    if !token.starts_with("--") {
        return Err(format!("unexpected positional argument `{token}`"));
    }
    let Some(value) = args.get(*idx + 1) else {
        return Err(format!("missing value for `{token}`"));
    };
    *idx += 2;
    Ok((token.as_str(), value.clone()))
}

fn required_flag(value: Option<String>, name: &str) -> Result<String, String> {
    value.ok_or_else(|| format!("missing required flag `{name}`"))
}

fn parse_secret(hex_str: &str) -> Result<SessionSecret, String> {
    SessionSecret::from_hex(hex_str).map_err(|err| format!("invalid `--secret`: {err}"))
}

fn parse_direction(raw: &str) -> Result<Direction, String> {
    match raw {
        "client_to_server" => Ok(Direction::ClientToServer),
        "server_to_client" => Ok(Direction::ServerToClient),
        other => Err(format!(
            "invalid `--direction` `{other}` (expected `client_to_server` or `server_to_client`)"
        )),
    }
}

fn parse_u64(raw: &str, flag: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|err| format!("invalid `{flag}` integer `{raw}`: {err}"))
}

fn parse_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .map_err(|err| format!("invalid `{flag}` integer `{raw}`: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn help_version_schema_keygen_and_invalid_args_exit_codes() {
        assert_eq!(run_cli(&s(&["--help"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["-h"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["help"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["--version"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["-V"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["keygen"])), ExitCode::SUCCESS);
        assert_eq!(run_cli(&s(&["schema"])), ExitCode::SUCCESS);

        assert_eq!(run_cli(&[]), ExitCode::from(EXIT_INVALID_ARGS));
        assert_eq!(run_cli(&s(&["bogus"])), ExitCode::from(EXIT_INVALID_ARGS));
        assert_eq!(
            run_cli(&s(&["keygen", "--extra"])),
            ExitCode::from(EXIT_INVALID_ARGS)
        );
        assert_eq!(
            run_cli(&s(&["schema", "extra"])),
            ExitCode::from(EXIT_INVALID_ARGS)
        );
    }

    #[test]
    fn sign_and_verify_cli_roundtrip() {
        let secret = SessionSecret::from_bytes([0x33; 32]);
        let secret_hex = secret.to_hex();
        let signed = seal_stateless(
            &secret,
            "sess-1",
            Direction::ClientToServer,
            7,
            "ping",
            json!({"a": 1}),
            &MessagePolicy::new(),
        )
        .unwrap();

        assert_eq!(
            run_cli(&s(&[
                "sign",
                "--secret",
                &secret_hex,
                "--session",
                "sess-1",
                "--direction",
                "client_to_server",
                "--seq",
                "7",
                "--kind",
                "ping",
                "--payload",
                "{\"a\":1}",
            ])),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_cli(&s(&[
                "verify",
                "--secret",
                &secret_hex,
                "--session",
                "sess-1",
                "--direction",
                "client_to_server",
                "--expected-seq",
                "7",
                "--allow-kind",
                "ping",
                "--allow-kind",
                "status",
                "--max-bytes",
                "4096",
                "--line",
                &signed,
            ])),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn verify_and_sign_cli_rejections() {
        let secret = SessionSecret::from_bytes([0x33; 32]);
        let secret_hex = secret.to_hex();
        let signed = seal_stateless(
            &secret,
            "sess-1",
            Direction::ClientToServer,
            7,
            "ping",
            json!({"a": 1}),
            &MessagePolicy::new(),
        )
        .unwrap();

        assert_eq!(
            run_cli(&s(&[
                "verify",
                "--secret",
                &secret_hex,
                "--session",
                "sess-1",
                "--direction",
                "server_to_client",
                "--expected-seq",
                "7",
                "--line",
                &signed,
            ])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_cli(&s(&[
                "verify",
                "--secret",
                &secret_hex,
                "--session",
                "sess-1",
                "--direction",
                "client_to_server",
                "--expected-seq",
                "7",
                "--allow-kind",
                "other",
                "--line",
                &signed,
            ])),
            ExitCode::FAILURE
        );
        assert_eq!(
            run_cli(&s(&["sign", "--secret", "badhex"])),
            ExitCode::from(EXIT_INVALID_ARGS)
        );
        assert_eq!(
            run_cli(&s(&[
                "sign",
                "--secret",
                &secret_hex,
                "--session",
                "sess-1",
                "--direction",
                "client_to_server",
                "--seq",
                "0",
                "--kind",
                "ping",
                "--payload",
                "{}",
            ])),
            ExitCode::from(EXIT_INVALID_ARGS)
        );
    }
}
