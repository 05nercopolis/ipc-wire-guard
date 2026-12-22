//! `JSON` Schema Draft 2020-12 export for [`crate::WireFrame`] validation.

use serde_json::{Value, json};

use crate::session::PROTOCOL_VERSION;

/// Returns the strict `JSON` Schema Draft 2020-12 document describing an authenticated
/// [`crate::WireFrame`].
///
/// The exported schema rejects unknown top-level properties (`additionalProperties: false`),
/// pins protocol version `v` to [`PROTOCOL_VERSION`], enforces non-empty printable `ASCII`
/// `session_id` tokens, requires positive monotonic `seq` counters, and validates lowercase
/// 64-character hexadecimal `HMAC-SHA256` tags.
#[must_use]
pub fn wire_frame_json_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "WireFrame",
        "description": "Direction-authenticated, replay-proof NDJSON IPC wire frame.",
        "type": "object",
        "additionalProperties": false,
        "required": ["v", "session_id", "seq", "kind", "payload", "mac"],
        "properties": {
            "v": {
                "type": "integer",
                "const": PROTOCOL_VERSION
            },
            "session_id": {
                "type": "string",
                "minLength": 1,
                "pattern": "^[!-~]+$"
            },
            "seq": {
                "type": "integer",
                "minimum": 1
            },
            "kind": {
                "type": "string",
                "minLength": 1
            },
            "payload": {},
            "mac": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$"
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_strict_draft_2020_12_schema() {
        let schema = wire_frame_json_schema();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["title"], "WireFrame");
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["properties"]["v"]["const"], PROTOCOL_VERSION);
        assert_eq!(schema["properties"]["seq"]["minimum"], 1);
        assert_eq!(schema["properties"]["mac"]["pattern"], "^[0-9a-f]{64}$");
    }
}
