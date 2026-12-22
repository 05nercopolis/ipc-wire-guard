//! Per-direction message-kind allowlists and hard frame byte budgets.

use std::collections::BTreeSet;

use crate::{Direction, WireError};

/// Default maximum encoded `NDJSON` frame size in bytes (64 KiB).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 65_536;

/// Policy governing frame size limits and directional message-kind allowlists.
///
/// By default ([`MessagePolicy::new`] / [`Default::default`]), frames are capped at
/// [`DEFAULT_MAX_FRAME_BYTES`] and any non-empty, non-whitespace message `kind` is
/// permitted in either direction until restricted with
/// [`MessagePolicy::allow_client_to_server`] or [`MessagePolicy::allow_server_to_client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessagePolicy {
    max_frame_bytes: usize,
    client_to_server_kinds: Option<BTreeSet<String>>,
    server_to_client_kinds: Option<BTreeSet<String>>,
}

impl Default for MessagePolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl MessagePolicy {
    /// Creates a policy with [`DEFAULT_MAX_FRAME_BYTES`] and unrestricted non-empty kinds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            client_to_server_kinds: None,
            server_to_client_kinds: None,
        }
    }

    /// Sets the maximum encoded frame size in bytes.
    #[must_use]
    pub const fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes;
        self
    }

    /// Restricts `client_to_server` frames to the supplied set of message kinds.
    ///
    /// Passing an empty iterator denies all `client_to_server` message kinds.
    #[must_use]
    pub fn allow_client_to_server<I, S>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.client_to_server_kinds = Some(collect_kinds(kinds));
        self
    }

    /// Restricts `server_to_client` frames to the supplied set of message kinds.
    ///
    /// Passing an empty iterator denies all `server_to_client` message kinds.
    #[must_use]
    pub fn allow_server_to_client<I, S>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.server_to_client_kinds = Some(collect_kinds(kinds));
        self
    }

    /// Returns the configured maximum encoded frame size in bytes.
    #[must_use]
    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Validates that `kind` is non-empty and allowed in traffic direction `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::DisallowedKind`] if `kind` is empty, whitespace-only, or absent
    /// from the configured allowlist for `dir`.
    pub fn check_kind(&self, dir: Direction, kind: &str) -> Result<(), WireError> {
        if kind.trim().is_empty() {
            return Err(WireError::DisallowedKind {
                kind: kind.to_owned(),
                direction: dir.as_str(),
            });
        }

        let allowlist = match dir {
            Direction::ClientToServer => self.client_to_server_kinds.as_ref(),
            Direction::ServerToClient => self.server_to_client_kinds.as_ref(),
        };

        if let Some(allowed) = allowlist
            && !allowed.contains(kind)
        {
            return Err(WireError::DisallowedKind {
                kind: kind.to_owned(),
                direction: dir.as_str(),
            });
        }

        Ok(())
    }
}

fn collect_kinds<I, S>(kinds: I) -> BTreeSet<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    kinds
        .into_iter()
        .map(Into::into)
        .filter(|kind| !kind.trim().is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_non_empty_and_rejects_blank_kinds() {
        let policy = MessagePolicy::default();
        assert_eq!(policy, MessagePolicy::new());
        assert_eq!(policy.max_frame_bytes(), DEFAULT_MAX_FRAME_BYTES);
        assert_eq!(DEFAULT_MAX_FRAME_BYTES, 65_536);

        assert_eq!(policy.check_kind(Direction::ClientToServer, "ping"), Ok(()));
        assert_eq!(policy.check_kind(Direction::ServerToClient, "pong"), Ok(()));

        for blank in ["", " ", "\t\r\n"] {
            assert_eq!(
                policy.check_kind(Direction::ClientToServer, blank),
                Err(WireError::DisallowedKind {
                    kind: blank.to_owned(),
                    direction: "client_to_server",
                })
            );
            assert_eq!(
                policy.check_kind(Direction::ServerToClient, blank),
                Err(WireError::DisallowedKind {
                    kind: blank.to_owned(),
                    direction: "server_to_client",
                })
            );
        }
    }

    #[test]
    fn directional_allowlists_enforce_strict_separation() {
        let policy = MessagePolicy::new()
            .with_max_frame_bytes(4096)
            .allow_client_to_server(["request", "heartbeat"])
            .allow_server_to_client(["response", "event"]);

        assert_eq!(policy.max_frame_bytes(), 4096);

        assert_eq!(
            policy.check_kind(Direction::ClientToServer, "request"),
            Ok(())
        );
        assert_eq!(
            policy.check_kind(Direction::ClientToServer, "heartbeat"),
            Ok(())
        );
        assert_eq!(
            policy.check_kind(Direction::ServerToClient, "response"),
            Ok(())
        );
        assert_eq!(
            policy.check_kind(Direction::ServerToClient, "event"),
            Ok(())
        );

        assert_eq!(
            policy.check_kind(Direction::ClientToServer, "response"),
            Err(WireError::DisallowedKind {
                kind: "response".to_owned(),
                direction: "client_to_server",
            })
        );
        assert_eq!(
            policy.check_kind(Direction::ServerToClient, "request"),
            Err(WireError::DisallowedKind {
                kind: "request".to_owned(),
                direction: "server_to_client",
            })
        );
        assert_eq!(
            policy.check_kind(Direction::ClientToServer, "unknown"),
            Err(WireError::DisallowedKind {
                kind: "unknown".to_owned(),
                direction: "client_to_server",
            })
        );
    }

    #[test]
    fn empty_allowlist_blocks_only_the_restricted_direction() {
        let policy = MessagePolicy::new().allow_client_to_server(Vec::<String>::new());

        assert_eq!(
            policy.check_kind(Direction::ClientToServer, "ping"),
            Err(WireError::DisallowedKind {
                kind: "ping".to_owned(),
                direction: "client_to_server",
            })
        );
        assert_eq!(
            policy.check_kind(Direction::ServerToClient, "notify"),
            Ok(())
        );
    }
}
