//! Whether the config the edge starts from is the one its record asks for. A running Caddy loads a config before it is
//! saved, so a stop of Arca or a write that Incus does not take in between leaves an edge that runs one config and
//! would start from another. What is open is kept in a file of the node, and the minute look
//! ([`spawn_certificate_watch`](crate::handlers::spawn_certificate_watch)) finishes it.
use std::path::Path;

use serde::{Deserialize, Serialize};

const FILE: &str = "edge-certificates/config.json";
/// How often the look may load a config again in one [`HOUR`], whatever the reason. A load is a new order for every
/// name still asked for, and Caddy ends the open connections of its sites.
const MAX_LOADS: u8 = 3;
const HOUR: u64 = 60 * 60_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Start {
    /// The edge starts from the last config that Caddy took.
    #[default]
    Saved,
    /// Caddy took the config, and it is not saved. Saving it takes no load.
    Loaded,
    /// Nobody knows whether Caddy takes the config or runs it: only a load says so.
    Untried,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub(crate) struct EdgeConfig {
    pub(crate) start: Start,
    /// When the edge last started (`last_used_at`) when [`Start::Loaded`] was recorded: if the edge restarted since,
    /// it runs the older file from disk rather than what Caddy loaded, so the minute look must load again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) loaded_at: Option<String>,
    /// Why Caddy refused the newest config, until it takes one.
    pub(crate) refused: Option<String>,
    /// The loads of the look since `since` (ms).
    loads: u8,
    since: u64,
}

impl EdgeConfig {
    /// A file that is not there or cannot be read says nothing is open: the next write starts a new one.
    pub(crate) fn read(state_dir: &Path) -> Self {
        std::fs::read(state_dir.join(FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    pub(crate) fn keep(&self, state_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        crate::github_signer::write_private(&state_dir.join(FILE), &bytes)
            .map_err(|error| error.message())
    }

    /// Whether the look may load the config once more now, which it then counts.
    pub(crate) fn load_again(&mut self, now: u64) -> bool {
        if now >= self.since.saturating_add(HOUR) || now < self.since {
            self.loads = 0;
            self.since = now;
        }
        if self.loads >= MAX_LOADS {
            return false;
        }
        self.loads += 1;
        true
    }
}
