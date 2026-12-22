//! Newline-delimited arca.import/v1 calls.
use crate::{FRAME, Refusal, discovery::Verified, invalid};
use arca_plugin_host::rpc::{self, Policy, Reply};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{io, path::Path, time::Duration};

pub struct Session(rpc::Session);

impl Session {
    pub fn start(plugin: &Verified, work: &Path) -> io::Result<Self> {
        Ok(Self(rpc::Session::start(
            plugin,
            work,
            FRAME,
            Policy::Compatible,
        )?))
    }

    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> io::Result<T> {
        match self.0.call(method, params, deadline(method)).await? {
            Reply::Result(value) => Ok(value),
            Reply::Error { data, .. } => Err(data
                .and_then(|data| serde_json::from_value::<Refusal>(data).ok())
                .filter(|refusal| !refusal.uncopied_mounts.is_empty())
                .map_or_else(
                    || invalid("plugin refused request or returned an invalid response"),
                    Into::into,
                )),
        }
    }
}

// The first extract can materialize a large snapshot. Keep the allowance for every extract call.
fn deadline(method: &str) -> Duration {
    Duration::from_secs(if method == "extract" { 3600 } else { 60 })
}

#[test]
fn v1_deadlines() {
    for method in ["inspect", "plan", "verify", "rollback"] {
        assert_eq!(deadline(method), Duration::from_secs(60));
    }
    assert_eq!(deadline("extract"), Duration::from_secs(3600));
}
