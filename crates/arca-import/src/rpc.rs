//! Newline-delimited arca.import/v1 calls.
use crate::{FRAME, Refusal, discovery::Verified, invalid};
use arca_plugin_host::rpc::{self, Policy, Reply};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::{io, path::Path, time::Duration};

/// How long `extract` may show no progress. Its first call copies the whole source.
pub const SILENCE: Duration = Duration::from_secs(3600);
const DEADLINE: Duration = Duration::from_secs(60);

pub struct Session {
    rpc: rpc::Session,
    silence: Duration,
}

impl Session {
    pub fn start(plugin: &Verified, work: &Path) -> io::Result<Self> {
        Ok(Self {
            rpc: rpc::Session::start(plugin, work, FRAME, Policy::Compatible)?,
            silence: SILENCE,
        })
    }

    pub fn allow_silence(&mut self, silence: Duration) {
        self.silence = silence;
    }

    pub async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> io::Result<T> {
        let reply = if method == "extract" {
            let silence = self.silence;
            self.rpc
                .call_with_progress(method, params, silence)
                .await
                .map_err(|e| match e.kind() {
                    io::ErrorKind::TimedOut => io::Error::new(
                        e.kind(),
                        format!("the copy showed no progress for {} minutes and was stopped. The files copied so far are kept: run apply again, or allow more with --max-silence <minutes>", silence.as_secs() / 60),
                    ),
                    _ => e,
                })
        } else {
            self.rpc.call(method, params, DEADLINE).await
        };
        match reply? {
            Reply::Result(value) => Ok(value),
            Reply::Error { data, .. } => Err(data
                .and_then(|data| serde_json::from_value::<Refusal>(data).ok())
                .filter(|refusal| refusal.source_changed || !refusal.uncopied_mounts.is_empty())
                .map_or_else(
                    || invalid("plugin refused request or returned an invalid response"),
                    Into::into,
                )),
        }
    }
}
