//! Shared policy for the browser and local approval routes.

use std::fs;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::{Duration, Instant};

use arca_mcp::CallError;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// A display the setup code can be shown on. The only production implementation is the desktop notification; the Arca OS
/// console follow-up supplies another, and tests supply a fake that captures the code.
pub trait SetupCodeDisplay: Send + Sync {
    /// Shows `code` transiently. An error means no code should stay valid.
    fn show(&self, code: &str) -> Result<(), String>;
}

/// The desktop display: `notify-send -e "Arca setup code" "<code>"`, with no shell and a five-second timeout.
pub struct DesktopDisplay;

impl SetupCodeDisplay for DesktopDisplay {
    fn show(&self, code: &str) -> Result<(), String> {
        let mut child = std::process::Command::new("notify-send")
            .arg("-e")
            .arg("Arca setup code")
            .arg(code)
            .spawn()
            .map_err(|_| "No screen to show the code on".to_string())?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(_)) => return Err("No screen to show the code on".to_string()),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("No screen to show the code on".to_string());
                }
                Err(_) => return Err("No screen to show the code on".to_string()),
            }
        }
    }
}

/// Why the page is closed right now, in words for the owner, or `None` while it is open. `serve` gives the page of this
/// machine alone a gate that is closed while the node does not hold both loopback addresses of the page's port.
pub type PageGate = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The refusal code of a page that is closed by its gate.
pub const PAGE_CLOSED: &str = "page_closed";

/// The path the unix socket alone carries for a setup code on the terminal.
pub const LOCAL_SETUP_CODE_PATH: &str = "/local/setup-code";
/// The prefix of the file a terminal's request makes in the state directory to show it can write there. The rest of the
/// name is the request's own random hexadecimal.
pub const LOCAL_PROOF_PREFIX: &str = "setup-code-request-";
/// The length of that random part: 16 bytes in lowercase hexadecimal.
pub const LOCAL_PROOF_LEN: usize = 32;

/// The WebAuthn relying party of the page at `origin`: `localhost` for `http://localhost:<port>`, else the host.
///
/// # Panics
///
/// Panics when `origin` is not a validated approval origin.
pub fn rp_id_of(origin: &str) -> String {
    if arca_approval::localhost_origin_port(origin).is_some() {
        arca_approval::LOCALHOST_RP.to_string()
    } else {
        origin
            .strip_prefix("https://")
            .and_then(|authority| authority.split(':').next())
            .filter(|host| !host.is_empty())
            .expect("approvalOrigin is validated before the page router is built")
            .to_string()
    }
}

/// The protected connector link read supplied by the service handlers.
pub type ReachSignInRead = Arc<dyn Fn(&str) -> Result<Option<String>, CallError> + Send + Sync>;

/// Connector reads supplied by the node's service handlers. Neither handle stores its answer.
#[derive(Clone)]
pub struct ReachReads {
    pub rows: Arc<dyn Fn() -> Result<Vec<Value>, CallError> + Send + Sync>,
    pub sign_in: ReachSignInRead,
}

/// How old a terminal request's proof file may be. The command makes it and asks at once.
const LOCAL_PROOF_FRESH: Duration = Duration::from_secs(60);

/// Takes the proof file of one terminal request: `true` when the state directory, which is still a directory of this
/// process's own user at mode 0700, held a regular file of that user under the request's name, made within the last
/// [`LOCAL_PROOF_FRESH`], and the file was removed. A link, a directory, another user's file, a file that is not there,
/// an old file, a file that cannot be removed, and a state directory that was opened up since `serve` checked it at
/// start are all no proof.
pub(crate) fn take_local_proof(state_dir: &Path, proof: &str) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if proof.len() != LOCAL_PROOF_LEN
        || !proof
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Ok(uid) = arca_approval::effective_uid() else {
        return false;
    };
    let private = fs::symlink_metadata(state_dir).is_ok_and(|dir| {
        dir.is_dir() && dir.uid() == uid && dir.permissions().mode() & 0o777 == 0o700
    });
    if !private {
        return false;
    }
    let path = state_dir.join(format!("{LOCAL_PROOF_PREFIX}{proof}"));
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    let fresh = meta
        .modified()
        .ok()
        .and_then(|made| made.elapsed().ok())
        .is_some_and(|age| age <= LOCAL_PROOF_FRESH);
    meta.is_file() && meta.uid() == uid && fresh && fs::remove_file(&path).is_ok()
}

/// The browser routes served alongside authorization, plus the routes limited to the local socket.
pub(crate) struct PageRoutes {
    pub direct: axum::Router,
    pub proxied: axum::Router,
    pub local: axum::Router,
}

pub(crate) struct PageAttachments {
    pub actions: crate::handlers::ActionExecutor,
    pub reach: ReachReads,
    pub requests: Arc<crate::approval_requests::ApprovalRequests>,
    pub linked_hosts: Vec<crate::config::LinkedHost>,
    pub peer_sync: Option<crate::peer_sync::PeerSyncer>,
    pub github: Option<crate::github_signer::Signer>,
    pub gate: Option<PageGate>,
}

const PASSKEYS: &str = include_str!("passkeys.html");
const FOCUSED_APPROVAL: &str = include_str!("focused_approval.html");
const APPROVAL_ENTRY: &str = include_str!("approval_entry.html");
const GITHUB_SIGN_IN: &str = include_str!("github_signin.html");

/// Browser policy for the node's passkey and GitHub flows.
pub fn csp() -> &'static str {
    static CSP: LazyLock<String> = LazyLock::new(|| {
        let sources = |tag| {
            [
                include_str!("github_page.html"),
                GITHUB_SIGN_IN,
                PASSKEYS,
                FOCUSED_APPROVAL,
                APPROVAL_ENTRY,
            ]
            .into_iter()
            .filter_map(|html| inline_hash(html, tag))
            .collect::<Vec<_>>()
            .join(" ")
        };
        format!(
            "default-src 'none'; connect-src 'self'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; object-src 'none'; form-action 'self'; script-src 'self' {}; style-src 'self' {}",
            sources("script"),
            sources("style"),
        )
    });
    CSP.as_str()
}

fn inline_hash(html: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = html.find(&open)? + open.len();
    let end = start + html[start..].find(&close)?;
    let digest = Sha256::digest(&html.as_bytes()[start..end]);
    Some(format!("'sha256-{}'", STANDARD.encode(digest)))
}

mod browser;

pub use browser::{APPROVAL_PATH, PASSKEYS_PATH, Page, router, router_with};

/// Builds the browser link for an approval. Action ids can recur, so their creation time identifies the proposal.
pub(crate) fn approval_link(origin: &str, id: &str, created_at: u64) -> String {
    let mut link = format!("{origin}{APPROVAL_PATH}/{id}");
    if created_at != 0 {
        link.push_str(&format!("?createdAt={created_at}"));
    }
    link
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_browser_policy_hashes_every_inline_source() {
        let policy = csp();
        assert!(!policy.contains("unsafe-inline"));
        for (html, scripts, styles) in [
            (include_str!("github_page.html"), 1, 1),
            (GITHUB_SIGN_IN, 1, 1),
            (PASSKEYS, 1, 0),
            (FOCUSED_APPROVAL, 1, 0),
            (APPROVAL_ENTRY, 0, 0),
        ] {
            for (tag, count) in [("script", scripts), ("style", styles)] {
                assert_eq!(html.matches(&format!("<{tag}")).count(), count);
                if count == 1 {
                    let hash = inline_hash(html, tag).expect("an inline source");
                    let directive = policy
                        .split(';')
                        .find(|directive| {
                            directive.trim_start().starts_with(&format!("{tag}-src "))
                        })
                        .expect("a source directive");
                    assert!(directive.split_whitespace().any(|source| source == hash));
                }
            }
            assert!(!html.contains("style=\""));
        }
    }
}
