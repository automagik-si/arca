//! Single-use passkey challenges and browser sessions for GitHub linking.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use arca_kernel::canon::canonical_json;
use getrandom::fill;
use serde_json::{Value, json};

/// The one cookie the GitHub routes read. `__Host-` requires Secure, Path=/ and no Domain.
pub const COOKIE: &str = "__Host-arca-github";
/// A session lives twelve hours.
pub const SESSION_TTL_MS: u64 = 12 * 60 * 60 * 1000;
/// A sign-in statement lives two minutes.
pub const CHALLENGE_TTL_MS: u64 = 2 * 60 * 1000;
/// The challenge store is fixed; eviction is a memory backstop.
const CHALLENGE_MAX: usize = 256;
/// The one global challenge cap; no per-caller bucket exists.
const CHALLENGE_PER_MINUTE: usize = 60;
/// The sign-in statement's kind. The approval parser refuses it structurally, as this parser refuses an approval statement.
pub const STATEMENT_KIND: &str = "arca.github.link.v1";

/// A sign-in statement after the structural and time checks. No field is printed in a refusal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInStatement {
    pub challenge: String,
    pub issued_ms: u64,
    pub expires_ms: u64,
}

pub struct GitHubSessions {
    origin: String,
    challenges: Mutex<Challenges>,
    sessions: Mutex<Sessions>,
}

#[derive(Default)]
struct Challenges {
    map: HashMap<String, Challenge>,
    order: VecDeque<String>,
    issued: VecDeque<u64>,
}

struct Challenge {
    statement: String,
    expires: u64,
}

#[derive(Default)]
struct Sessions {
    map: HashMap<String, Session>,
}

struct Session {
    credential: String,
    expires: u64,
}

impl GitHubSessions {
    pub(crate) fn new(origin: String) -> Self {
        Self {
            origin,
            challenges: Mutex::default(),
            sessions: Mutex::default(),
        }
    }

    /// Issues one canonical sign-in statement, or `None` when the one global minute cap is full.
    pub fn issue_challenge(&self, now: u64) -> Option<String> {
        let mut store = self.challenges.lock().ok()?;
        store.prune(now);
        if store.issued.len() >= CHALLENGE_PER_MINUTE {
            return None;
        }
        let challenge = random_hex()?;
        let statement = statement_for(&self.origin, &challenge, now)?;
        store.issued.push_back(now);
        store.insert(
            challenge,
            Challenge {
                statement: statement.clone(),
                expires: now.saturating_add(CHALLENGE_TTL_MS),
            },
        );
        Some(statement)
    }

    /// Parses a sign-in statement. It refuses an approval statement by its exact key set and kind, and refuses a statement
    /// whose origin, challenge, times or TTL are not ours.
    pub fn parse_statement(&self, statement: &str, now: u64) -> Option<SignInStatement> {
        let value: Value = serde_json::from_str(statement).ok()?;
        if canonical_json(&value).ok().as_deref() != Some(statement) {
            return None;
        }
        let map = value.as_object()?;
        const KEYS: [&str; 5] = ["challenge", "expiresMs", "issuedMs", "kind", "origin"];
        if map.len() != KEYS.len() || !KEYS.iter().all(|key| map.contains_key(*key)) {
            return None;
        }
        if map.get("kind")?.as_str()? != STATEMENT_KIND {
            return None;
        }
        if map.get("origin")?.as_str()? != self.origin {
            return None;
        }
        let challenge = map.get("challenge")?.as_str()?;
        if !is_hex(challenge, 64) {
            return None;
        }
        let issued_ms = map.get("issuedMs")?.as_u64()?;
        let expires_ms = map.get("expiresMs")?.as_u64()?;
        let ttl = expires_ms.checked_sub(issued_ms)?;
        if ttl == 0
            || ttl > CHALLENGE_TTL_MS
            || expires_ms <= now
            || issued_ms > now.saturating_add(300_000)
        {
            return None;
        }
        Some(SignInStatement {
            challenge: challenge.to_string(),
            issued_ms,
            expires_ms,
        })
    }

    /// Spends the exact live challenge before a verifier is asked. A missing, expired, already-spent or different statement
    /// returns false and is not verified.
    pub fn spend_challenge(&self, parsed: &SignInStatement, statement: &str, now: u64) -> bool {
        let Ok(mut store) = self.challenges.lock() else {
            return false;
        };
        store.spend(&parsed.challenge, statement, now)
    }

    /// Issues a session cookie bound to the verified credential and expiring in twelve hours.
    pub fn issue_session(&self, credential: &str, now: u64) -> Option<String> {
        let id = random_hex()?;
        let Ok(mut store) = self.sessions.lock() else {
            return None;
        };
        store.map.retain(|_, session| session.expires > now);
        store.map.insert(
            id.clone(),
            Session {
                credential: credential.to_string(),
                expires: now.saturating_add(SESSION_TTL_MS),
            },
        );
        Some(format!(
            "{COOKIE}={id}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=43200"
        ))
    }

    /// The credential a valid, unexpired GitHub cookie names. Only the GitHub handlers call this.
    pub fn session(&self, headers: &axum::http::HeaderMap, now: u64) -> Option<String> {
        let id = cookie_id(headers)?;
        let Ok(mut store) = self.sessions.lock() else {
            return None;
        };
        let session = store.map.get(&id)?;
        if session.expires <= now {
            store.map.remove(&id);
            return None;
        }
        Some(session.credential.clone())
    }
}

impl Challenges {
    fn prune(&mut self, now: u64) {
        self.issued.retain(|at| now.saturating_sub(*at) < 60_000);
        self.map.retain(|_, challenge| challenge.expires > now);
        self.order.retain(|id| self.map.contains_key(id));
    }

    fn insert(&mut self, challenge: String, value: Challenge) {
        while self.map.len() >= CHALLENGE_MAX {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        self.order.push_back(challenge.clone());
        self.map.insert(challenge, value);
    }

    fn spend(&mut self, challenge: &str, statement: &str, now: u64) -> bool {
        let Some(live) = self.map.remove(challenge) else {
            return false;
        };
        live.expires > now && live.statement == statement
    }
}

/// The canonical sign-in statement: sorted keys, no whitespace, exactly the five fields.
fn statement_for(origin: &str, challenge: &str, now: u64) -> Option<String> {
    canonical_json(&json!({
        "kind": STATEMENT_KIND,
        "origin": origin,
        "challenge": challenge,
        "issuedMs": now,
        "expiresMs": now.saturating_add(CHALLENGE_TTL_MS),
    }))
    .ok()
}

fn random_hex() -> Option<String> {
    let mut bytes = [0u8; 32];
    fill(&mut bytes).ok()?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn cookie_id(headers: &axum::http::HeaderMap) -> Option<String> {
    for value in headers.get_all(axum::http::header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for part in value.split(';') {
            let Some(id) = part.trim().strip_prefix(&format!("{COOKIE}=")) else {
                continue;
            };
            if is_hex(id, 64) {
                return Some(id.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_in_statement_is_canonical_and_single_use() {
        let sessions = GitHubSessions::new("https://box1.example.com:8443".to_string());
        let statement = sessions.issue_challenge(1_000).expect("a challenge");
        assert_eq!(
            statement,
            canonical_json(&serde_json::from_str::<Value>(&statement).expect("JSON"))
                .expect("canonical")
        );
        let parsed = sessions
            .parse_statement(&statement, 1_000)
            .expect("our statement");
        assert!(sessions.spend_challenge(&parsed, &statement, 1_000));
        assert!(!sessions.spend_challenge(&parsed, &statement, 1_000));
        assert!(sessions.parse_statement(&statement, 1_000).is_some());
        assert!(!sessions.spend_challenge(&parsed, &statement, 1_002));
    }

    #[test]
    fn the_sign_in_store_is_fixed_and_evicts_the_oldest() {
        let sessions = GitHubSessions::new("https://box1.example.com".to_string());
        let mut store = sessions.challenges.lock().expect("store");
        for index in 0..(CHALLENGE_MAX + 5) {
            store.insert(
                format!("{index:064x}"),
                Challenge {
                    statement: String::new(),
                    expires: u64::MAX,
                },
            );
        }
        assert_eq!(store.map.len(), CHALLENGE_MAX);
        assert!(!store.map.contains_key(&format!("{:064x}", 0)));
        assert!(
            store
                .map
                .contains_key(&format!("{:064x}", CHALLENGE_MAX + 4))
        );
    }

    #[test]
    fn sessions_are_bound_to_credentials_and_expire() {
        let sessions = GitHubSessions::new("https://box1.example.com".to_string());
        let cookie = sessions
            .issue_session("passkey:test", 10)
            .expect("a session");
        assert!(cookie.starts_with("__Host-arca-github="));
        assert!(cookie.contains("Path=/"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Max-Age=43200"));
        assert!(!cookie.contains("Domain="));
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            cookie.split(';').next().unwrap().parse().unwrap(),
        );
        assert_eq!(
            sessions.session(&headers, 10),
            Some("passkey:test".to_string())
        );
        assert_eq!(sessions.session(&headers, 10 + SESSION_TTL_MS), None);
    }
}
