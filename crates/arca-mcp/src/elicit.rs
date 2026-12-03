//! Approving a plan from the terminal of the client that asked for it, with MCP elicitation.
//!
//! Only a caller the node says may be asked ([`TerminalApprover::may_ask`]: the node's one `admin` token, or the owner's
//! own signed-in session, an issued token whose grant includes `approvals`), from a client that declared the elicitation
//! capability, can reach this. When such a call's answer is a plan that waits for the owner, the server asks the client,
//! in words, whether to approve it: on `2025-11-25` as a `elicitation/create` request on the call's own SSE response
//! stream (Streamable HTTP, "Sending Messages to the Server"; the client's answer comes back as a second `POST`, which the
//! server answers `202`), and on `2026-07-28` as an `input_required` result the client answers by sending the call again
//! with `inputResponses` (the multi round-trip pattern, which replaces server-to-client requests in that version). An
//! explicit accept with `yes` approves the plan through [`TerminalApprover::approve`]; a decline, a cancel, a timeout or
//! anything else leaves the plan waiting with its normal card, and the call answers as it would without elicitation.
//!
//! A listing verb can name several waiting plans ([`TerminalApprover::waiting`]): each is asked in turn on the stream, or
//! all at once as one `inputRequests` entry each. Every question carries an approval card in `_meta`. A stale session
//! confirms its passkey before a form is offered. A destructive change is confirmed on its own passkey page.
//!
//! A session that may be asked is also asked when nobody called: on `2025-11-25` its client opens the server's own stream
//! with `GET /mcp` (Streamable HTTP, "Listening for Messages from the Server"), and every plan that starts waiting, whoever
//! proposed it, is put to it there as an `elicitation/create` ([`TerminalApprover::waiting_now`], [`crate::listen`]),
//! never one that deletes or erases ([`TerminalApprover::approvable_on_stream`]). While the node runs, a stream asks each
//! plan once in all ([`Terminal::claim_plan`]), and skips plans offered on a call. One client holds the card while
//! asking. After the call timeout, an explicit call can replace an unanswered stream question or ask again after an
//! unanswered round ([`Terminal::claim_for_call`]). `2026-07-28` has
//! no request from the server outside a call, so a client on it is asked only on its own calls.
//!
//! Which clients can be asked is remembered per token id from its last `initialize` (`2025-11-25`) and read from each
//! request's own capabilities (`2026-07-28`). An `initialize` from a caller that may be asked is given an
//! `Mcp-Session-Id`, which its client sends on every later request; one the server did not give that token, or no longer
//! knows (it restarted), is answered `404`, so the client initializes again and its capabilities are known again. A `2026-07-28` retry carries a
//! `requestState` the server signed (HMAC-SHA256 under a key made at start): it names the token, the plan or plans, the
//! verb with the digest of its arguments and an expiry, so a state is never taken for another caller's or another call's.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arca_approval::{ApprovalCard, ApprovalKind};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::auth::Caller;
use crate::listen::Stream;
use crate::tools::CallError;

/// How long a plan's question waits for the terminal by default: under the five minutes a client may keep an idle HTTP call.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(240);

/// The key of the one input request, in `inputRequests` and `inputResponses`.
pub const APPROVE_KEY: &str = "approve";

/// The key of the one URL-mode input request that sends the owner to confirm with a passkey.
pub const STEP_UP_KEY: &str = "stepUp";

/// A plan that waits for the owner: its id, the question that states it in the card's words, and when it was made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPlan {
    pub id: String,
    pub message: String,
    pub created_at: u64,
}

/// The cards a tool call can offer, preserving the reply shape of a single action or a listing.
pub enum CallOffers {
    Single(PendingPlan),
    Listing(Vec<PendingPlan>),
}

/// Whether the terminal of a caller may be asked to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asking {
    /// It may be asked now.
    Yes,
    /// It may be asked once the owner confirms with a passkey at `url`, which a URL-mode elicitation opens.
    StepUp { url: String },
    /// It is never asked.
    No,
}

/// What the server asks of the node to approve from the terminal. The node supplies it; this crate only asks.
pub trait TerminalApprover: Send + Sync {
    /// Whether `caller`'s terminal may be asked. By default only the admin token's.
    fn may_ask(&self, caller: &Caller) -> Asking {
        if caller.scope == arca_api::Scope::Admin {
            Asking::Yes
        } else {
            Asking::No
        }
    }

    /// Whether `result`, the answer of `verb` to `caller`, is a plan waiting for the owner, and the question that states it.
    fn pending(&self, verb: &str, result: &Value, caller: &Caller) -> Option<PendingPlan>;

    /// The waiting plans a listing `verb` answered with that `caller`'s terminal may be asked about, one question each.
    /// None by default.
    fn waiting(&self, _verb: &str, _result: &Value, _caller: &Caller) -> Vec<PendingPlan> {
        Vec::new()
    }

    /// Cards an explicit call may offer in form or URL mode. Implementers can include cards that a form cannot decide.
    fn call_offers(&self, verb: &str, result: &Value, caller: &Caller) -> Option<CallOffers> {
        let plans = self.waiting(verb, result, caller);
        if plans.is_empty() {
            self.pending(verb, result, caller).map(CallOffers::Single)
        } else {
            Some(CallOffers::Listing(plans))
        }
    }

    /// Display data for a question, with the tool result when it was asked on a call.
    fn approval_card(
        &self,
        plan: &PendingPlan,
        _arguments: &Value,
        _result: Option<&Value>,
    ) -> ApprovalCard {
        ApprovalCard::new(ApprovalKind::Plan, plan.message.clone(), None)
    }

    /// Approves plan `plan` in the terminal of `caller` and runs it, as the web card's approval does,
    /// recording that it was approved in the terminal by that token. Returns what the run answered.
    ///
    /// `created_at` is the creation time of the very proposal the question stated. It approves that record only: a plan
    /// the owner decided on the card meanwhile, and proposed again after, is another record with the same id, and is
    /// refused.
    fn approve(&self, plan: &str, created_at: u64, caller: &Caller) -> Result<Value, CallError>;

    /// Every plan that waits now and that `caller`'s terminal may be asked about, one question each, whoever proposed it.
    /// The server puts each that [`TerminalApprover::approvable_on_stream`] allows to the stream the caller's client
    /// opened with `GET /mcp`, once. None by default.
    fn waiting_now(&self, _caller: &Caller) -> Vec<PendingPlan> {
        Vec::new()
    }

    /// Whether the stored plan `plan`, made at `created_at`, may be put to the server's stream and decided there, for any
    /// caller: it exists and it does not delete or erase. The stream asks this before it puts a plan and again when the
    /// answer comes. False by default.
    fn approvable_on_stream(&self, _plan: &str, _created_at: u64) -> bool {
        false
    }

    /// Declines plan `plan`, made at `created_at`, because `caller` answered no. Answers whether it was declined. By
    /// default nothing is: a no leaves the plan waiting on its card, as the admin token's always did.
    fn decline(&self, _plan: &str, _created_at: u64, _caller: &Caller) -> bool {
        false
    }
}

/// The server's side of terminal approval.
pub(crate) struct Terminal {
    pub(crate) approver: Arc<dyn TerminalApprover>,
    pub(crate) timeout: Duration,
    /// The elicitation requests sent and not yet answered: request id to the token that was asked and where its answer goes.
    waiting: Mutex<HashMap<String, (String, oneshot::Sender<Value>)>>,
    /// The ids of the tokens whose last `initialize` declared the elicitation capability, with whether it named URL mode.
    capable: Mutex<HashMap<String, Modes>>,
    /// Active call and stream claims share one lock with the history used by unsolicited streams.
    asked: Arc<Mutex<Asked>>,
    next_round: AtomicU64,
    /// The server's own streams (`GET /mcp`) by stream id, so a client that lost one resumes it ([`crate::listen`]).
    pub(crate) streams: Mutex<HashMap<String, Arc<crate::listen::Stream>>>,
    /// The session ids given at `initialize`, each with the token it was given to, in the order they were given.
    sessions: Mutex<Vec<(String, String)>>,
    key: [u8; 32],
}

type PlanKey = (String, u64);

#[derive(Default)]
struct Asked {
    at: HashMap<PlanKey, u64>,
    open: HashMap<PlanKey, Active>,
}

enum Active {
    Held,
    Stream(StreamOffer),
    Modern(Round),
}

struct StreamOffer {
    stream: Arc<Stream>,
    request: String,
    sent: Instant,
}

#[derive(Clone)]
struct Round {
    state: Arc<str>,
    until: u64,
    waiting: bool,
}

/// A streamed question or a modern answer being processed. Dropping it frees the card for a new call.
pub(crate) struct Claim {
    asked: Arc<Mutex<Asked>>,
    key: PlanKey,
    held: bool,
    stream_request: Option<String>,
    round: Option<Round>,
}

impl Claim {
    pub(crate) fn owns(&self, id: &str, created_at: u64) -> bool {
        self.key.0 == id && self.key.1 == created_at
    }

    /// Publishes an unsolicited question before making its claim eligible for takeover.
    pub(crate) fn send_on_stream(
        &mut self,
        stream: &Arc<Stream>,
        request: &str,
        message: Value,
    ) -> bool {
        let Ok(mut asked) = self.asked.lock() else {
            return false;
        };
        if !stream.send(message, Some(request)) {
            return false;
        }
        asked.open.insert(
            self.key.clone(),
            Active::Stream(StreamOffer {
                stream: Arc::clone(stream),
                request: request.to_string(),
                sent: Instant::now(),
            }),
        );
        self.stream_request = Some(request.to_string());
        true
    }

    /// A cancellation releases the card. The original client can still answer if no new round takes it first.
    pub(crate) fn park(mut self) {
        if let Some(mut round) = self.round.take()
            && let Ok(mut asked) = self.asked.lock()
        {
            round.waiting = false;
            asked.open.insert(self.key.clone(), Active::Modern(round));
            self.held = false;
        }
    }

    pub(crate) fn forget_stream_history(&self) {
        if let Ok(mut asked) = self.asked.lock() {
            asked.at.remove(&self.key);
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if self.held
            && let Ok(mut asked) = self.asked.lock()
            && match asked.open.get(&self.key) {
                Some(Active::Held) => self.stream_request.is_none(),
                Some(Active::Stream(offer)) => self.stream_request.as_ref() == Some(&offer.request),
                _ => false,
            }
        {
            asked.open.remove(&self.key);
        }
    }
}

/// Remember unsolicited offers past the longest a plan can wait. An explicit call checks only active claims.
const STREAM_HISTORY_S: u64 = 25 * 60 * 60;

/// The most session ids remembered at once; the oldest is forgotten first, and its client is told to initialize again.
const MAX_SESSIONS: usize = 1024;

impl Terminal {
    pub(crate) fn new(approver: Arc<dyn TerminalApprover>, timeout: Duration) -> Terminal {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("the operating system's random source is available");
        Terminal {
            approver,
            timeout,
            waiting: Mutex::new(HashMap::new()),
            capable: Mutex::new(HashMap::new()),
            asked: Arc::new(Mutex::new(Asked::default())),
            next_round: AtomicU64::new(0),
            streams: Mutex::new(HashMap::new()),
            sessions: Mutex::new(Vec::new()),
            key,
        }
    }

    /// Remembers whether the client of `token` declared elicitation at `initialize`.
    pub(crate) fn note_initialize(&self, token: &str, params: &Value) {
        let modes = Modes {
            form: declares_elicitation(params.get("capabilities")),
            url: declares_url(params.get("capabilities")),
        };
        if let Ok(mut capable) = self.capable.lock() {
            if modes.form || modes.url {
                capable.insert(token.to_string(), modes);
            } else {
                capable.remove(token);
            }
        }
    }

    /// What the client of `token` declared at its last `initialize`.
    pub(crate) fn modes(&self, token: &str) -> Modes {
        self.capable
            .lock()
            .ok()
            .and_then(|capable| capable.get(token).copied())
            .unwrap_or_default()
    }

    /// Registers a request id for `token` and returns where its answer arrives.
    pub(crate) fn expect(&self, token: &str) -> Option<(String, oneshot::Receiver<Value>)> {
        let mut raw = [0u8; 12];
        getrandom::fill(&mut raw).ok()?;
        let id = format!("arca-approve-{}", URL_SAFE_NO_PAD.encode(raw));
        let (tx, rx) = oneshot::channel();
        self.waiting
            .lock()
            .ok()?
            .insert(id.clone(), (token.to_string(), tx));
        Some((id, rx))
    }

    pub(crate) fn forget(&self, id: &str) -> bool {
        self.waiting
            .lock()
            .is_ok_and(|mut waiting| waiting.remove(id).is_some())
    }

    /// Hands a client's JSON-RPC response to the call that asked. `true` when `id` was one this token was asked.
    pub(crate) fn deliver(&self, id: &str, token: &str, response: Value) -> bool {
        let Ok(mut waiting) = self.waiting.lock() else {
            return false;
        };
        match waiting.get(id) {
            Some((asked, _)) if asked == token => {}
            _ => return false,
        }
        if let Some((_, tx)) = waiting.remove(id) {
            let _ = tx.send(response);
        }
        true
    }

    /// Takes a plan for an unsolicited stream only if it has not been offered before.
    pub(crate) fn claim_plan(&self, plan: &PendingPlan, now_s: u64) -> Option<Claim> {
        self.claim_plan_inner(plan, now_s, true)
    }

    /// Takes a waiting plan for a call, replacing an unanswered stream question after the call timeout.
    pub(crate) fn claim_for_call(&self, plan: &PendingPlan, now_s: u64) -> Option<Claim> {
        self.claim_plan_inner(plan, now_s, false)
    }

    fn claim_plan_inner(&self, plan: &PendingPlan, now_s: u64, unsolicited: bool) -> Option<Claim> {
        let mut asked = self.asked.lock().ok()?;
        asked
            .at
            .retain(|_, at| now_s.saturating_sub(*at) <= STREAM_HISTORY_S);
        asked
            .open
            .retain(|_, entry| !matches!(entry, Active::Modern(round) if now_s >= round.until));
        let key = (plan.id.clone(), plan.created_at);
        if unsolicited && asked.at.contains_key(&key) {
            return None;
        }
        match asked.open.get(&key) {
            Some(Active::Held | Active::Modern(Round { waiting: true, .. })) => return None,
            Some(Active::Stream(offer)) => {
                // Removing the pending response and delivery of an answer share the same lock.
                // If delivery won, the stream keeps the claim through the decision.
                if unsolicited
                    || offer.sent.elapsed() < self.timeout
                    || !self.forget(&offer.request)
                {
                    return None;
                }
                offer.stream.cancel_question(&offer.request);
            }
            _ => {}
        }
        asked.at.insert(key.clone(), now_s);
        asked.open.insert(key.clone(), Active::Held);
        Some(Claim {
            asked: Arc::clone(&self.asked),
            key,
            held: true,
            stream_request: None,
            round: None,
        })
    }

    fn deadline(&self, now_s: u64) -> u64 {
        now_s
            .saturating_add(self.timeout.as_secs())
            .saturating_add(u64::from(self.timeout.subsec_nanos() != 0))
    }

    /// Keeps the cards reserved between requests in a modern elicitation round.
    pub(crate) fn reserve(&self, mut claims: Vec<Claim>, state: &str, now_s: u64) {
        let Ok(mut asked) = self.asked.lock() else {
            return;
        };
        let round: Arc<str> = Arc::from(state);
        let until = self.deadline(now_s);
        for claim in &mut claims {
            asked.open.insert(
                claim.key.clone(),
                Active::Modern(Round {
                    state: Arc::clone(&round),
                    until,
                    waiting: true,
                }),
            );
            claim.held = false;
        }
    }

    /// Takes a signed round once, keeping its cards reserved through the decisions.
    pub(crate) fn resume(&self, state: &str, now_s: u64) -> Vec<Claim> {
        let Ok(mut asked) = self.asked.lock() else {
            return Vec::new();
        };
        asked
            .open
            .iter_mut()
            .filter_map(|(key, active)| match active {
                Active::Modern(round) if round.state.as_ref() == state && now_s < round.until => {
                    let round = round.clone();
                    *active = Active::Held;
                    Some(Claim {
                        asked: Arc::clone(&self.asked),
                        key: key.clone(),
                        held: true,
                        stream_request: None,
                        round: Some(round),
                    })
                }
                _ => None,
            })
            .collect()
    }

    /// Whether a plan has already been offered on a stream or call.
    pub(crate) fn was_asked(&self, plan: &PendingPlan) -> bool {
        self.asked
            .lock()
            .is_ok_and(|asked| asked.at.contains_key(&(plan.id.clone(), plan.created_at)))
    }

    /// A new session id for `token`, given at `initialize`: 32 random bytes, URL-safe base64, visible ASCII as the
    /// transport requires.
    pub(crate) fn open_session(&self, token: &str) -> Option<String> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let id = URL_SAFE_NO_PAD.encode(raw);
        let mut sessions = self.sessions.lock().ok()?;
        if sessions.len() >= MAX_SESSIONS {
            sessions.remove(0);
        }
        sessions.push((id.clone(), token.to_string()));
        Some(id)
    }

    /// Whether `id` is a session this server gave `token` and still knows.
    pub(crate) fn has_session(&self, id: &str, token: &str) -> bool {
        self.sessions.lock().is_ok_and(|sessions| {
            sessions
                .iter()
                .any(|(known, owner)| known == id && owner == token)
        })
    }

    /// Ends session `id` of `token` (the client's `DELETE /mcp`). `true` when there was one.
    pub(crate) fn close_session(&self, id: &str, token: &str) -> bool {
        let Ok(mut sessions) = self.sessions.lock() else {
            return false;
        };
        let before = sessions.len();
        sessions.retain(|(known, owner)| !(known == id && owner == token));
        sessions.len() != before
    }

    /// The `requestState` for a plan: signed, naming the token, the plan, the proposal that was shown (so the reply is built
    /// from it and the approval binds its creation time), the call and an expiry.
    pub(crate) fn sign(
        &self,
        token: &str,
        plan: &str,
        proposal: &Value,
        call: &str,
        now_s: u64,
    ) -> String {
        self.seal(json!({
            "t": token, "p": plan, "v": proposal, "c": call, "x": self.deadline(now_s)
        }))
    }

    /// The `requestState` for several plans asked at once: each plan's id and creation time, and the listing that was shown.
    pub(crate) fn sign_many(
        &self,
        token: &str,
        plans: &[PendingPlan],
        listing: &Value,
        call: &str,
        now_s: u64,
    ) -> String {
        let plans: Vec<Value> = plans
            .iter()
            .map(|plan| json!([plan.id, plan.created_at]))
            .collect();
        self.seal(json!({
            "t": token, "m": plans, "v": listing, "c": call, "x": self.deadline(now_s)
        }))
    }

    /// The retry of a session confirmation, or a card that can only be decided in the browser.
    pub(crate) fn sign_url(
        &self,
        token: &str,
        call: &str,
        now_s: u64,
        direct_result: Option<&Value>,
        confirm_session: bool,
    ) -> String {
        self.seal(json!({
            "t": token, "c": call, "x": self.deadline(now_s),
            "s": confirm_session, "v": direct_result
        }))
    }

    fn seal(&self, mut payload: Value) -> String {
        payload["n"] = json!(self.next_round.fetch_add(1, Ordering::Relaxed));
        let body = URL_SAFE_NO_PAD.encode(payload.to_string());
        let mac = URL_SAFE_NO_PAD.encode(hmac_sha256(&self.key, body.as_bytes()));
        format!("{body}.{mac}")
    }

    /// What a `requestState` says, when it is ours, for `token` and the call `call`.
    pub(crate) fn verify(&self, state: &str, token: &str, call: &str, now_s: u64) -> State {
        let Some((body, mac)) = state.split_once('.') else {
            return State::Invalid;
        };
        let Ok(mac) = URL_SAFE_NO_PAD.decode(mac) else {
            return State::Invalid;
        };
        let expected = hmac_sha256(&self.key, body.as_bytes());
        if mac.len() != 32 || !constant_time_eq(&mac, &expected) {
            return State::Invalid;
        }
        let Some(payload) = URL_SAFE_NO_PAD
            .decode(body)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        else {
            return State::Invalid;
        };
        if payload["t"] != token || payload["c"] != call {
            return State::Invalid;
        }
        if payload["x"].as_u64().is_none_or(|x| x <= now_s) {
            return State::Expired(
                payload["m"]
                    .is_null()
                    .then(|| payload.get("v"))
                    .flatten()
                    .filter(|value| value.is_object())
                    .cloned(),
            );
        }
        if let Some(confirm_session) = payload["s"].as_bool() {
            let direct_result = payload.get("v").filter(|value| value.is_object()).cloned();
            return if confirm_session {
                State::StepUp(direct_result)
            } else {
                State::Browser(direct_result)
            };
        }
        if let (Some(plans), Some(listing)) = (payload["m"].as_array(), payload.get("v"))
            && listing.is_object()
        {
            let plans: Option<Vec<(String, u64)>> = plans
                .iter()
                .map(|plan| Some((plan[0].as_str()?.to_string(), plan[1].as_u64()?)))
                .collect();
            return match plans {
                Some(plans) => State::Many {
                    plans,
                    listing: listing.clone(),
                },
                None => State::Invalid,
            };
        }
        match (payload["p"].as_str(), payload.get("v")) {
            (Some(plan), Some(proposal)) if proposal.is_object() => State::Plan {
                plan: plan.to_string(),
                proposal: proposal.clone(),
            },
            _ => State::Invalid,
        }
    }
}

/// The elicitation modes a client declared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Modes {
    pub(crate) form: bool,
    pub(crate) url: bool,
}

/// A `requestState` as [`Terminal::verify`] reads it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum State {
    Plan {
        plan: String,
        proposal: Value,
    },
    /// Several plans asked at once: each one's id and creation time, and the listing the call answered.
    Many {
        plans: Vec<(String, u64)>,
        listing: Value,
    },
    /// The owner was sent to confirm with a passkey.
    StepUp(Option<Value>),
    Browser(Option<Value>),
    Expired(Option<Value>),
    Invalid,
}

/// Whether a `capabilities` object declares elicitation. `{"elicitation":{}}` is form mode, which is all this asks for.
pub(crate) fn declares_elicitation(capabilities: Option<&Value>) -> bool {
    // `{}` is form mode; a client that declared `url` alone cannot be sent a form.
    capabilities
        .and_then(|c| c.get("elicitation"))
        .and_then(Value::as_object)
        .is_some_and(|modes| modes.is_empty() || modes.contains_key("form"))
}

/// Whether a `capabilities` object declares URL-mode elicitation.
pub(crate) fn declares_url(capabilities: Option<&Value>) -> bool {
    capabilities
        .and_then(|c| c.get("elicitation"))
        .and_then(Value::as_object)
        .is_some_and(|modes| modes.contains_key("url"))
}

/// The mode also says which proof settles the question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuestionMode {
    Form,
    ConfirmSession,
    Browser,
}

pub(crate) struct Question {
    pub(crate) plan: PendingPlan,
    pub(crate) card: ApprovalCard,
    pub(crate) mode: QuestionMode,
}

impl Question {
    pub(crate) fn new(
        mut card: ApprovalCard,
        plan: PendingPlan,
        asking: &Asking,
        modes: Modes,
    ) -> Option<Self> {
        let mode = match asking {
            Asking::No => return None,
            _ if card.step_up_required || card.destructive => QuestionMode::Browser,
            Asking::Yes => QuestionMode::Form,
            Asking::StepUp { url } => {
                card.require_step_up(false, Some(url.clone()));
                QuestionMode::ConfirmSession
            }
        };
        let supported = match mode {
            QuestionMode::Form => modes.form,
            _ => modes.url && card.step_up_url.is_some(),
        };
        supported.then_some(Self { plan, card, mode })
    }

    pub(crate) fn params(&self, declines: bool, elicitation_id: &str) -> Value {
        let mut params = match self.mode {
            QuestionMode::Form => request_params(&self.plan.message, declines),
            QuestionMode::ConfirmSession => url_params(
                STEP_UP_MESSAGE,
                self.card
                    .step_up_url
                    .as_deref()
                    .expect("URL question has a URL"),
                elicitation_id,
            ),
            QuestionMode::Browser => url_params(
                &format!(
                    "Confirm this change with your passkey. {}",
                    self.card.summary
                ),
                self.card
                    .step_up_url
                    .as_deref()
                    .expect("URL question has a URL"),
                elicitation_id,
            ),
        };
        params["_meta"] = json!({ "arca/approvalCard": self.card.json() });
        params
    }

    pub(crate) fn request(&self, declines: bool, key: &str) -> Value {
        json!({
            "method": "elicitation/create",
            "params": self.params(declines, key)
        })
    }
}

/// The `elicitation/create` params that send the owner to `url` to confirm with a passkey (URL mode).
pub(crate) fn url_params(message: &str, url: &str, elicitation_id: &str) -> Value {
    json!({
        "mode": "url",
        "message": message,
        "url": url,
        "elicitationId": elicitation_id
    })
}

/// The words of the URL-mode request that sends the owner to confirm with a passkey.
pub const STEP_UP_MESSAGE: &str = "Plans are waiting for your approval. Confirm it is you with your passkey on Arca's page first; this session can then ask you about each plan for the next 12 hours.";

/// The `elicitation/create` params that ask the one question: approve, yes or no. A flat object of one enum, as form mode allows.
/// `declines` says that a no declines the plan (the owner's signed-in session); otherwise only yes counts.
pub(crate) fn request_params(message: &str, declines: bool) -> Value {
    let description = if declines {
        "Choose yes to approve it and run it now, or no to decline it. Closing this leaves it waiting on its card."
    } else {
        "Choose yes to approve it and run it now. Anything else leaves it waiting on its card."
    };
    json!({
        "mode": "form",
        "message": message,
        "requestedSchema": {
            "type": "object",
            "properties": {
                "approve": {
                    "type": "string",
                    "title": "Approve this plan?",
                    "description": description,
                    "enum": ["yes", "no"],
                    "default": "no"
                }
            },
            "required": ["approve"]
        }
    })
}

/// Whether a client's answer is an explicit accept with yes.
pub(crate) fn is_yes(answer: &Value) -> bool {
    self::answer(answer) == Answer::Yes
}

/// What a client's answer to "approve this plan?" says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// An accept with yes: approve and run it.
    Yes,
    /// An accept with no: decline it, where the node declines on a no ([`TerminalApprover::decline`]).
    No,
    /// A decline, a cancel, no answer or anything else: it waits on its card.
    Left,
}

/// Reads a client's answer.
pub(crate) fn answer(answer: &Value) -> Answer {
    if answer["action"] != "accept" {
        return Answer::Left;
    }
    match answer["content"]["approve"].as_str() {
        Some("yes") => Answer::Yes,
        Some("no") => Answer::No,
        _ => Answer::Left,
    }
}

/// The digest of a call, for a state to name it: the verb and its arguments.
pub(crate) fn call_digest(verb: &str, arguments: &Value) -> String {
    let text = json!({ "verb": verb, "arguments": arguments }).to_string();
    to_hex(&Sha256::digest(text.as_bytes()))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// HMAC-SHA256 (RFC 2104).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Nobody;

    impl TerminalApprover for Nobody {
        fn pending(&self, _verb: &str, _result: &Value, _caller: &Caller) -> Option<PendingPlan> {
            None
        }

        fn approve(
            &self,
            _plan: &str,
            _created_at: u64,
            _caller: &Caller,
        ) -> Result<Value, CallError> {
            Err(CallError::NotFound)
        }
    }

    #[test]
    fn a_plan_the_stream_claimed_is_never_also_asked_by_a_call() {
        let terminal = Terminal::new(Arc::new(Nobody), DEFAULT_TIMEOUT);
        let plan = PendingPlan {
            id: "act-000000000001".to_string(),
            message: String::new(),
            created_at: 1,
        };
        // The stream's claim and its open question are one step: no call can come in between and ask it too.
        let _claim = terminal.claim_plan(&plan, 10).expect("stream claim");
        assert!(
            terminal.claim_for_call(&plan, 11).is_none(),
            "a call does not take it"
        );
    }

    #[test]
    fn elicitation_mode_matches_biometric_freshness_and_destructive_policy() {
        use arca_approval::{ApprovalChange, destructive_action};

        let url = "https://node.example.test/confirm";
        let modes = Modes {
            form: true,
            url: true,
        };
        for (action, asking, expected_mode) in [
            ("instance_restart", Asking::Yes, "form"),
            (
                "instance_restart",
                Asking::StepUp { url: url.into() },
                "url",
            ),
            ("service_remove", Asking::Yes, "url"),
        ] {
            let mut card =
                ApprovalCard::new(ApprovalKind::Plan, "Change a service".into(), Some(900_000));
            card.changes.push(ApprovalChange {
                label: "Service".into(),
                value: "Demo".into(),
            });
            if destructive_action(action) {
                card.require_step_up(true, Some(url.into()));
            }
            let plan = PendingPlan {
                id: "act-000000000001".into(),
                message: card.summary.clone(),
                created_at: 1,
            };
            let question = Question::new(card, plan, &asking, modes).expect("supported mode");
            let params = question.params(true, "confirm");
            let step_up = expected_mode == "url";
            assert_eq!(params["mode"], expected_mode, "{action}, {asking:?}");
            assert_eq!(
                params["_meta"]["arca/approvalCard"],
                json!({
                    "kind": "plan",
                    "summary": "Change a service",
                    "changes": [{"label": "Service", "value": "Demo"}],
                    "destructive": action == "service_remove",
                    "stepUpRequired": step_up,
                    "stepUpUrl": step_up.then_some(url),
                    "expiresAt": 900_000,
                })
            );
            if step_up {
                assert_eq!(params["url"], url);
                assert!(params.get("requestedSchema").is_none());
                assert!(
                    Question::new(
                        question.card,
                        question.plan,
                        &asking,
                        Modes {
                            form: true,
                            url: false
                        },
                    )
                    .is_none()
                );
            } else {
                assert_eq!(params["requestedSchema"]["required"], json!(["approve"]));
            }
        }
    }

    #[test]
    fn a_late_tap_reclaims_the_plan_after_five_minutes_and_completes_approval() {
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Default)]
        struct Approver(AtomicBool);
        impl TerminalApprover for Approver {
            fn pending(
                &self,
                _verb: &str,
                _result: &Value,
                _caller: &Caller,
            ) -> Option<PendingPlan> {
                None
            }
            fn approve(
                &self,
                plan: &str,
                created_at: u64,
                _caller: &Caller,
            ) -> Result<Value, CallError> {
                assert_eq!((plan, created_at), ("act-000000000001", 1));
                assert!(!self.0.swap(true, Ordering::SeqCst), "approved once");
                Ok(json!({"approved": true}))
            }
        }

        let caller = Caller {
            token_id: "test-token".to_string(),
            scope: arca_api::Scope::Admin,
            tools: None,
            limits: Default::default(),
        };
        let approver = Arc::new(Approver::default());
        let terminal = Terminal::new(approver.clone(), DEFAULT_TIMEOUT);
        let plan = PendingPlan {
            id: "act-000000000001".into(),
            message: "Restart the service?".into(),
            created_at: 1,
        };
        let start = 10;
        let first_claim = terminal.claim_for_call(&plan, start).expect("first client");
        assert!(
            terminal.claim_for_call(&plan, start + 1).is_none(),
            "asked in one client at a time"
        );
        assert!(
            terminal.claim_plan(&plan, start + 1).is_none(),
            "the stream cannot duplicate a call"
        );
        let state = terminal.sign(
            &caller.token_id,
            &plan.id,
            &json!({"createdAt": 1}),
            "call",
            start,
        );
        terminal.reserve(vec![first_claim], &state, start);

        let timeout = start + DEFAULT_TIMEOUT.as_secs();
        assert!(
            terminal.claim_for_call(&plan, timeout - 1).is_none(),
            "the first round is still active"
        );
        let late_tap = start + 300;
        assert!(matches!(
            terminal.verify(&state, &caller.token_id, "call", late_tap),
            State::Expired(_)
        ));
        let late_claim = terminal
            .claim_for_call(&plan, late_tap)
            .expect("the late tap re-asks the pending plan");
        let retry = terminal.sign(
            &caller.token_id,
            &plan.id,
            &json!({"createdAt": 1}),
            "call",
            late_tap,
        );
        terminal.reserve(vec![late_claim], &retry, late_tap);
        assert!(
            terminal.resume(&state, late_tap).is_empty(),
            "the old round cannot take the new claim"
        );
        let claims = terminal.resume(&retry, late_tap);
        assert_eq!(claims.len(), 1);
        assert!(
            terminal.claim_for_call(&plan, late_tap).is_none(),
            "still exclusive during the decision"
        );
        assert_eq!(
            terminal
                .approver
                .approve(&plan.id, plan.created_at, &caller)
                .unwrap(),
            json!({"approved": true})
        );
        assert!(approver.0.load(Ordering::SeqCst));
        assert!(
            terminal.resume(&retry, late_tap).is_empty(),
            "a round cannot be answered twice"
        );
    }

    #[test]
    fn a_replaced_card_is_excluded_when_a_cancelled_listing_resumes() {
        let terminal = Terminal::new(Arc::new(Nobody), DEFAULT_TIMEOUT);
        let first = PendingPlan {
            id: "first".into(),
            message: String::new(),
            created_at: 1,
        };
        let second = PendingPlan {
            id: "second".into(),
            message: String::new(),
            created_at: 2,
        };
        let plans = [first, second];
        let claims = plans
            .iter()
            .map(|plan| terminal.claim_for_call(plan, 10).unwrap())
            .collect();
        let state = terminal.sign_many("caller", &plans, &json!({}), "call", 10);
        terminal.reserve(claims, &state, 10);
        for claim in terminal.resume(&state, 11) {
            claim.park();
        }
        let replacement = terminal
            .claim_for_call(&plans[0], 12)
            .expect("the card was released");
        let resumed = terminal.resume(&state, 12);
        assert_eq!(resumed.len(), 1);
        assert!(resumed[0].owns("second", 2));
        assert!(replacement.owns("first", 1));
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vector() {
        // Test case 2 of RFC 4231: key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
