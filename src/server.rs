//! `--serve` mode: a localhost REST API that drives the export [`pipeline`] one
//! wizard step at a time, holding the Apple login session open between HTTP
//! requests. See docs in the airtag-tracker repo
//! (`docs/export-findmy-service/DESIGN.md`) for the contract.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{watch, Mutex};
use uuid::Uuid;

use icloud_auth::{PhoneReason, TfaAnswer, TfaPrompt};

use crate::anisette::AnisetteServer;
use crate::pipeline::{
    other_phones, run_export, BeaconExport, DeviceInfo, ExportOpts, Interact, PipelineError,
};

const INPUT_TIMEOUT: Duration = Duration::from_secs(600); // pipeline waits on the user
const SESSION_TTL: Duration = Duration::from_secs(600);
/// How long a handler waits on Apple for the next step. Named so the log lines
/// that quote them read from the same place the wait does — a prose "180s" beside
/// a separate literal states a duration that never elapsed the moment either moves.
const START_TIMEOUT: Duration = Duration::from_secs(180);
/// The escrow join plus the CloudKit sync, which can legitimately take minutes.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(900);

/// Short form of a session id, used as the log tag on both sides of the wire:
/// the pipeline prefixes its lines with it and the caller records the full id,
/// so one attempt can be followed across both logs.
pub fn tag(id: Uuid) -> String {
    id.simple().to_string()[..8].to_string()
}

/// Server-side log line. The handlers used to be entirely silent, so everything
/// that goes wrong *around* the pipeline — a timeout waiting on Apple, a step
/// posted out of order, a session reaped mid-flow — reached the user as an
/// error string and left no trace at all.
macro_rules! slog {
    ($id:expr, $($arg:tt)*) => {
        eprintln!("[sess={}] {}", tag($id), format_args!($($arg)*))
    };
}

/// Why an input the pipeline was parked on never arrived. The two cases look
/// the same to the user (the attempt dies) but mean opposite things to us: a
/// timeout is a user who wandered off, a disconnect is the session being torn
/// down under them — by the reaper, an abort, or a restart. `waited` is how long
/// this ask actually waited: a 2FA retype gets only what is left of its text's
/// window, so `INPUT_TIMEOUT` would state a wait that never elapsed.
fn why_no_input(e: std::sync::mpsc::RecvTimeoutError, waited: Duration) -> String {
    match e {
        std::sync::mpsc::RecvTimeoutError::Timeout => {
            format!("nothing submitted within {}s", waited.as_secs())
        }
        std::sync::mpsc::RecvTimeoutError::Disconnected => {
            "the session was torn down while waiting".to_string()
        }
    }
}

/// Name for the step a session is parked on, for logs that report where a
/// request arrived relative to where the pipeline actually is.
fn step_name(s: &Step) -> &'static str {
    match s {
        Step::Starting => "starting",
        Step::AwaitingTfa { .. } => "awaiting_2fa",
        Step::AwaitingEscrow { .. } => "awaiting_passcode",
        Step::Running => "running",
        Step::Done { .. } => "done",
        Step::Failed { .. } => "failed",
    }
}

/// What a pipeline task's `JoinError` says. A panic (an `unwrap` on unexpected
/// Apple data) is reported to the user as `extractor_panic` with a fixed
/// sentence; without the payload here, nothing ties the panic printed by the
/// runtime to the session it killed.
fn join_failure(e: &tokio::task::JoinError) -> String {
    // JoinError's Display already carries the panic's own message ("task 12
    // panicked with message \"...\""), which is the only description of the
    // failure that can be tied back to the session it killed.
    if e.is_cancelled() {
        format!("cancelled ({e})")
    } else {
        format!("panicked ({e})")
    }
}

/// The step a pipeline error ends the session on: its wire code and `detail`.
fn failed(e: &PipelineError) -> Step {
    Step::Failed { error: e.code(), detail: e.to_string() }
}

/// Where the pipeline currently is; published on a watch channel so handlers can
/// await transitions.
#[derive(Debug, Clone)]
pub enum Step {
    /// Initial state, before login has determined whether 2FA is required.
    Starting,
    AwaitingTfa {
        /// Apple's masked number of the phone the code was texted to, passed
        /// on so the client can say which phone to check.
        sent_to: Option<String>,
        /// Where the code is: `sent_to` alone cannot say, being `None` for a
        /// text to an unread number too.
        code_via: CodeVia,
        /// Which ask this is, counting from 1. A refused code returns to this
        /// same state; see `AwaitingEscrow::ask` for why the count is needed.
        ask: u32,
        /// Why the previous code failed, when this ask is a retype.
        retry: Option<RetryNotice>,
        /// The account's other trusted phones, any of which `POST /sms` can
        /// text instead when the user does not have the one in `sent_to`.
        other_phones: Vec<OtherPhone>,
    },
    AwaitingEscrow {
        devices: Vec<DeviceInfo>,
        /// Which ask this is, counting from 1. A retry returns to this same
        /// state, so a handler cannot tell "the pipeline is asking again" from
        /// "the state I was posted against" by shape alone — and `wait_for`
        /// reads the *current* value first, so it would answer a fresh post
        /// with the stale retry it was made against and 409 forever while the
        /// export ran on and its beacons were discarded. The count is the
        /// ordering that makes the two distinguishable.
        ask: u32,
        /// Why the previous ask failed, when this one is a retry.
        retry: Option<RetryNotice>,
    },
    Running,
    Done { beacons: Vec<BeaconExport> },
    Failed { error: &'static str, detail: String },
}

/// Which of Apple's two codes the login is waiting for. They differ, and only
/// the one named here is accepted, so the client must say which to type.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodeVia {
    Sms,
    /// The sign-in popup on the account's Apple devices, when Apple would not
    /// text the code.
    TrustedDevice,
}

/// Why the pipeline came back to ask for another device, or for the code again.
#[derive(Clone, Debug)]
pub struct RetryNotice {
    pub error: &'static str,
    pub detail: String,
}

/// A trusted phone the code was not texted to. `number` is Apple's masked form
/// (e.g. "+1 (•••) •••-••34"); the full number never leaves Apple.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OtherPhone {
    pub id: u32,
    pub number: String,
}

/// The wire name of why the code went to the phone it did, as `SMS_PHONE` logs it.
fn reason_name(reason: PhoneReason) -> &'static str {
    match reason {
        PhoneReason::AppleDefault => "apple_default",
        PhoneReason::IdOne => "id_1",
        PhoneReason::FirstListed => "first_listed",
        PhoneReason::LookupFailed => "lookup_failed",
        PhoneReason::AppleSent => "apple_sent",
        PhoneReason::UserSwitch => "user_switch",
    }
}

/// The `SMS_PHONE` record of which phone a new text went to, why, and what
/// Apple's reply to that text said: each phone as
/// id:last-two-digits:pushMode:dial-code, Apple's default, the texted id, the
/// reason, then the reply's status, mode, pushMode, code length and
/// `securityCode` flags (`?` where Apple left one out). Never the reply or a
/// number beyond its last two digits and dial code. The library's own lines
/// about this are info-level, which production's filter drops, so without this
/// a code sent to the wrong person cannot be told from a user who never looked,
/// nor a send Apple held back from one that never arrived.
fn sms_phone_line(prompt: &TfaPrompt<'_>) -> String {
    let known = |v: Option<&str>| v.unwrap_or("?").to_string();
    let phones: Vec<String> = prompt
        .phones
        .iter()
        .map(|p| format!("{}:{}:{}:{}", p.id, p.last_two_digits, known(p.push_mode_word()), known(p.dial_code())))
        .collect();
    let or_none = |id: Option<u32>| id.map_or("none".to_string(), |id| id.to_string());
    let reply = match prompt.receipt {
        None => "status=none".to_string(),
        Some(r) => {
            let flags: Vec<String> =
                r.flags.iter().map(|(name, v)| format!("{name}={}", v.map_or("?".to_string(), |v| v.to_string()))).collect();
            format!(
                "status={} mode={} push_mode={} code_length={} {}",
                r.status,
                known(r.mode.as_deref()),
                known(r.push_mode.as_deref()),
                r.code_length.map_or("?".to_string(), |n| n.to_string()),
                flags.join(" "),
            )
        }
    };
    format!(
        "SMS_PHONE phones=[{}] apple_default={} texted={} reason={} {}",
        phones.join(","),
        or_none(prompt.apple_default),
        or_none(prompt.texted.map(|t| t.id)),
        prompt.texted.map_or("none", |t| reason_name(t.reason)),
        reply,
    )
}

/// The code a retypable wrong 2FA code is reported under. Not `bad_credentials`,
/// which still ends the attempt: this one means the session is waiting for the
/// code from the same text again.
pub const BAD_2FA_CODE: &str = "bad_2fa_code";

/// A phone switch Apple would not text, reported with the session kept on the
/// text before: the same code a refused first text ends the login with
/// (`PipelineError::SmsRefused`), so a client reads both as Apple declining.
const SMS_REFUSED: &str = "sms_refused";

pub struct Session {
    pub step_rx: watch::Receiver<Step>,
    /// Each answer (a code, or a phone to text instead) goes with the ask it was
    /// posted against (`Step::AwaitingTfa::ask`).
    pub tfa_tx: Sender<(u32, TfaAnswer)>,
    pub escrow_tx: Sender<(usize, String)>,
    /// Cancels the *pipeline* task, not the wrapper that awaits it. Aborting the
    /// wrapper would only drop its future — and dropping a `JoinHandle` detaches
    /// the task in tokio rather than cancelling it, so the export would carry on
    /// talking to Apple, holding extracted key material, for a session we had
    /// already told the user was dead.
    pub abort: tokio::task::AbortHandle,
    pub last_touch: StdMutex<Instant>,
}

/// The [`Interact`] the server hands the pipeline: each input blocks on a channel
/// fed by the matching HTTP handler.
pub struct ServerInteract {
    id: Uuid,
    step_tx: watch::Sender<Step>,
    tfa_rx: StdMutex<Receiver<(u32, TfaAnswer)>>,
    escrow_rx: StdMutex<Receiver<(usize, String)>>,
    passcode: StdMutex<Option<String>>,
    /// Carries the last retryable join failure from `join_retryable` to the
    /// `choose_bottle` that publishes it. Taken, not cloned: a notice must
    /// surface once, on the ask it belongs to.
    retry: StdMutex<Option<RetryNotice>>,
    /// How many times we have asked for a device. See `Step::AwaitingEscrow`.
    asks: StdMutex<u32>,
    /// How many times we have asked for a 2FA code. See `Step::AwaitingTfa`.
    tfa_asks: StdMutex<u32>,
    /// When the wait for the current text's code runs out.
    tfa_deadline: StdMutex<Option<Instant>>,
    /// `TfaPrompt::texts` at the last ask, so a new text can be told from a
    /// retype or a refused switch.
    tfa_texts: StdMutex<u32>,
}

impl Interact for ServerInteract {
    fn get_2fa_code(&self, prompt: TfaPrompt<'_>) -> Option<TfaAnswer> {
        // A new text is one the login counts as sent since the last ask: not a
        // retype, and not a switch Apple refused, both of which still wait on the
        // text before.
        let new_text = {
            let mut texts = self.tfa_texts.lock().unwrap();
            std::mem::replace(&mut *texts, prompt.texts) != prompt.texts
        };
        if new_text && prompt.texted.is_some() {
            slog!(self.id, "{}", sms_phone_line(&prompt));
        }
        // A retype answers the same text as the ask before it, so it shares that
        // ask's window instead of opening a new one. A session then waits on one
        // text no longer than it did before retypes existed, which is also as
        // long as the caller keeps the attempt (airtag-tracker's ATTEMPT_TTL).
        let deadline = {
            let mut deadline = self.tfa_deadline.lock().unwrap();
            match *deadline {
                Some(d) if !new_text => d,
                _ => *deadline.insert(Instant::now() + INPUT_TIMEOUT),
            }
        };
        let wait = deadline.saturating_duration_since(Instant::now());
        // Apple took the code's whole window to refuse it. Publishing the retype
        // anyway would answer the waiting POST with "retryable", then fail the
        // login a moment later with no handler left to report it, so the retyped
        // code would meet a 409 "start over" instead of the real failure.
        if wait.is_zero() {
            slog!(self.id, "no 2FA code (the text's {}s ran out while Apple checked the \
                   last one) — login will fail as bad credentials", INPUT_TIMEOUT.as_secs());
            return None;
        }
        let ask = {
            let mut asks = self.tfa_asks.lock().unwrap();
            *asks += 1;
            *asks
        };
        let code_via = if prompt.texted.is_some() { CodeVia::Sms } else { CodeVia::TrustedDevice };
        let retry = if let Some(refused) = prompt.switch_refused {
            // Nothing new was texted, so the code to type is still the first
            // text's; say so, or the user waits for a text that is not coming.
            let to = prompt.sent_to().map_or(String::new(), |phone| format!(" to {phone}"));
            Some(RetryNotice {
                error: SMS_REFUSED,
                detail: format!("{}. The code already texted{to} still works.",
                                refused.reason.trim_end_matches('.')),
            })
        } else {
            (prompt.refused > 0).then(|| RetryNotice {
                error: BAD_2FA_CODE,
                detail: match code_via {
                    CodeVia::Sms => "Apple says that verification code is wrong. Enter the code \
                                     from the same text message again.",
                    CodeVia::TrustedDevice => "Apple says that verification code is wrong. Enter \
                                               the code from the popup on your Apple device again.",
                }
                .into(),
            })
        };
        let _ = self.step_tx.send(Step::AwaitingTfa {
            sent_to: prompt.sent_to().map(str::to_string),
            code_via,
            ask,
            retry,
            other_phones: other_phones(&prompt)
                .map(|p| OtherPhone { id: p.id, number: p.number_with_dial_code.clone() })
                .collect(),
        });
        let received = tokio::task::block_in_place(|| {
            let rx = self.tfa_rx.lock().unwrap();
            loop {
                match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                    // Posted against an earlier ask while that ask's answer was
                    // still with Apple (a double-submit). The user typed it
                    // before learning the last code was wrong, so it is not their
                    // retype, and sending it would spend one of the text's tries,
                    // and a step toward Apple's lock, on a code already refused.
                    // A stale phone switch would text a phone a second time.
                    Ok((posted_against, _)) if posted_against < ask => continue,
                    other => return other,
                }
            }
        });
        match received {
            Ok((_, answer)) => Some(answer),
            Err(e) => {
                // No code makes login fail as "bad credentials", so a user who
                // never got round to typing the code is reported as if they had
                // mistyped it. Only this line separates them.
                slog!(self.id, "no 2FA code ({}) — login will fail as bad credentials",
                      why_no_input(e, wait));
                None
            }
        }
    }

    fn choose_bottle(&self, devices: &[DeviceInfo]) -> Result<usize, PipelineError> {
        let retry = self.retry.lock().unwrap().take();
        let ask = {
            let mut asks = self.asks.lock().unwrap();
            *asks += 1;
            *asks
        };
        let _ =
            self.step_tx.send(Step::AwaitingEscrow { devices: devices.to_vec(), ask, retry });
        let (idx, passcode) = tokio::task::block_in_place(|| {
            self.escrow_rx.lock().unwrap().recv_timeout(INPUT_TIMEOUT)
        })
        .map_err(|e| {
            slog!(self.id, "no device/passcode ({}) — abandoning the attempt",
                  why_no_input(e, INPUT_TIMEOUT));
            PipelineError::Aborted
        })?;
        if idx >= devices.len() {
            // This check, not the pipeline's identical one, is the one that
            // fires in server mode — so without this line a rejected index
            // leaves no record of what the client actually sent.
            slog!(self.id, "device_index {} out of range 0-{} — rejecting",
                  idx, devices.len().saturating_sub(1));
            return Err(PipelineError::BadDeviceIndex(format!(
                "Invalid device index {idx}. Must be 0-{}.",
                devices.len().saturating_sub(1)
            )));
        }
        *self.passcode.lock().unwrap() = Some(passcode);
        let _ = self.step_tx.send(Step::Running);
        Ok(idx)
    }

    fn get_passcode(&self) -> Result<String, PipelineError> {
        self.passcode.lock().unwrap().take().ok_or(PipelineError::Aborted)
    }

    fn join_retryable(&self, error: &'static str, detail: &str) {
        slog!(self.id, "join failed retryably (code={error}) — asking for another device");
        *self.retry.lock().unwrap() =
            Some(RetryNotice { error, detail: detail.to_string() });
    }
}

/// How `create_session` turns login options into a running session task. In
/// production this is `spawn_session` (the real pipeline); tests inject a
/// scripted spawner so the HTTP handlers can be driven end-to-end without Apple.
/// The id is minted by the caller and passed in, so the tag stamped into
/// `ExportOpts::session_id` and the id returned to the client cannot drift apart.
type Spawner = Arc<dyn Fn(Uuid, ExportOpts) -> Arc<Session> + Send + Sync>;

#[derive(Clone)]
struct AppState {
    sessions: Arc<Mutex<HashMap<Uuid, Arc<Session>>>>,
    expired: Arc<Mutex<HashSet<Uuid>>>,
    anisette: Arc<AnisetteServer>,
    spawn: Spawner,
}

/// Spawn a session task driven by an arbitrary async runner. `spawn_session`
/// uses the real pipeline; tests inject a scripted runner over the same
/// [`ServerInteract`], so the channel/step plumbing is exercised without Apple.
pub fn spawn_session_with<F, Fut>(id: Uuid, runner: F) -> Arc<Session>
where
    F: FnOnce(Arc<ServerInteract>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<Vec<BeaconExport>, PipelineError>> + Send + 'static,
{
    let (step_tx, step_rx) = watch::channel(Step::Starting);
    let (tfa_tx, tfa_rx) = std::sync::mpsc::channel();
    let (escrow_tx, escrow_rx) = std::sync::mpsc::channel();
    let interact = Arc::new(ServerInteract {
        id,
        step_tx,
        tfa_rx: StdMutex::new(tfa_rx),
        escrow_rx: StdMutex::new(escrow_rx),
        passcode: StdMutex::new(None),
        retry: StdMutex::new(None),
        asks: StdMutex::new(0),
        tfa_asks: StdMutex::new(0),
        tfa_deadline: StdMutex::new(None),
        tfa_texts: StdMutex::new(0),
    });
    let started = Instant::now();
    // Run the pipeline on its own task so a panic (e.g. an unwrap on unexpected
    // Apple/CloudKit data) becomes a JoinError the wrapper below can turn into
    // Failed — otherwise the panic unwinds past the step publish and every
    // waiting handler hangs to its timeout. The task also carries the session
    // tag, so rustpush's own log records are attributable to this attempt.
    let inner = tokio::spawn({
        let interact = interact.clone();
        crate::logging::scope(tag(id), async move { runner(interact).await })
    });
    // Held by the Session: this, not the wrapper's handle, is what actually
    // stops the export.
    let abort = inner.abort_handle();
    tokio::spawn({
        let interact = interact.clone();
        async move {
            let final_step = match inner.await {
                Ok(Ok(beacons)) => {
                    slog!(id, "export finished: {} beacon(s) in {:.1}s",
                          beacons.len(), started.elapsed().as_secs_f32());
                    Step::Done { beacons }
                }
                Ok(Err(e)) => {
                    slog!(id, "export failed after {:.1}s: code={} detail={:?}",
                          started.elapsed().as_secs_f32(), e.code(), e.to_string());
                    failed(&e)
                }
                Err(e) => {
                    // The user gets a fixed sentence either way; the log is
                    // the only place the actual panic is recorded against the
                    // session it killed.
                    slog!(id, "export task {} after {:.1}s",
                          join_failure(&e), started.elapsed().as_secs_f32());
                    if e.is_cancelled() {
                        // Our own abort, not a bug. Retiring the session only
                        // drops it from the map: a second request already
                        // waiting on it (a double-submitted /2fa whose twin
                        // timed out and aborted) is still handed this step, and
                        // `extractor_panic` would page us for a timeout.
                        failed(&PipelineError::Aborted)
                    } else {
                        // A panic is our bug, so not `apple_error`: that sent the
                        // search to Apple, and the old "failed unexpectedly" left a
                        // user who had just typed their passcode to assume it was
                        // wrong.
                        Step::Failed {
                            error: "extractor_panic",
                            detail: "Something went wrong on our side and the export \
                                     stopped. This is not a problem with your Apple ID, \
                                     password or passcode, so entering them again won't \
                                     help. Please try again later."
                                .into(),
                        }
                    }
                }
            };
            let _ = interact.step_tx.send(final_step);
        }
    });
    Arc::new(Session {
        step_rx,
        tfa_tx,
        escrow_tx,
        abort,
        last_touch: StdMutex::new(Instant::now()),
    })
}

fn spawn_session(id: Uuid, opts: ExportOpts) -> Arc<Session> {
    spawn_session_with(id, move |io| async move { run_export(opts, io.as_ref()).await })
}

// ── Handlers ────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct StartBody {
    apple_id: String,
    password: String,
}

#[derive(Deserialize)]
struct TfaBody {
    code: String,
}

#[derive(Deserialize)]
struct SmsBody {
    phone_id: u32,
}

#[derive(Deserialize)]
struct EscrowBody {
    device_index: usize,
    passcode: String,
}

async fn healthz() -> Response {
    (StatusCode::OK, Json(json!({"status": "ok"}))).into_response()
}

async fn create_session(State(st): State<AppState>, Json(body): Json<StartBody>) -> Response {
    // Minted here, not inside the spawner, so the tag the pipeline logs and the
    // id the client is handed come from one value — the cross-log join rests on
    // them being the same and nothing downstream can make them differ.
    let id = Uuid::new_v4();
    let opts = ExportOpts {
        apple_id: body.apple_id,
        password: body.password,
        anisette: (*st.anisette).clone(),
        debug: false,
        session_id: tag(id),
    };
    let session = (st.spawn)(id, opts);
    // Track the session BEFORE waiting so that if the client disconnects during
    // the wait (dropping this handler), the task is still reachable by the reaper
    // rather than orphaned.
    let live = {
        let mut sessions = st.sessions.lock().await;
        sessions.insert(id, session.clone());
        // Counted after the insert, under the same lock: `len() + 1` beforehand
        // is a guess that two simultaneous creates make wrong.
        sessions.len()
    };
    slog!(id, "POST /sessions: new attempt (live sessions: {})", live);
    // Wait until login has decided what's next: a 2FA challenge, or — if Apple
    // already trusts this session and skips 2FA — straight to device selection.
    // (Login → the device list can take a bit, so allow a generous window.)
    let mut rx = session.step_rx.clone();
    let outcome = wait_for(&mut rx, START_TIMEOUT, |s| !matches!(s, Step::Starting)).await;
    match &outcome {
        Some(s) => slog!(id, "POST /sessions -> {}", step_name(s)),
        // A timeout here is reported to the user as "Timed out contacting
        // Apple", which reads like an Apple fault even when login is merely
        // slow; the log says how long we actually waited.
        None => slog!(id, "POST /sessions: still starting after {}s — giving up",
                      START_TIMEOUT.as_secs()),
    }
    let (keep, status, body) = start_outcome(id, outcome);
    if !keep {
        session.abort.abort();
        retire(&st, id).await;
    }
    (status, Json(body)).into_response()
}

/// Decide the `POST /sessions` response from login's first real step: a 2FA
/// challenge, or — when Apple skips 2FA — the device list directly. Returns
/// `(keep_session, status, body)`. Pure, so the contract is unit-tested.
fn start_outcome(id: Uuid, outcome: Option<Step>) -> (bool, StatusCode, serde_json::Value) {
    match outcome {
        Some(Step::AwaitingTfa { sent_to, code_via, other_phones, .. }) => (
            true,
            StatusCode::CREATED,
            json!({"session_id": id, "state": "awaiting_2fa", "sent_to": sent_to,
                   "code_via": code_via, "other_phones": other_phones}),
        ),
        Some(Step::AwaitingEscrow { devices, .. }) => (
            true,
            StatusCode::CREATED,
            json!({"session_id": id, "state": "awaiting_passcode", "devices": devices}),
        ),
        Some(Step::Failed { error, detail }) => {
            (false, status_for(error), json!({"error": error, "detail": detail}))
        }
        _ => (
            false,
            status_for("apple_error"),
            json!({"error": "apple_error", "detail": "Timed out contacting Apple."}),
        ),
    }
}

async fn submit_2fa(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<TfaBody>,
) -> Response {
    let session = match touch(&st, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Reject an out-of-order post: the code channel is only drained at
    // AwaitingTfa, so sending now would buffer a value that's consumed
    // sight-unseen later (or never).
    // One borrow feeds both the log and the guard. Taken separately, the
    // pipeline can publish a transition in between and the rejection line names
    // a step that isn't the one that caused it ("at awaiting_2fa, not
    // awaiting_2fa") — a self-contradiction in the record meant to settle it.
    // `posted_against` is the ask this request answers, as in `submit_escrow`.
    let (current, posted_against) = {
        let step = session.step_rx.borrow();
        let ask = match &*step {
            Step::AwaitingTfa { ask, .. } => Some(*ask),
            _ => None,
        };
        (step_name(&step), ask)
    };
    // Never the code itself; its length is what tells an empty submit from a
    // mistyped one, and both reach Apple as the same rejection.
    slog!(id, "POST /2fa: code {} chars, session at {}", body.code.chars().count(), current);
    let Some(posted_against) = posted_against else {
        slog!(id, "POST /2fa rejected: session is at {}, not awaiting_2fa", current);
        return wrong_step();
    };
    let _ = session.tfa_tx.send((posted_against, TfaAnswer::Code(body.code)));
    let mut rx = session.step_rx.clone();
    // A refused code lands back on AwaitingTfa, where this post started, so the
    // ask count, not the shape, says the pipeline has moved on.
    let next = wait_for(&mut rx, START_TIMEOUT, |s| match s {
        Step::AwaitingTfa { ask, .. } => *ask > posted_against,
        _ => true,
    })
    .await;
    match next {
        // Apple refused the code, and the login is waiting for another one for
        // the same text. The session stays alive: retiring it would make the
        // user sign in again, which texts a new code and strands the one they
        // have.
        Some(Step::AwaitingTfa {
            sent_to, code_via, other_phones, retry: Some(RetryNotice { error, detail }), ..
        }) => {
            slog!(id, "POST /2fa -> {error}, retryable: session stays at awaiting_2fa");
            tfa_kept(error, detail, sent_to, code_via, other_phones)
        }
        // A later ask with no retry is a code for a new text, not a retype of
        // this one. The API has no answer for that, so the attempt still ends,
        // but the generic arm below would log "left awaiting_2fa for
        // awaiting_2fa", naming one step as both ends of the move.
        Some(Step::AwaitingTfa { retry: None, .. }) => {
            slog!(id, "POST /2fa: Apple asked for a code from a new text — aborting the \
                   attempt");
            session.abort.abort();
            retire(&st, id).await;
            error_response("apple_error", "Timed out waiting for Apple.".into())
        }
        Some(Step::AwaitingEscrow { devices, .. }) => {
            slog!(id, "POST /2fa -> awaiting_passcode with {} device(s)", devices.len());
            (StatusCode::OK, Json(json!({"state": "awaiting_passcode", "devices": devices})))
                .into_response()
        }
        Some(Step::Failed { error, detail }) => {
            slog!(id, "POST /2fa -> failed: code={error} detail={detail:?}");
            retire(&st, id).await;
            error_response(error, detail)
        }
        // `wait_for` returns None on a timeout *or* a dropped sender, and Some
        // for any other step — reporting all of them as a 180s timeout asserts
        // a cause this branch hasn't established.
        None => {
            slog!(id, "POST /2fa: no answer from Apple within {}s — aborting the attempt",
                  START_TIMEOUT.as_secs());
            session.abort.abort();
            retire(&st, id).await;
            error_response("apple_error", "Timed out waiting for Apple.".into())
        }
        Some(other) => {
            slog!(id, "POST /2fa: left awaiting_2fa for {} — aborting the attempt",
                  step_name(&other));
            session.abort.abort();
            retire(&st, id).await;
            error_response("apple_error", "Timed out waiting for Apple.".into())
        }
    }
}

/// Text the code to another of the account's trusted phones, for a user who does
/// not have the one it went to. The login sends the new text and asks for its
/// code, which `POST /2fa` then answers as usual.
async fn submit_sms(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<SmsBody>,
) -> Response {
    let session = match touch(&st, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // One borrow, for the reason given in `submit_2fa`.
    let (current, awaiting) = {
        let step = session.step_rx.borrow();
        let awaiting = match &*step {
            Step::AwaitingTfa { ask, sent_to, code_via, other_phones, .. } => {
                Some((*ask, sent_to.clone(), *code_via, other_phones.clone()))
            }
            _ => None,
        };
        (step_name(&step), awaiting)
    };
    slog!(id, "POST /sms: phone id {}, session at {}", body.phone_id, current);
    let Some((posted_against, sent_to, code_via, other_phones)) = awaiting else {
        slog!(id, "POST /sms rejected: session is at {}, not awaiting_2fa", current);
        return wrong_step();
    };
    // Only a phone the client was offered: the login would pass any other id to
    // Apple, spending one of the account's texts on a refusal.
    if !other_phones.iter().any(|p| p.id == body.phone_id) {
        slog!(id, "POST /sms rejected: phone id {} is not one of the other phones", body.phone_id);
        return tfa_kept(
            "unknown_phone",
            "That phone is not one of this Apple ID's other trusted phones.".into(),
            sent_to,
            code_via,
            other_phones,
        );
    }
    let _ = session.tfa_tx.send((posted_against, TfaAnswer::TextPhone(body.phone_id)));
    let mut rx = session.step_rx.clone();
    let next = wait_for(&mut rx, START_TIMEOUT, |s| match s {
        Step::AwaitingTfa { ask, .. } => *ask > posted_against,
        _ => true,
    })
    .await;
    match next {
        // Still the text already sent, not a new one: Apple would not text that
        // phone (`sms_refused`, e.g. its send limit), or a code posted to `/2fa`
        // reached Apple first, was refused, and the login dropped this switch as
        // stale (`bad_2fa_code`). Nothing was texted, so the new text's 200
        // would send the user to wait for a text that never comes.
        Some(Step::AwaitingTfa {
            sent_to, code_via, other_phones, retry: Some(RetryNotice { error, detail }), ..
        }) => {
            slog!(id, "POST /sms -> {error}: nothing texted, session stays on the text before");
            tfa_kept(error, detail, sent_to, code_via, other_phones)
        }
        Some(Step::AwaitingTfa { sent_to, code_via, other_phones, .. }) => {
            slog!(id, "POST /sms -> awaiting_2fa for the new text");
            (
                StatusCode::OK,
                Json(json!({"state": "awaiting_2fa", "sent_to": sent_to, "code_via": code_via,
                            "other_phones": other_phones})),
            )
                .into_response()
        }
        // The send failed some other way than Apple refusing it (e.g. Apple
        // unreachable), which the login does not recover from.
        Some(Step::Failed { error, detail }) => {
            slog!(id, "POST /sms -> failed: code={error} detail={detail:?}");
            retire(&st, id).await;
            error_response(error, detail)
        }
        None => {
            slog!(id, "POST /sms: no answer from Apple within {}s — aborting the attempt",
                  START_TIMEOUT.as_secs());
            session.abort.abort();
            retire(&st, id).await;
            error_response("apple_error", "Timed out waiting for Apple.".into())
        }
        // A code posted to `/2fa` got through first: the session stays at
        // awaiting_2fa until the login reaches the devices, so a switch can land
        // after 2FA passed. That `/2fa` is answering with the devices; aborting
        // here would kill the sign-in under it.
        Some(other) => {
            slog!(id, "POST /sms: login moved on to {} (a code got through first) — \
                   switch dropped, session kept", step_name(&other));
            wrong_step()
        }
    }
}

async fn submit_escrow(
    State(st): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<EscrowBody>,
) -> Response {
    let session = match touch(&st, id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Reject an out-of-order post (e.g. /escrow before /2fa): sending now would
    // buffer a (device_index, passcode) tuple that choose_bottle later consumes
    // against a device the user never saw — burning an Apple escrow attempt.
    // One borrow for both the log and the guard — see the note in `submit_2fa`.
    // `posted_against` is the ask this request answers; anything the pipeline
    // publishes later carries a higher count. See `Step::AwaitingEscrow::ask`.
    let (current, posted_against) = {
        let step = session.step_rx.borrow();
        let ask = match &*step {
            Step::AwaitingEscrow { ask, .. } => Some(*ask),
            _ => None,
        };
        (step_name(&step), ask)
    };
    slog!(id, "POST /escrow: device_index={} passcode {} chars, session at {}",
          body.device_index, body.passcode.chars().count(), current);
    let Some(posted_against) = posted_against else {
        slog!(id, "POST /escrow rejected: session is at {}, not awaiting_passcode", current);
        return wrong_step();
    };
    let escrow_started = Instant::now();
    let _ = session.escrow_tx.send((body.device_index, body.passcode));
    let mut rx = session.step_rx.clone();
    let done = wait_for(&mut rx, EXPORT_TIMEOUT, |s| {
        // A retry lands back on AwaitingEscrow, which is also where we started.
        // The ask count, not the shape, is what says the pipeline has moved on:
        // `wait_for` reads the current value first, so matching on shape alone
        // would answer this post with the state it was made against.
        match s {
            Step::Done { .. } | Step::Failed { .. } => true,
            Step::AwaitingEscrow { ask, .. } => *ask > posted_against,
            _ => false,
        }
    })
    .await;
    match done {
        // The device didn't work but the attempt is still good: the pipeline is
        // parked on `choose_bottle` again, holding the login and the 2FA. The
        // session stays alive so the next post picks another device, and the
        // devices ride along so the client needn't have kept them.
        Some(Step::AwaitingEscrow { devices, retry: Some(RetryNotice { error, detail }), .. }) => {
            slog!(id, "POST /escrow -> {error} after {:.1}s, retryable: session stays at \
                   awaiting_passcode with {} device(s)",
                  escrow_started.elapsed().as_secs_f32(), devices.len());
            (
                status_for(error),
                Json(json!({
                    "error": error,
                    "detail": detail,
                    "state": "awaiting_passcode",
                    "retryable": true,
                    "devices": devices,
                })),
            )
                .into_response()
        }
        Some(Step::Done { beacons }) => {
            slog!(id, "POST /escrow -> done: {} beacon(s) in {:.1}s",
                  beacons.len(), escrow_started.elapsed().as_secs_f32());
            remove(&st, id).await;
            let beacons: Vec<_> = beacons.iter().map(beacon_json).collect();
            (StatusCode::OK, Json(json!({"state": "done", "beacons": beacons}))).into_response()
        }
        Some(Step::Failed { error, detail }) => {
            slog!(id, "POST /escrow -> failed after {:.1}s: code={error} detail={detail:?}",
                  escrow_started.elapsed().as_secs_f32());
            retire(&st, id).await;
            error_response(error, detail)
        }
        _ => {
            slog!(id, "POST /escrow: still running after {}s — aborting (extraction \
                   never completed; the user sees an Apple timeout)", EXPORT_TIMEOUT.as_secs());
            // Still running past our budget — abort so the pipeline doesn't keep
            // running (holding extracted keys) with no one able to reach it.
            session.abort.abort();
            retire(&st, id).await;
            error_response("apple_error", "Timed out waiting for Apple.".into())
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

async fn touch(st: &AppState, id: Uuid) -> Result<Arc<Session>, Response> {
    if let Some(s) = st.sessions.lock().await.get(&id) {
        *s.last_touch.lock().unwrap() = Instant::now();
        return Ok(s.clone());
    }
    // Both of these end the user's wizard with "start again" and no other
    // explanation. Expired means we had it and let it go (idle past the TTL, or
    // a failure retired it); not-found means this process never had it at all —
    // which is what a restart or a second service instance looks like.
    if st.expired.lock().await.contains(&id) {
        slog!(id, "request for an expired session -> 410");
        return Err(error_response("session_expired", "This connection attempt expired.".into()));
    }
    // Debug, not info: this is reachable by anyone who can reach the service
    // (on Railway's private network, any co-tenant), it carries no Apple ID, and
    // by construction it names a session this process has no other record of —
    // so it can never be joined to a user, and a client retry loop after a
    // redeploy would otherwise pour unbounded volume into the hosted log store.
    log::debug!("[sess={}] request for an unknown session -> 404 (restart, or never ours)", tag(id));
    Err(error_response("session_not_found", "Unknown connection attempt.".into()))
}

async fn remove(st: &AppState, id: Uuid) {
    st.sessions.lock().await.remove(&id);
}

/// Remove a session and remember it as expired, so a later request for it gets
/// a consistent 410 (rather than 404 depending on which teardown path ran).
async fn retire(st: &AppState, id: Uuid) {
    st.sessions.lock().await.remove(&id);
    st.expired.lock().await.insert(id);
}

/// An error that keeps the session waiting on a code. `retryable` and `state` are
/// what tell a client the session is still live, so every such error carries
/// them, with the phone the text went to and the ones `/sms` can text instead.
fn tfa_kept(
    error: &str,
    detail: String,
    sent_to: Option<String>,
    code_via: CodeVia,
    other_phones: Vec<OtherPhone>,
) -> Response {
    let body = json!({
        "error": error,
        "detail": detail,
        "state": "awaiting_2fa",
        "retryable": true,
        "sent_to": sent_to,
        "code_via": code_via,
        "other_phones": other_phones,
    });
    (status_for(error), Json(body)).into_response()
}

/// 409 for a request that arrives at the wrong point in the flow.
fn wrong_step() -> Response {
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "wrong_step",
            "detail": "This connection isn't ready for that step — start over."
        })),
    )
        .into_response()
}

async fn wait_for(
    rx: &mut watch::Receiver<Step>,
    timeout: Duration,
    pred: impl Fn(&Step) -> bool,
) -> Option<Step> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        {
            let cur = rx.borrow();
            if pred(&cur) {
                return Some(cur.clone());
            }
        }
        match tokio::time::timeout_at(deadline, rx.changed()).await {
            Ok(Ok(())) => continue,
            _ => return None,
        }
    }
}

fn beacon_json(b: &BeaconExport) -> serde_json::Value {
    let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
    let b64_opt = |v: &Option<Vec<u8>>| v.as_ref().map(|x| b64(x));
    json!({
        "identifier": b.identifier,
        "name": b.name,
        "emoji": b.emoji,
        "model": b.model,
        "private_key": b64(&b.private_key),
        "shared_secret": b64(&b.shared_secret),
        "secondary_shared_secret": b64_opt(&b.secondary_shared_secret),
        "secure_locations_shared_secret": b64_opt(&b.secure_locations_shared_secret),
        "public_key": b64_opt(&b.public_key),
        "pairing_date": b.pairing_date,
    })
}

fn status_for(code: &str) -> StatusCode {
    match code {
        "bad_credentials" | BAD_2FA_CODE => StatusCode::UNAUTHORIZED,
        // Apple refusing this account (locked, or refused on our sign-in
        // device): a 401 would say "retype", and nothing the caller sends gets
        // past either.
        "account_locked" | "signin_device_refused" => StatusCode::FORBIDDEN,
        "bad_passcode" | "bad_device_index" | "no_bottles" | "unknown_phone" => {
            StatusCode::BAD_REQUEST
        }
        // Not a malformed request: the passcode was right and the input was
        // valid. What conflicts is the state of the account's keychain trust
        // circle, which no correction to this request can fix.
        "trust_circle_signature" | "device_no_shares" => StatusCode::CONFLICT,
        "session_not_found" => StatusCode::NOT_FOUND,
        "session_expired" => StatusCode::GONE,
        _ => StatusCode::BAD_GATEWAY,
    }
}

fn error_response(code: &str, detail: String) -> Response {
    (status_for(code), Json(json!({"error": code, "detail": detail}))).into_response()
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/sessions", post(create_session))
        .route("/sessions/:id/2fa", post(submit_2fa))
        .route("/sessions/:id/sms", post(submit_sms))
        .route("/sessions/:id/escrow", post(submit_escrow))
        .with_state(state)
}

/// A session is reapable when it has been idle past the TTL AND is not actively
/// running the escrow/CloudKit work (which can legitimately exceed the TTL — we
/// must not abort a live export out from under the escrow handler's 900s wait).
fn is_reapable(s: &Session) -> bool {
    if matches!(&*s.step_rx.borrow(), Step::Running) {
        return false;
    }
    s.last_touch.lock().unwrap().elapsed() > SESSION_TTL
}

async fn reap_loop(st: AppState) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut dead = Vec::new();
        {
            let sessions = st.sessions.lock().await;
            for (id, s) in sessions.iter() {
                if is_reapable(s) {
                    dead.push(*id);
                }
            }
        }
        if dead.is_empty() {
            continue;
        }
        let mut sessions = st.sessions.lock().await;
        let mut expired = st.expired.lock().await;
        for id in dead {
            // Re-check under the lock: a session touched or become active between
            // the scan and now must not be aborted mid-flight.
            match sessions.get(&id) {
                Some(s) if !is_reapable(s) => continue,
                None => continue,
                _ => {}
            }
            if let Some(s) = sessions.remove(&id) {
                // The user was mid-wizard and just walked away for long enough;
                // their next step will 410 with no other trace of why.
                slog!(id, "reaped: idle {:.0}s at {} (TTL {}s)",
                      s.last_touch.lock().unwrap().elapsed().as_secs_f32(),
                      step_name(&s.step_rx.borrow()), SESSION_TTL.as_secs());
                s.abort.abort();
            }
            expired.insert(id);
        }
    }
}

pub async fn serve(port: u16, anisette: AnisetteServer) -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState {
        sessions: Arc::new(Mutex::new(HashMap::new())),
        expired: Arc::new(Mutex::new(HashSet::new())),
        anisette: Arc::new(anisette),
        spawn: Arc::new(spawn_session),
    };
    tokio::spawn(reap_loop(state.clone()));
    // Default to loopback so the security posture is unchanged for local use.
    // Set EXPORT_FINDMY_BIND to a non-loopback address (e.g. `::` for Railway's
    // IPv6 private network) to reach the service from another container.
    let bind_host = std::env::var("EXPORT_FINDMY_BIND").unwrap_or_else(|_| "127.0.0.1".to_string());
    let listener = tokio::net::TcpListener::bind((bind_host.as_str(), port)).await?;
    eprintln!("export-findmy serving on http://{bind_host}:{port}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use icloud_auth::{PhoneChoice, SmsSendReceipt, SwitchRefused, TrustedPhoneNumber};
    use tower::ServiceExt; // oneshot

    #[test]
    fn every_pipeline_code_maps_to_its_own_status() {
        // The codes a client switches on, and the statuses that must not drift
        // into each other — a 4xx that reads as "fix your input" is wrong for a
        // failure the user's input cannot fix.
        assert_eq!(status_for("bad_credentials"), StatusCode::UNAUTHORIZED);
        // A wrong code the user can retype is theirs to fix, like a password.
        assert_eq!(status_for(BAD_2FA_CODE), StatusCode::UNAUTHORIZED);
        // Apple refusing the sign-in is not the caller's to fix, so not the
        // 401 that `bad_credentials` gets.
        assert_eq!(status_for("signin_refused"), StatusCode::BAD_GATEWAY);
        assert_eq!(status_for("account_locked"), StatusCode::FORBIDDEN);
        // Apple refusing this Apple ID on our device: a 401 would say "retype".
        assert_eq!(status_for("signin_device_refused"), StatusCode::FORBIDDEN);
        assert_eq!(status_for("bad_passcode"), StatusCode::BAD_REQUEST);
        assert_eq!(status_for("trust_circle_signature"), StatusCode::CONFLICT);
        // The passcode worked here too; a 400 would tell the user to retype it.
        assert_eq!(status_for("device_no_shares"), StatusCode::CONFLICT);
        assert_eq!(status_for("bad_device_index"), StatusCode::BAD_REQUEST);
        assert_eq!(status_for("no_bottles"), StatusCode::BAD_REQUEST);
        // A phone the client was never offered: the client's to fix.
        assert_eq!(status_for("unknown_phone"), StatusCode::BAD_REQUEST);
        assert_eq!(status_for("session_not_found"), StatusCode::NOT_FOUND);
        assert_eq!(status_for("session_expired"), StatusCode::GONE);
        // Anything unrecognised is upstream's fault, not the caller's.
        assert_eq!(status_for("apple_error"), StatusCode::BAD_GATEWAY);
        // Split out of `apple_error` by code only: retyping fixes none of them,
        // and a client that switches on status must see no change.
        for code in ["sms_refused", "anisette_unavailable", "apple_unavailable", "extractor_panic"] {
            assert_eq!(status_for(code), StatusCode::BAD_GATEWAY, "{code}");
        }
    }

    fn state_with(spawn: Spawner) -> AppState {
        AppState {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            expired: Arc::new(Mutex::new(HashSet::new())),
            anisette: Arc::new(AnisetteServer::V3("https://example".into())),
            spawn,
        }
    }

    /// State whose spawner panics if used — for handler tests that never hit
    /// POST /sessions (healthz, unknown-session).
    fn test_state() -> AppState {
        state_with(Arc::new(|_, _| panic!("spawn should not be called in this test")))
    }

    /// Scripted spawner: normal 2FA flow → two devices → one beacon on Done.
    fn spawn_normal() -> Spawner {
        Arc::new(|id, _opts| {
            spawn_session_with(id, |io| async move {
                let _code = io.get_2fa_code(FIRST_ASK); // parks until POST /2fa
                let idx =
                    io.choose_bottle(&[test_device("GYK3003QMY"), test_device("J9NQHW229W")])?;
                assert!(idx < 2);
                let _pass = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        })
    }

    /// Scripted spawner: 2FA skipped → straight to device selection.
    fn spawn_skip_2fa() -> Spawner {
        Arc::new(|id, _opts| {
            spawn_session_with(id, |io| async move {
                let _idx = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _pass = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        })
    }

    /// Scripted spawner: login fails before 2FA.
    fn spawn_err(mk: fn() -> PipelineError) -> Spawner {
        Arc::new(move |id, _opts| {
            spawn_session_with(id, move |_io| async move {
                Err::<Vec<BeaconExport>, PipelineError>(mk())
            })
        })
    }

    /// Drive one request through the real axum router against shared state.
    async fn req(
        st: &AppState,
        method: &str,
        uri: &str,
        body: &str,
    ) -> (StatusCode, serde_json::Value) {
        let resp = router(st.clone())
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, json)
    }

    /// The login's first ask for a code: nothing refused yet.
    const FIRST_ASK: TfaPrompt<'static> = TfaPrompt {
        refused: 0, phones: &[], texted: None, receipt: None, apple_default: None, texts: 1,
        switch_refused: None,
    };

    fn awaiting_tfa(sent_to: Option<String>) -> Step {
        Step::AwaitingTfa { sent_to, code_via: CodeVia::Sms, ask: 1, retry: None, other_phones: vec![] }
    }

    fn code(c: &str) -> Option<TfaAnswer> {
        Some(TfaAnswer::Code(c.into()))
    }

    /// An account with two trusted phones, in the shape `GET /auth` lists them.
    fn two_phones() -> Vec<TrustedPhoneNumber> {
        serde_json::from_value(json!([
            {"numberWithDialCode": "+386 •• ••• ••34", "lastTwoDigits": "34", "pushMode": "sms", "id": 2},
            {"numberWithDialCode": "+1 (•••) •••-••12", "lastTwoDigits": "12", "pushMode": "sms", "id": 3},
        ]))
        .unwrap()
    }

    /// The prompt for a new text to phone `texted` of `phones`: the sign-in's
    /// first text, or its second after a `UserSwitch`.
    fn texted<'a>(phones: &'a [TrustedPhoneNumber], id: u32, reason: PhoneReason) -> TfaPrompt<'a> {
        TfaPrompt {
            refused: 0,
            phones,
            texted: Some(PhoneChoice { id, reason }),
            receipt: None,
            apple_default: Some(3),
            texts: if reason == PhoneReason::UserSwitch { 2 } else { 1 },
            switch_refused: None,
        }
    }

    fn test_device(serial: &str) -> DeviceInfo {
        DeviceInfo { serial: serial.into(), name: format!("{serial}-name"), model: "TestModel".into() }
    }

    fn sample_beacon() -> BeaconExport {
        BeaconExport {
            identifier: "2006~#abc".into(),
            name: "Keys".into(),
            emoji: "🔑".into(),
            model: "AirTag".into(),
            private_key: vec![1u8; 4],
            shared_secret: vec![2u8; 4],
            secondary_shared_secret: None,
            secure_locations_shared_secret: Some(vec![3u8; 4]),
            public_key: None,
            pairing_date: Some("2026-01-11T19:57:42Z".into()),
        }
    }

    #[test]
    fn log_tag_is_a_prefix_of_the_session_id_the_caller_gets() {
        // The whole point of the tag is cross-log correlation: the caller stores
        // the session id we return and greps our output for it. If the tag were
        // derived some other way (a counter, a hash) that join would silently
        // stop working.
        let id = Uuid::new_v4();
        let t = tag(id);
        assert_eq!(t.len(), 8);
        assert!(id.to_string().starts_with(&t), "{} should start with {}", id, t);
    }

    #[test]
    fn why_no_input_separates_a_slow_user_from_a_torn_down_session() {
        // Both end the attempt identically for the user; only this distinction
        // says whether to look at them or at us.
        use std::sync::mpsc::RecvTimeoutError;
        assert!(why_no_input(RecvTimeoutError::Timeout, INPUT_TIMEOUT).contains("600s"));
        assert!(why_no_input(RecvTimeoutError::Disconnected, INPUT_TIMEOUT).contains("torn down"));
    }

    #[test]
    fn step_name_uses_the_state_names_the_api_reports() {
        // A "wrong step" log line is only useful if the step it names is the one
        // the client was told it was on — the API calls AwaitingEscrow
        // "awaiting_passcode", so the log must too.
        assert_eq!(step_name(&Step::Starting), "starting");
        assert_eq!(step_name(&awaiting_tfa(None)), "awaiting_2fa");
        assert_eq!(step_name(&Step::AwaitingEscrow { devices: vec![], ask: 1, retry: None }),
                   "awaiting_passcode");
        assert_eq!(step_name(&Step::Running), "running");
        assert_eq!(step_name(&Step::Done { beacons: vec![] }), "done");
        assert_eq!(
            step_name(&Step::Failed { error: "apple_error", detail: String::new() }),
            "failed"
        );
    }

    #[tokio::test]
    async fn join_failure_keeps_the_panic_message() {
        // A panicking pipeline is reported to the user as `extractor_panic` with
        // a fixed sentence; this string is the only record of what blew up.
        let err = tokio::spawn(async { panic!("unexpected CloudKit record") })
            .await
            .expect_err("task panicked");
        let msg = join_failure(&err);
        assert!(msg.starts_with("panicked"), "{msg}");
        assert!(msg.contains("unexpected CloudKit record"), "{msg}");

        let handle = tokio::spawn(async { std::future::pending::<()>().await });
        handle.abort();
        let err = handle.await.expect_err("task cancelled");
        assert!(join_failure(&err).starts_with("cancelled"));
    }

    /// Production's panics ("Insert class key not found") came after the user
    /// had typed the device passcode, and were reported as `apple_error` "The
    /// export failed unexpectedly." — Apple blamed for our bug, and nothing
    /// telling the user their passcode was fine.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panicking_export_is_reported_as_ours_not_apples() {
        let session = spawn_session_with(Uuid::new_v4(), |_io| async move {
            panic!("Insert class key not found")
        });
        let mut rx = session.step_rx.clone();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::Failed { .. }))
            .await
            .expect("a panic still ends the session instead of hanging it");
        match step {
            Step::Failed { error, detail } => {
                assert_eq!(error, "extractor_panic");
                assert!(detail.contains("on our side"), "{detail}");
                assert!(detail.contains("not a problem with your"), "{detail}");
            }
            _ => panic!(),
        }
    }

    /// An aborted export is a lapsed attempt, not a panic. A handler still
    /// waiting on the session when another handler aborts it (a double submit)
    /// reports whatever lands here, and `extractor_panic` would alert on a
    /// timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_aborted_export_is_not_reported_as_a_panic() {
        let session = spawn_session_with(Uuid::new_v4(), |_io| async move {
            std::future::pending::<Result<Vec<BeaconExport>, PipelineError>>().await
        });
        session.abort.abort();
        let mut rx = session.step_rx.clone();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::Failed { .. }))
            .await
            .expect("an abort still ends the session");
        match step {
            Step::Failed { error, .. } => assert_eq!(error, "session_expired"),
            _ => panic!(),
        }
    }

    #[tokio::test]
    async fn healthz_ok() {
        let resp = router(test_state())
            .oneshot(
                axum::http::Request::builder()
                    .uri("/healthz")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unknown_session_is_not_found() {
        let st = test_state();
        let resp = router(st)
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/sessions/{}/2fa", Uuid::new_v4()))
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"code":"1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_scripted_session_reaches_done() {
        // A scripted runner drives the REAL ServerInteract, so the channel +
        // step-machine wiring is tested without touching Apple.
        let id = Uuid::new_v4();
        let session = spawn_session_with(id, |io| async move {
            let answer = io.get_2fa_code(FIRST_ASK);
            assert_eq!(answer, code("123456"));
            let idx = io.choose_bottle(&[test_device("GYK3003QMY"), test_device("J9NQHW229W")])?;
            assert_eq!(idx, 1);
            let pass = io.get_passcode()?;
            assert_eq!(pass, "0000");
            Ok(vec![sample_beacon()])
        });

        // AwaitingTfa -> feed code -> AwaitingEscrow.
        let mut rx = session.step_rx.clone();
        session.tfa_tx.send((1, TfaAnswer::Code("123456".into()))).unwrap();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| {
            matches!(s, Step::AwaitingEscrow { .. })
        })
        .await
        .expect("reached escrow");
        match step {
            Step::AwaitingEscrow { devices, .. } => assert_eq!(devices.len(), 2),
            _ => panic!(),
        }

        // Feed the choice + passcode -> Done with the beacon.
        session.escrow_tx.send((1, "0000".into())).unwrap();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::Done { .. }))
            .await
            .expect("reached done");
        match step {
            Step::Done { beacons } => {
                assert_eq!(beacons.len(), 1);
                assert_eq!(beacon_json(&beacons[0])["identifier"], "2006~#abc");
                assert_eq!(beacons[0].secondary_shared_secret, None);
            }
            _ => panic!(),
        }
        let _ = id;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bad_device_index_fails_the_session() {
        let session = spawn_session_with(Uuid::new_v4(), |io| async move {
            io.get_2fa_code(FIRST_ASK);
            let idx = io.choose_bottle(&[test_device("only")])?; // index 5 is out of range
            let _ = io.get_passcode()?;
            Ok(vec![BeaconExport {
                identifier: format!("idx-{idx}"),
                name: String::new(),
                emoji: String::new(),
                model: String::new(),
                private_key: vec![],
                shared_secret: vec![],
                secondary_shared_secret: None,
                secure_locations_shared_secret: None,
                public_key: None,
                pairing_date: None,
            }])
        });
        let mut rx = session.step_rx.clone();
        session.tfa_tx.send((1, TfaAnswer::Code("1".into()))).unwrap();
        wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::AwaitingEscrow { .. }))
            .await
            .unwrap();
        session.escrow_tx.send((5, "0000".into())).unwrap();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::Failed { .. }))
            .await
            .expect("failed");
        match step {
            Step::Failed { error, .. } => assert_eq!(error, "bad_device_index"),
            _ => panic!(),
        }
    }

    #[test]
    fn start_outcome_maps_each_first_step() {
        let id = Uuid::new_v4();

        // Normal: 2FA required. The masked phone is passed through so the
        // client can tell the user which phone the code went to.
        let sent_to = Some("+1 (•••) •••-••12".to_string());
        let (keep, status, body) = start_outcome(id, Some(awaiting_tfa(sent_to)));
        assert!(keep && status == StatusCode::CREATED);
        assert_eq!(body["state"], "awaiting_2fa");
        assert_eq!(body["sent_to"], "+1 (•••) •••-••12");
        assert!(body.get("devices").is_none());

        // Phone unknown: `null`, so the client falls back to generic wording.
        let (_, _, body) = start_outcome(id, Some(awaiting_tfa(None)));
        assert!(body["sent_to"].is_null());
        // Still a text, which `null` alone does not say.
        assert_eq!(body["code_via"], "sms");

        // 2FA skipped: device list returned directly so the client skips /2fa.
        let devices = vec![test_device("GYK3003QMY")];
        let (keep, status, body) = start_outcome(id, Some(Step::AwaitingEscrow { devices, ask: 1, retry: None }));
        assert!(keep && status == StatusCode::CREATED);
        assert_eq!(body["state"], "awaiting_passcode");
        assert_eq!(body["devices"][0]["serial"], "GYK3003QMY");
        assert_eq!(body["devices"][0]["name"], "GYK3003QMY-name");

        // Bad credentials: don't keep the session, surface the error.
        let (keep, status, body) = start_outcome(
            id,
            Some(Step::Failed { error: "bad_credentials", detail: "nope".into() }),
        );
        assert!(!keep && status == StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "bad_credentials");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn skip_2fa_goes_straight_to_escrow() {
        // When login needs no 2FA (Apple already trusts the session), the runner
        // never calls get_2fa_code, so the step goes Starting -> AwaitingEscrow
        // directly and never becomes AwaitingTfa. This is what lets POST /sessions
        // report `awaiting_passcode` and the wizard skip the 2FA screen.
        let session = spawn_session_with(Uuid::new_v4(), |io| async move {
            let idx = io.choose_bottle(&[test_device("GYK3003QMY")])?;
            assert_eq!(idx, 0);
            let _ = io.get_passcode()?;
            Ok(vec![sample_beacon()])
        });
        let mut rx = session.step_rx.clone();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| !matches!(s, Step::Starting))
            .await
            .expect("left Starting");
        assert!(matches!(step, Step::AwaitingEscrow { .. }), "expected escrow, got {step:?}");
    }

    // ── Router-level integration tests (drive the real handlers) ────────────

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_full_flow_start_2fa_escrow() {
        let st = state_with(spawn_normal());

        let (s1, b1) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        assert_eq!(s1, StatusCode::CREATED);
        assert_eq!(b1["state"], "awaiting_2fa");
        let id = b1["session_id"].as_str().unwrap().to_string();

        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"123456"}"#).await;
        assert_eq!(s2, StatusCode::OK);
        assert_eq!(b2["state"], "awaiting_passcode");
        assert_eq!(b2["devices"][0]["serial"], "GYK3003QMY");
        assert_eq!(b2["devices"][1]["serial"], "J9NQHW229W");

        let (s3, b3) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":1,"passcode":"0000"}"#,
        ).await;
        assert_eq!(s3, StatusCode::OK);
        assert_eq!(b3["state"], "done");
        assert_eq!(b3["beacons"][0]["identifier"], "2006~#abc");
        assert_eq!(b3["beacons"][0]["private_key"], "AQEBAQ=="); // base64([1;4])

        // Session is gone after Done.
        let (s4, _) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"x"}"#).await;
        assert_eq!(s4, StatusCode::NOT_FOUND);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn create_session_stamps_the_tag_the_caller_can_grep_for() {
        // The whole cross-log join rests on the pipeline logging the same tag
        // the caller stores. Nothing else drives that stamping — the tag test
        // above checks `tag()` in isolation — so a refactor that dropped it
        // would leave `[sess=]` on every pipeline line and still pass green.
        let stamped: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));
        let captured = stamped.clone();
        let st = state_with(Arc::new(move |id, opts: ExportOpts| {
            *captured.lock().unwrap() = Some(opts.session_id.clone());
            spawn_session_with(id, |io| async move {
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let session_id = b["session_id"].as_str().expect("session_id returned");
        let stamped = stamped.lock().unwrap().clone().expect("spawner saw opts");
        assert_eq!(stamped.len(), 8);
        assert!(session_id.starts_with(&stamped), "{session_id} should start with {stamped}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn abort_stops_the_pipeline_not_just_the_wrapper() {
        // Aborting the wrapper task would only DROP the pipeline's JoinHandle,
        // which detaches it in tokio rather than cancelling it — the export would
        // keep talking to Apple, holding extracted keys, for a session already
        // reported dead. The flag proves the pipeline itself stopped.
        let ran_on = Arc::new(StdMutex::new(false));
        let flag = ran_on.clone();
        let session = spawn_session_with(Uuid::new_v4(), move |_io| async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            *flag.lock().unwrap() = true; // only reached if the abort didn't land
            Ok(vec![sample_beacon()])
        });

        session.abort.abort();
        // Past the sleep the pipeline would have needed to set the flag.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!*ran_on.lock().unwrap(), "aborted pipeline kept running");
        // The wrapper still publishes the cancellation, so waiting handlers are
        // released instead of hanging to their timeout.
        assert!(matches!(&*session.step_rx.borrow(), Step::Failed { .. }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_skip_2fa_returns_devices_from_post_sessions() {
        let st = state_with(spawn_skip_2fa());

        let (s1, b1) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        assert_eq!(s1, StatusCode::CREATED);
        assert_eq!(b1["state"], "awaiting_passcode");
        assert_eq!(b1["devices"][0]["serial"], "GYK3003QMY");
        let id = b1["session_id"].as_str().unwrap().to_string();

        // Straight to escrow — no /2fa call.
        let (s2, b2) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":0,"passcode":"0000"}"#,
        ).await;
        assert_eq!(s2, StatusCode::OK);
        assert_eq!(b2["state"], "done");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retryable_join_keeps_the_session_and_takes_another_device() {
        // A signature failure is the chosen device's fault, not the login's. If
        // it retired the session the user would have to re-enter their password
        // and redo 2FA just to try the other device the error tells them to try.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let devices = [test_device("GYK3003QMY"), test_device("J9NQHW229W")];
                assert_eq!(io.choose_bottle(&devices)?, 0);
                let _ = io.get_passcode()?;
                io.join_retryable(
                    crate::pipeline::TRUST_CIRCLE_SIGNATURE,
                    "signature check failed on a TLK share's signature",
                );
                // The retry: same login, same 2FA, different device.
                assert_eq!(io.choose_bottle(&devices)?, 1);
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();

        let (s1, b1) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":0,"passcode":"0000"}"#,
        ).await;
        assert_eq!(s1, StatusCode::CONFLICT);
        assert_eq!(b1["error"], "trust_circle_signature");
        assert_eq!(b1["retryable"], true);
        assert_eq!(b1["state"], "awaiting_passcode");
        // The devices ride along so the client needn't have kept them.
        assert_eq!(b1["devices"][1]["serial"], "J9NQHW229W");
        // The session is the whole point: it must still be there.
        assert!(!st.sessions.lock().await.is_empty(), "retryable failure retired the session");

        // And the second device actually gets to run. Without an ordering
        // guarantee this post would re-match the retry state it was made
        // against and 409 again, forever.
        let (s2, b2) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":1,"passcode":"1111"}"#,
        ).await;
        assert_eq!(s2, StatusCode::OK, "second device never ran: {b2}");
        assert_eq!(b2["state"], "done");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_code_on_the_users_device_is_named_as_such_until_it_is_accepted() {
        // Apple would not text this number, so the login waits on the code in
        // the popup. A client not told so shows its SMS screen, which tells the
        // user to ignore the one popup that has a working code. The retype has
        // to say it again: its screen is rendered from this reply alone.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let first = TfaPrompt { texts: 0, ..FIRST_ASK };
                assert_eq!(io.get_2fa_code(first), code("111111"));
                assert_eq!(io.get_2fa_code(TfaPrompt { refused: 1, ..first }), code("222222"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        assert_eq!(b["code_via"], "trusted_device", "{b}");
        assert!(b["sent_to"].is_null());
        let id = b["session_id"].as_str().unwrap().to_string();

        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"111111"}"#).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED);
        assert_eq!(b1["error"], BAD_2FA_CODE);
        assert_eq!(b1["code_via"], "trusted_device");
        assert!(!b1["detail"].as_str().unwrap().contains("text message"), "{b1}");

        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"222222"}"#).await;
        assert_eq!(s2, StatusCode::OK, "the retyped code never reached the login: {b2}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_code_keeps_the_session_and_takes_the_code_again() {
        // A wrong code used to retire the session, so the user had to sign in
        // again, which texts a new code and makes the one they have stop
        // working. The runner plays icloud-auth's loop: Apple refuses the first
        // code and the login asks again for the same text.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                let first = texted(&phones, 3, PhoneReason::AppleDefault);
                assert_eq!(io.get_2fa_code(first), code("111111"));
                assert_eq!(io.get_2fa_code(TfaPrompt { refused: 1, ..first }), code("222222"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();

        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"111111"}"#).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED);
        assert_eq!(b1["error"], BAD_2FA_CODE);
        assert_eq!(b1["retryable"], true);
        assert_eq!(b1["state"], "awaiting_2fa");
        // Still the phone the one text went to: nothing new was sent.
        assert_eq!(b1["sent_to"], "+1 (•••) •••-••12");
        assert_eq!(b1["code_via"], "sms");
        // The retype screen can still offer the other phone.
        assert_eq!(b1["other_phones"], json!([{"id": 2, "number": "+386 •• ••• ••34"}]));
        assert!(!st.sessions.lock().await.is_empty(), "a refused code retired the session");

        // The retype reaches the same login. Without the ask count this post
        // would re-match the retry state it was made against and 401 forever.
        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"222222"}"#).await;
        assert_eq!(s2, StatusCode::OK, "the retyped code never reached the login: {b2}");
        assert_eq!(b2["state"], "awaiting_passcode");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_double_submitted_code_is_not_taken_as_the_retype() {
        // The second copy of a double-submitted POST /2fa arrives while the
        // first is with Apple, so it is queued against the same ask. If the
        // retype ask took it, one typo would spend two of the text's tries, and
        // count twice toward Apple locking the account.
        let session = spawn_session_with(Uuid::new_v4(), |io| async move {
            assert_eq!(io.get_2fa_code(FIRST_ASK), code("111111"));
            let retype = io.get_2fa_code(TfaPrompt { refused: 1, ..FIRST_ASK });
            assert_eq!(retype, code("222222"), "the retype took the stale copy");
            Ok(vec![sample_beacon()])
        });
        session.tfa_tx.send((1, TfaAnswer::Code("111111".into()))).unwrap();
        session.tfa_tx.send((1, TfaAnswer::Code("111111".into()))).unwrap(); // the double-submit
        let mut rx = session.step_rx.clone();
        wait_for(&mut rx, Duration::from_secs(5), |s| matches!(s, Step::AwaitingTfa { ask: 2, .. }))
            .await
            .expect("asked for the code again");
        session.tfa_tx.send((2, TfaAnswer::Code("222222".into()))).unwrap();
        let step = wait_for(&mut rx, Duration::from_secs(5), |s| {
            matches!(s, Step::Done { .. } | Step::Failed { .. })
        })
        .await
        .expect("finished");
        assert!(matches!(step, Step::Done { .. }), "{step:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_after_the_window_ends_the_attempt_instead_of_offering_a_retype() {
        // Apple refused the code only once the text's window had run out. A
        // "retryable" reply would send the user to retype into a login that is
        // already failing, and the retype would meet a 409 "start over".
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                io.get_2fa_code(FIRST_ASK);
                *io.tfa_deadline.lock().unwrap() = Some(Instant::now()); // Apple was slow
                match io.get_2fa_code(TfaPrompt { refused: 1, ..FIRST_ASK }) {
                    None => Err(PipelineError::BadCredentials("Bad 2fa code.".into())),
                    Some(_) => unreachable!("asked for a retype after the window"),
                }
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();
        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"111111"}"#).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED);
        assert_eq!(b1["error"], "bad_credentials", "{b1}");
        assert!(b1.get("retryable").is_none(), "{b1}");
        assert!(st.sessions.lock().await.is_empty(), "the failed attempt was kept");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_user_without_the_texted_phone_can_have_another_one_texted() {
        // The bug this exists for: the code went to a phone its owner did not
        // have (user 298's went to her husband's), and the only way out was a
        // new sign-in that texted the same phone again.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                let first = texted(&phones, 3, PhoneReason::AppleDefault);
                assert_eq!(io.get_2fa_code(first), Some(TfaAnswer::TextPhone(2)));
                // The login texted phone 2: a new text, so a new window and tries.
                assert_eq!(io.get_2fa_code(texted(&phones, 2, PhoneReason::UserSwitch)), code("343434"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        assert_eq!(b["sent_to"], "+1 (•••) •••-••12");
        // Masked numbers only, and never the phone already texted.
        assert_eq!(b["other_phones"], json!([{"id": 2, "number": "+386 •• ••• ••34"}]));
        let id = b["session_id"].as_str().unwrap().to_string();

        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/sms"), r#"{"phone_id":2}"#).await;
        assert_eq!(s1, StatusCode::OK, "{b1}");
        assert_eq!(b1["state"], "awaiting_2fa");
        assert_eq!(b1["sent_to"], "+386 •• ••• ••34");
        // The first phone is now the other one, so the user can switch back.
        assert_eq!(b1["other_phones"], json!([{"id": 3, "number": "+1 (•••) •••-••12"}]));

        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"343434"}"#).await;
        assert_eq!(s2, StatusCode::OK, "the new text's code never reached the login: {b2}");
        assert_eq!(b2["state"], "awaiting_passcode");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_phone_that_was_not_offered_is_refused_before_the_login_sees_it() {
        // The login would pass any id to Apple, which spends one of the
        // account's texts on a refusal; the session must stay usable.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                assert_eq!(io.get_2fa_code(texted(&phones, 3, PhoneReason::AppleDefault)), code("121212"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();
        // Phone 3 is the one already texted; 9 is not the account's at all.
        for phone_id in [3, 9] {
            let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/sms"), &format!(r#"{{"phone_id":{phone_id}}}"#)).await;
            assert_eq!(s1, StatusCode::BAD_REQUEST, "{phone_id}: {b1}");
            assert_eq!(b1["error"], "unknown_phone");
            // The session is kept, and the body says so the way every other
            // kept-session error does; without it a client drops the attempt.
            assert_eq!(b1["retryable"], true, "{phone_id}: {b1}");
            assert_eq!(b1["state"], "awaiting_2fa");
            assert_eq!(b1["other_phones"], json!([{"id": 2, "number": "+386 •• ••• ••34"}]));
        }
        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"121212"}"#).await;
        assert_eq!(s2, StatusCode::OK, "{b2}");
    }

    /// The switch the scripted login finds in the channel while "Apple" is still
    /// checking the code posted before it.
    fn switch_posted_meanwhile(io: &ServerInteract) -> Result<(u32, TfaAnswer), std::sync::mpsc::RecvTimeoutError> {
        tokio::task::block_in_place(|| io.tfa_rx.lock().unwrap().recv_timeout(Duration::from_secs(5)))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_switch_after_the_code_got_through_leaves_the_sign_in_alone() {
        // The session shows awaiting_2fa until the login reaches the devices, so
        // a switch can arrive after Apple accepted the code. Aborting then kills
        // a sign-in that passed 2FA, and the devices `/2fa` hands back lead to 410.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                assert_eq!(io.get_2fa_code(texted(&phones, 3, PhoneReason::AppleDefault)), code("121212"));
                assert_eq!(switch_posted_meanwhile(&io), Ok((1, TfaAnswer::TextPhone(2))));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();
        let session = st.sessions.lock().await.get(&id.parse::<Uuid>().unwrap()).cloned().unwrap();
        session.tfa_tx.send((1, TfaAnswer::Code("121212".into()))).unwrap();

        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/sms"), r#"{"phone_id":2}"#).await;
        assert_eq!(s1, StatusCode::CONFLICT, "{b1}");
        assert_eq!(b1["error"], "wrong_step");
        let (s2, b2) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":0,"passcode":"0000"}"#,
        ).await;
        assert_eq!(s2, StatusCode::OK, "the switch killed a sign-in that passed 2FA: {b2}");
        assert_eq!(b2["state"], "done");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_switch_overtaken_by_a_refused_code_says_nothing_was_texted() {
        // Apple refused the code posted just before the switch, so the login
        // asks for that text again and drops the switch as stale. Answering it as
        // the new text sends the user to wait for a text that never comes.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                let first = texted(&phones, 3, PhoneReason::AppleDefault);
                assert_eq!(io.get_2fa_code(first), code("111111"));
                assert_eq!(switch_posted_meanwhile(&io), Ok((1, TfaAnswer::TextPhone(2))));
                assert_eq!(io.get_2fa_code(TfaPrompt { refused: 1, ..first }), code("222222"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();
        let session = st.sessions.lock().await.get(&id.parse::<Uuid>().unwrap()).cloned().unwrap();
        session.tfa_tx.send((1, TfaAnswer::Code("111111".into()))).unwrap();

        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/sms"), r#"{"phone_id":2}"#).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED, "{b1}");
        assert_eq!(b1["error"], BAD_2FA_CODE);
        assert_eq!(b1["retryable"], true);
        assert_eq!(b1["sent_to"], "+1 (•••) •••-••12", "reported a text that was never sent");
        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"222222"}"#).await;
        assert_eq!(s2, StatusCode::OK, "{b2}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_switch_apple_will_not_text_keeps_the_text_already_sent() {
        // Apple's send limit refused the new text. Ending the sign-in would make
        // the user start over, which costs yet another text, while the code
        // already on the first phone still works. The runner plays the library:
        // the same text, the same count of texts, and the refusal on the ask.
        let st = state_with(Arc::new(|id, _opts: ExportOpts| {
            spawn_session_with(id, |io| async move {
                let phones = two_phones();
                let first = texted(&phones, 3, PhoneReason::AppleDefault);
                assert_eq!(io.get_2fa_code(first), Some(TfaAnswer::TextPhone(2)));
                let refused = SwitchRefused { id: 2, reason: "Too many verification codes have been sent." };
                let again = TfaPrompt { switch_refused: Some(refused), ..first };
                assert_eq!(io.get_2fa_code(again), code("121212"));
                let _ = io.choose_bottle(&[test_device("GYK3003QMY")])?;
                let _ = io.get_passcode()?;
                Ok(vec![sample_beacon()])
            })
        }));

        let (_s, b) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b["session_id"].as_str().unwrap().to_string();
        let (s1, b1) = req(&st, "POST", &format!("/sessions/{id}/sms"), r#"{"phone_id":2}"#).await;
        assert_eq!(b1["error"], "sms_refused", "{b1}");
        assert_eq!(s1, status_for("sms_refused"));
        assert_eq!(b1["retryable"], true);
        assert_eq!(b1["state"], "awaiting_2fa");
        // Still the first phone, and the user is told its code still works.
        assert_eq!(b1["sent_to"], "+1 (•••) •••-••12");
        let detail = b1["detail"].as_str().unwrap();
        assert!(detail.starts_with("Too many verification codes have been sent. "), "{detail}");
        assert!(detail.contains("still works"), "{detail}");
        assert!(!st.sessions.lock().await.is_empty(), "a refused switch retired the session");

        let (s2, b2) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"121212"}"#).await;
        assert_eq!(s2, StatusCode::OK, "the first text's code never reached the login: {b2}");
    }

    #[test]
    fn sms_phone_line_records_the_choice_without_the_numbers() {
        // Which phone a code went to, and why, is what tells "texted the wrong
        // person" from "never looked". Last two digits only, as Apple shows them.
        let phones = two_phones();
        assert_eq!(
            sms_phone_line(&texted(&phones, 3, PhoneReason::AppleDefault)),
            "SMS_PHONE phones=[2:34:sms:+386,3:12:sms:+1] apple_default=3 texted=3 reason=apple_default status=none"
        );
        let blind = TfaPrompt {
            texted: Some(PhoneChoice { id: 1, reason: PhoneReason::LookupFailed }),
            ..FIRST_ASK
        };
        assert_eq!(
            sms_phone_line(&blind),
            "SMS_PHONE phones=[] apple_default=none texted=1 reason=lookup_failed status=none"
        );
    }

    /// Apple's reply to an accepted `PUT /auth/verify/phone`, in the shape its 2FA
    /// replies take, with made-up values: masked numbers, a recovery URL with the
    /// account's email in it, and digits that must not reach a log.
    fn accepted_send(cooldown: bool) -> String {
        let phone = json!({"numberWithDialCode": "+44 ••••• ••••58", "obfuscatedNumber": "••••• ••••58",
                           "lastTwoDigits": "58", "pushMode": "sms", "id": 4});
        json!({
            "trustedPhoneNumbers": [phone], "phoneNumber": phone, "trustedPhoneNumber": phone,
            "securityCode": {"length": 6, "tooManyCodesSent": false, "tooManyCodesValidated": false,
                             "securityCodeLocked": false, "securityCodeCooldown": cooldown},
            "mode": "sms", "type": "verification", "authenticationType": "hsa2", "hsa2Account": true,
            "recoveryUrl": "https://iforgot.apple.com/phone/add?prs_account_nm=jane.doe%40example.com&appId=142",
            "aboutTwoFactorAuthenticationUrl": "https://support.apple.com/kb/HT204921",
        })
        .to_string()
    }

    fn one_phone() -> Vec<TrustedPhoneNumber> {
        serde_json::from_value(json!([
            {"numberWithDialCode": "+44 ••••• ••••58", "lastTwoDigits": "58", "pushMode": "sms", "id": 4},
        ]))
        .unwrap()
    }

    #[test]
    fn sms_phone_line_records_apples_reply_to_the_send() {
        // A user with one trusted phone said no text came, after three sends
        // Apple accepted. Whether Apple flagged them (a send limit, a cooldown)
        // is in its reply to each send, so the line carries that reply's flags.
        let phones = one_phone();
        let receipt = SmsSendReceipt::from_reply(200, &accepted_send(true));
        let prompt = TfaPrompt { receipt: Some(&receipt), apple_default: Some(4), ..texted(&phones, 4, PhoneReason::AppleDefault) };
        assert_eq!(
            sms_phone_line(&prompt),
            "SMS_PHONE phones=[4:58:sms:+44] apple_default=4 texted=4 reason=apple_default \
             status=200 mode=sms push_mode=sms code_length=6 tooManyCodesSent=false \
             tooManyCodesValidated=false securityCodeLocked=false securityCodeCooldown=true"
        );
        // A reply that was not JSON says so with `?`, not with a false it never sent.
        let unread = SmsSendReceipt::from_reply(201, "");
        let line = sms_phone_line(&TfaPrompt { receipt: Some(&unread), ..prompt });
        assert!(line.ends_with("status=201 mode=? push_mode=? code_length=? tooManyCodesSent=? \
             tooManyCodesValidated=? securityCodeLocked=? securityCodeCooldown=?"), "{line}");
    }

    #[test]
    fn sms_phone_line_keeps_the_number_and_email_out() {
        // Apple's 2FA replies carry the masked numbers and URL-encoded emails, and
        // production logs are read by people and tools. Every digit run the line
        // has must be one of the fields it means to log: an id, the last two
        // digits, a dial code, the HTTP status, the code length.
        let phones = two_phones();
        let receipt = SmsSendReceipt::from_reply(200, &accepted_send(false));
        let line = sms_phone_line(&TfaPrompt { receipt: Some(&receipt), ..texted(&phones, 3, PhoneReason::UserSwitch) });
        assert!(!line.contains('@') && !line.contains("%40"), "{line}");
        // The masked number holds only allowed digits, so the digit check alone
        // would pass it; its mask is what shows the number got in.
        assert!(!line.contains('•'), "{line}");
        let allowed = ["2", "3", "34", "12", "386", "1", "200", "6"];
        for run in line.split(|c: char| !c.is_ascii_digit()).filter(|r| !r.is_empty()) {
            assert!(allowed.contains(&run), "{run:?} is not a field the line logs: {line}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_bad_credentials_returns_401_and_retires_session() {
        let st = state_with(spawn_err(|| PipelineError::BadCredentials("nope".into())));

        let (s1, b1) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"bad"}"#).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED);
        assert_eq!(b1["error"], "bad_credentials");
        let id = b1.get("session_id").and_then(|v| v.as_str());
        // create_session doesn't return an id on failure, but the reaper/retire
        // path is exercised: no session lingers in the map.
        assert!(id.is_none());
        assert!(st.sessions.lock().await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_escrow_before_2fa_is_rejected_wrong_step() {
        // An out-of-order /escrow must NOT buffer a passcode against the wrong
        // device — it returns 409 and the session stays usable for /2fa.
        let st = state_with(spawn_normal());
        let (_s1, b1) = req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"pw"}"#).await;
        let id = b1["session_id"].as_str().unwrap().to_string();

        let (s2, b2) = req(
            &st, "POST", &format!("/sessions/{id}/escrow"),
            r#"{"device_index":0,"passcode":"0000"}"#,
        ).await;
        assert_eq!(s2, StatusCode::CONFLICT);
        assert_eq!(b2["error"], "wrong_step");

        // The proper /2fa still works afterwards (nothing was consumed).
        let (s3, b3) = req(&st, "POST", &format!("/sessions/{id}/2fa"), r#"{"code":"123456"}"#).await;
        assert_eq!(s3, StatusCode::OK);
        assert_eq!(b3["state"], "awaiting_passcode");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_unknown_session_404_and_expired_410() {
        let st = state_with(spawn_err(|| PipelineError::BadCredentials("nope".into())));
        // Unknown id → 404.
        let random = Uuid::new_v4();
        let (s1, _) = req(&st, "POST", &format!("/sessions/{random}/escrow"),
                          r#"{"device_index":0,"passcode":"0"}"#).await;
        assert_eq!(s1, StatusCode::NOT_FOUND);

        // A failed start retires its id; but create_session doesn't expose it, so
        // assert the expired set is populated and yields 410 for that id.
        req(&st, "POST", "/sessions", r#"{"apple_id":"me","password":"bad"}"#).await;
        let expired: Vec<Uuid> = st.expired.lock().await.iter().copied().collect();
        assert_eq!(expired.len(), 1);
        let (s2, b2) = req(&st, "POST", &format!("/sessions/{}/2fa", expired[0]),
                           r#"{"code":"1"}"#).await;
        assert_eq!(s2, StatusCode::GONE);
        assert_eq!(b2["error"], "session_expired");
    }
}
