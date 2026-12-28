//! The Apple login -> keychain-circle join -> CloudKit fetch pipeline, factored
//! out of `main` so both the interactive CLI and the `--serve` HTTP API can drive
//! it. The three mid-flight inputs (2FA code, escrow-bottle choice, device
//! passcode) are supplied through the [`Interact`] trait: the CLI implements it
//! with stdin prompts, the server with channels parked on HTTP requests.

use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use omnisette::{AnisetteClient, ArcAnisetteClient};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use rustpush::cloudkit::{
    pcs_keys_for_record, should_reset, CloudKitClient, CloudKitState,
    FetchRecordChangesOperation, NO_ASSETS,
};
use rustpush::cloudkit_proto::CloudKitRecord;
use rustpush::findmy::{
    BeaconAccessory, BeaconNamingRecord, BeaconRatchet, KeyAlignmentRecord,
    MasterBeaconRecord, SharedBeaconRecord, FIND_MY_SERVICE, SEARCH_PARTY_CONTAINER,
};
use icloud_auth::{TfaAnswer, TfaPrompt, TrustedPhoneNumber};
use rustpush::keychain::{KeychainClient, KeychainClientState};
use rustpush::{
    login_apple_delegates, APSState, AppleAccount, DebugMutex, DebugRwLock, LoginDelegate,
    OSConfig, PushError, TokenProvider, ZoneKeyMissingReason,
};

use crate::anisette::{AnisetteServer, Provider};
use crate::logging;
use crate::FakeIOSConfig;

/// The serial `FakeIOSConfig` registers for this tool's own device. Every run
/// leaves one such phantom escrow bottle behind; they can never be used to join,
/// so they're filtered out of the device picker.
pub const FAKE_SERIAL: &str = "F2LZN0FAKE00";

/// A trusted device the user can pick to unlock the escrow (by its passcode).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceInfo {
    pub serial: String,
    pub name: String,
    pub model: String,
}

impl DeviceInfo {
    /// Pull a friendly name/model out of Apple's SecureBackup `ClientMetadata`
    /// (keys `device_name`, `device_model_class`, `device_model`), falling back
    /// to the serial when a device didn't record a name.
    fn from_metadata(serial: &str, md: &plist::Value) -> Self {
        let get = |k: &str| {
            md.as_dictionary()
                .and_then(|d| d.get(k))
                .and_then(|v| v.as_string())
                .map(str::to_string)
        };
        DeviceInfo {
            serial: serial.to_string(),
            name: get("device_name").unwrap_or_else(|| serial.to_string()),
            model: get("device_model_class")
                .or_else(|| get("device_model"))
                .unwrap_or_default(),
        }
    }
}

/// One exported AirTag's key material. Key bytes are raw here; the server
/// base64-encodes them and the CLI writes them into plists.
#[derive(Debug, Clone)]
pub struct BeaconExport {
    pub identifier: String,
    pub name: String,
    pub emoji: String,
    pub model: String,
    pub private_key: Vec<u8>,
    pub shared_secret: Vec<u8>,
    pub secondary_shared_secret: Option<Vec<u8>>,
    pub secure_locations_shared_secret: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    /// RFC3339 with whole seconds (Apple's plist parser rejects fractional).
    pub pairing_date: Option<String>,
}

/// The code for [`PipelineError::TrustCircleSignature`]. Named so the server's
/// retry test can drive the same code the pipeline reports.
pub const TRUST_CIRCLE_SIGNATURE: &str = "trust_circle_signature";

/// Failure at a specific pipeline stage, mapped to the API's error codes.
#[derive(Debug)]
pub enum PipelineError {
    /// Reached only when Apple itself judged what the user typed and said no —
    /// a wrong password or a wrong 2FA code. See `login_error`, which is what
    /// keeps everything else (transport, anisette, an unparseable response) out
    /// of here: this variant is a 401, and a 401 tells the user to go and
    /// retype something, which is wrong advice for any of those.
    BadCredentials(String),
    /// Apple turned the sign-in itself away with -80045 "This action cannot be
    /// completed at this time." — not a verdict on the password (that is
    /// -22406), and nothing the user can retype past. Since 2026-10-13 Apple
    /// has answered every sign-in from this tool this way, and AltServer,
    /// Sideloadly and xtool with it. Kept apart from `BadCredentials`, which
    /// is a 401 that client alerting reads as user error, so a refusal of
    /// every sign-in read green for a day. Since 2026-11-18 Apple has done the
    /// same with -22410 "This action could not be completed. Try again.", at
    /// SRP init, for every Apple ID through the same Mac anisette.
    SigninRefused(String),
    /// Apple's -20209 "This Apple Account has been locked for security
    /// reasons": often its answer to a run of wrong passwords, but once it
    /// comes back no password works until the owner unlocks the account at
    /// iforgot.apple.com. Kept apart from `BadCredentials` because that 401
    /// tells the user to retype, and every retry only meets the lock again.
    AccountLocked(String),
    /// Apple's -38607 at the SMS code ("This device is already associated with
    /// other accounts in the Apple Developer Program..."): Apple refusing the
    /// device the sign-in runs from (the anisette machine) for this Apple ID,
    /// after the code. Kept apart from `BadCredentials` because that 401 told
    /// the user the code was wrong, and one customer retyped correct codes
    /// fourteen times into it (2026-12-18). Account-bound, not an outage: it
    /// came back for one Apple ID while every other sign-in got through.
    SigninDeviceRefused(String),
    BadPasscode(String),
    /// The trust-circle join failed a *signature* check, not the passcode. Kept
    /// apart from `BadPasscode` because the two need opposite advice: this one
    /// is reached only after the passcode has already unlocked the escrow
    /// bottle, so "check your passcode" sends the user round a loop that cannot
    /// terminate. Trying a different trusted device is the way out.
    ///
    /// Step 6 reports it too, when the zone Find My needs has no key because
    /// that zone's share failed its signature check. There the session is over,
    /// and another device does not help (see [`ZONE_KEY_UNVERIFIED`]).
    TrustCircleSignature(String),
    /// The chosen device's peer holds no keychain key shares for us, so there
    /// is nothing to join with. Reached after the passcode has worked, like
    /// `TrustCircleSignature`; picking another trusted device gets past it.
    ///
    /// Step 6 reports it too, when no share for the zone Find My needs arrived.
    /// There the session is over, so another device means a new connection.
    DeviceNoShares(String),
    BadDeviceIndex(String),
    NoBottles,
    /// Apple accepted the password, then refused to text the 2FA code: a 423 on
    /// `PUT /auth/verify/phone`, its "This phone number cannot be used at this
    /// time" and "Enter the last code you received or try again later", or its
    /// -28248 "Verification codes can't be sent to this phone number at this
    /// time", which comes on a 500. Kept apart from `Apple` because nothing on
    /// either side is broken — the number is under a send limit only time
    /// lifts, and an immediate retry is refused the same way (production saw
    /// four in one minute) — so a client should tell the user to wait, not page
    /// whoever runs it.
    SmsRefused(String),
    /// Our anisette provisioning host failed — see [`LOGIN_ANISETTE`]. Not
    /// `Apple`: a client that reads `apple_error` as "Apple is refusing us"
    /// looks for the outage in the wrong place.
    AnisetteUnavailable,
    /// Apple's sign-in service answered with an HTML error page where a plist
    /// was promised (`icloud_auth::Error::PlistError`): its "503 Service
    /// Temporarily Unavailable", which from 2026-12-18 to 2026-12-21 came back for
    /// about one sign-in start in three. Kept apart from `Apple` so a client can
    /// alert on it alone: under `apple_error` it shared one label with every
    /// sign-in code we do not know, -20970 from mistyped Apple IDs included.
    AppleUnavailable,
    Apple(String),
    Aborted,
}

impl PipelineError {
    /// The machine-readable code returned in the JSON error body.
    pub fn code(&self) -> &'static str {
        match self {
            PipelineError::BadCredentials(_) => "bad_credentials",
            PipelineError::SigninRefused(_) => "signin_refused",
            PipelineError::AccountLocked(_) => "account_locked",
            PipelineError::SigninDeviceRefused(_) => "signin_device_refused",
            PipelineError::BadPasscode(_) => "bad_passcode",
            PipelineError::TrustCircleSignature(_) => TRUST_CIRCLE_SIGNATURE,
            PipelineError::DeviceNoShares(_) => "device_no_shares",
            PipelineError::BadDeviceIndex(_) => "bad_device_index",
            PipelineError::NoBottles => "no_bottles",
            PipelineError::SmsRefused(_) => "sms_refused",
            PipelineError::AnisetteUnavailable => "anisette_unavailable",
            PipelineError::AppleUnavailable => "apple_unavailable",
            PipelineError::Apple(_) => "apple_error",
            // Aborted is a local input timeout/cancellation, not an Apple fault —
            // the attempt lapsed, so report it as an expired session (410).
            PipelineError::Aborted => "session_expired",
        }
    }
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PipelineError::BadCredentials(m) => write!(f, "{m}"),
            PipelineError::SigninRefused(m) => write!(f, "{m}"),
            PipelineError::AccountLocked(m) => write!(f, "{m}"),
            PipelineError::SigninDeviceRefused(m) => write!(f, "{m}"),
            PipelineError::BadPasscode(m) => write!(f, "{m}"),
            PipelineError::TrustCircleSignature(m) => write!(f, "{m}"),
            PipelineError::DeviceNoShares(m) => write!(f, "{m}"),
            PipelineError::BadDeviceIndex(m) => write!(f, "{m}"),
            PipelineError::NoBottles => {
                write!(f, "No escrow bottles found. Make sure you have another trusted device.")
            }
            PipelineError::SmsRefused(m) => write!(f, "{m}"),
            PipelineError::AnisetteUnavailable => write!(f, "{LOGIN_ANISETTE}"),
            PipelineError::AppleUnavailable => write!(f, "{LOGIN_UPSTREAM}"),
            PipelineError::Apple(m) => write!(f, "{m}"),
            PipelineError::Aborted => write!(f, "The connection attempt was cancelled."),
        }
    }
}

impl std::error::Error for PipelineError {}

/// Shown when the sign-in failed *before* Apple ever judged the credentials —
/// an HTTP error from a GSA endpoint, a response we could not parse.
/// Deliberately says what it is not: the whole point of splitting these out is
/// that the previous blanket `bad_credentials` told users with a correct
/// password to go and retype it.
const LOGIN_UPSTREAM: &str =
    "Could not reach Apple's sign-in service. This is not a problem with your \
     Apple ID or password — please wait a minute and try again.";

/// The anisette provider is *ours* to fix, not Apple's and not the user's, so
/// it does not get [`LOGIN_UPSTREAM`]'s wording. Step 1 logs which anisette
/// host a run used precisely to keep "Apple rejected us" and "our provisioning
/// host was down" apart; folding this into the Apple sentence would throw that
/// distinction away at the one place the user actually reads it — and tell
/// them to wait a minute for something that waiting cannot fix.
const LOGIN_ANISETTE: &str =
    "Could not prepare the sign-in: the provisioning service this tool depends \
     on did not respond. This is not a problem with your Apple ID or password, \
     and it is not Apple — it is on our side. Please try again later.";

/// What the user sees of a failed join. An `EscrowError` displays as rustpush's
/// debug dump of Apple's whole reply, `respBlob` included — an opaque base64
/// blob that means nothing to the user. Only Apple's `message` and `status` go
/// on screen; the full error is already in the log line above the call.
///
/// Every other variant gets a fixed sentence: rustpush's Display strings are
/// written for its developers, and several (`CloudKitError`,
/// `AuthenticationError`, …) are `{:?}` dumps too. A catch-all rather than a
/// per-variant list, so a variant nobody has seen yet cannot leak either. The
/// sentence names no source: the catch-all also covers local failures (a
/// network error), which Apple never returned.
fn join_error_detail(e: &PushError) -> String {
    let PushError::EscrowError(reply) = e else {
        return "an unexpected error occurred".into();
    };
    // Apple's text goes on screen and into the CLI's terminal as-is, so a
    // control character in it gets the same treatment as one in a device name.
    let message = reply
        .as_dictionary()
        .and_then(|d| d.get("message"))
        .and_then(plist::Value::as_string)
        .map(sanitize);
    match (message, escrow_status(reply)) {
        (Some(m), Some(s)) => format!("Apple said \"{m}\" (status {s})"),
        (Some(m), None) => format!("Apple said \"{m}\""),
        (None, Some(s)) => format!("Apple's escrow service returned status {s}"),
        (None, None) => "Apple's escrow service returned an error".into(),
    }
}

/// The `status` of an escrow error reply. Seen as both a string ("-6015") and a
/// number, depending on the endpoint.
fn escrow_status(reply: &plist::Value) -> Option<String> {
    let v = reply.as_dictionary()?.get("status")?;
    v.as_string().map(sanitize).or_else(|| v.as_signed_integer().map(|n| n.to_string()))
}

/// Escrow `recover` refusing the SRP proof built from the passcode: HTTP 409,
/// "CLUBH ERROR: Credential is not verified." Every -6015 in the production
/// logs of 2026-10-11..18 came from `command=recover http=409`, and the users
/// who hit it got through on a later try.
const PASSCODE_NOT_VERIFIED: &str = "-6015";

/// Which `PipelineError` a failed trust-circle join becomes, other than the
/// `BadMsg` signature case the caller handles itself.
///
/// Only -6015 is Apple's verdict on the passcode, so only it is
/// `bad_passcode`, which client alerting reads as user error. Everything else
/// is `apple_error`: filed under the user, an escrow outage would fail every
/// connect while reading green, as -80045 did for a day under
/// `bad_credentials`.
fn join_error(e: &PushError) -> PipelineError {
    match e {
        PushError::EscrowError(reply)
            if escrow_status(reply).as_deref() == Some(PASSCODE_NOT_VERIFIED) =>
        {
            PipelineError::BadPasscode(format!(
                "Joining the keychain trust circle failed: {}. \
                 Check the passcode for this device, or try another device.",
                join_error_detail(e)
            ))
        }
        PushError::PeerNoShares => PipelineError::DeviceNoShares(
            "The device you picked has no keychain keys to share, so the trust \
             circle could not be joined through it. The passcode was accepted."
                .into(),
        ),
        _ => PipelineError::Apple(format!(
            "Joining the keychain trust circle failed: {}. \
             Please try again in a few minutes, or try another device.",
            join_error_detail(e)
        )),
    }
}

/// Whether a join failure belongs to the chosen device rather than the login,
/// so the attempt asks for another device instead of ending. Both come after
/// the passcode worked; `bad_passcode` and `apple_error` end the attempt.
fn another_device_may_help(err: &PipelineError) -> bool {
    matches!(err, PipelineError::TrustCircleSignature(_) | PipelineError::DeviceNoShares(_))
}

/// What a device-side failure tells the user to do next, from what is left to
/// try. "Try a different trusted device" on an account with only one sends the
/// user looking for a device they do not have (user 139).
///
/// `attempts_left` is false once the session is over: the last join attempt,
/// or any step-6 failure. Then the only way to another device is a new
/// connection, password and 2FA included, and the text says so.
fn next_step(devices: usize, untried: usize, attempts_left: bool) -> &'static str {
    match (devices, untried, attempts_left) {
        (..=1, _, _) => "It is the only trusted device on this Apple ID, so there is no \
                         other to try. Signing in to this Apple ID on another iPhone, \
                         iPad or Mac with a passcode set would give one.",
        (_, 0, _) => "None of the trusted devices on this Apple ID could be used for \
                      this step.",
        (_, _, true) => "Pick a different trusted device.",
        (_, _, false) => "To try a trusted device you have not tried yet, start a new \
                          connection; that means signing in again.",
    }
}

/// `err` with `next` appended, for the two failures [`another_device_may_help`]
/// accepts; any other error is returned as it is.
fn with_next_step(err: PipelineError, next: &str) -> PipelineError {
    match err {
        PipelineError::TrustCircleSignature(m) => {
            PipelineError::TrustCircleSignature(format!("{m} {next}"))
        }
        PipelineError::DeviceNoShares(m) => PipelineError::DeviceNoShares(format!("{m} {next}")),
        other => other,
    }
}

/// Step 6 when rustpush skipped the zone's TLK share for failing its
/// signature check. No next step: this is our verifier, not the device. Our
/// encoding of the share's `tlkOwnershipProof` field does not match Apple's, so
/// every share carrying it fails, whichever device the join went through. Both
/// prod sessions that reached this (2026-11-30..12-03) skipped all 20 shares,
/// each with that field, so "try another device" would cost the user a new
/// sign-in and 2FA code to fail the same way.
const ZONE_KEY_UNVERIFIED: &str =
    "The device passcode worked and this connection joined your iCloud Keychain, \
     but the keychain key Find My needs came in a share that failed a signature \
     check on our side, so your Find My data can't be read. This is a problem on \
     our side, not a wrong passcode, and trying another device would not get \
     past it.";

/// Step 6 when no share for the zone reached us at all. Not called a signature
/// fault: nothing failed a check, and the zone may be ProtectedCloudStorage
/// rather than the Find My service's own.
const ZONE_KEY_NOT_SHARED: &str =
    "The device passcode worked and this connection joined your iCloud Keychain, \
     but the keychain key Find My needs did not reach it through the device you \
     picked, so your Find My data can't be read.";

/// What a step-6 `device_no_shares` tells the user to do next. The session is
/// over, so another device means a new connection, and the text names the
/// device the join went through: the next sign-in lists every device again,
/// and a user unsure which one failed picks it again (one user retried 11
/// times). Unlike the join's [`next_step`], "every device tried" here means the
/// others failed the join, not this step.
fn step6_next_step(devices: usize, untried: usize, joined: &str) -> String {
    match (devices, untried) {
        (..=1, _) => next_step(devices, untried, false).to_string(),
        (_, 0) => "The other trusted devices on this Apple ID could not join the trust \
                   circle earlier in this connection, so none is left to try. Signing in \
                   to this Apple ID on another iPhone, iPad or Mac with a passcode set \
                   would give one."
            .to_string(),
        _ => format!(
            "To try a trusted device other than {joined}, start a new connection; that \
             means signing in again."
        ),
    }
}

/// Which `PipelineError` a failed step-6 zone encryption config becomes.
///
/// A zone missing its class key takes the join's codes. A missing share gets
/// [`step6_next_step`]'s advice; a share that failed our signature check gets
/// none, see [`ZONE_KEY_UNVERIFIED`]. Until rustpush returned `ZoneKeyMissing`
/// it panicked the export task, which the server reported as `extractor_panic`.
/// Anything else stays `apple_error`.
fn zone_config_error(e: &PushError, next: &str) -> PipelineError {
    match e {
        PushError::ZoneKeyMissing { reason: ZoneKeyMissingReason::ShareFailedSignature, .. } => {
            PipelineError::TrustCircleSignature(ZONE_KEY_UNVERIFIED.into())
        }
        PushError::ZoneKeyMissing { reason: ZoneKeyMissingReason::NoShare, .. } => {
            with_next_step(PipelineError::DeviceNoShares(ZONE_KEY_NOT_SHARED.into()), next)
        }
        e => PipelineError::Apple(format!("Zone encryption config failed: {e}")),
    }
}

/// Which `PipelineError` a failed [`AppleAccount::login`] becomes.
///
/// `icloud_auth::Error` mixes four unrelated failures behind one type, and
/// mapping the lot to `bad_credentials` is what produced our commonest support
/// case: "it says my password is wrong, but it isn't".
///
/// The discriminator is the *raise site*, not the variant name. `AuthSrp` reads
/// like a rejected password and is not one: all five of its sites are
/// `if !res.status().is_success()` against a GSA endpoint (three on
/// `gsa.apple.com`, two on `gsas.apple.com`), i.e. a non-2xx — and only the one
/// in `send_2fa_to_devices` is even reachable from `login`. A refused SMS send
/// is `SmsSendFailed`, which carries Apple's reason. Apple rejects a password with a **200** carrying `ec != 0`, which
/// arrives here as `AuthSrpWithMessage` — that is where -22406 "Enter the
/// correct password for this Apple Account" comes from. `PlistError` is the
/// same story one layer down: an HTML error page where a plist was promised.
///
/// Matched exhaustively on purpose. `icloud_auth::Error` is not
/// `#[non_exhaustive]`, so a `_` arm would let the next dependency bump add a
/// credential verdict that silently lands in [`LOGIN_UPSTREAM`] — the same bug
/// this function exists to close, pointing the other way, with nothing to catch
/// it. The exhaustive match makes that a build error instead.
fn login_error(e: &icloud_auth::Error) -> PipelineError {
    use icloud_auth::Error as E;
    match e {
        // The two `ec`s that are not about the credentials: Apple refusing the
        // sign-in outright, at either SRP round trip (-22410 arrived at SRP
        // init, before any password proof). Since the refusal can come before
        // Apple checks the password, the detail says this is not Apple calling
        // the password wrong, not that the password is right.
        E::AuthSrpWithMessage(-80045 | -22410, message) => PipelineError::SigninRefused(format!(
            "Apple is refusing sign-ins from tools like this one right now. Apple \
             said: \"{message}\" This is not Apple saying your password is wrong, \
             so entering it again won't help. Please try again later."
        )),
        // Apple's own wording already names the way out (iForgot), so it is
        // passed through like any credential verdict; only the code differs.
        E::AuthSrpWithMessage(-20209, _) => {
            PipelineError::AccountLocked(format!("Apple sign-in failed: {e}"))
        }
        // Apple's own text ends "Please use a different device", which reads as
        // the user's phone or Mac; the device it means is ours, so it is not
        // passed through.
        E::AuthSrpWithMessage(-38607, _) => PipelineError::SigninDeviceRefused(
            "Apple refused this sign-in after the verification code (Apple error \
             -38607). Apple says the device the sign-in runs from is already linked \
             to other accounts in the Apple Developer Program. This is not Apple \
             saying your code is wrong, so entering it again won't help."
                .to_string(),
        ),
        // Apple looked at the password and said no: `check_error` raises
        // `AuthSrpWithMessage` on a 200 with `ec != 0`, carrying wording more
        // specific than anything we would write, so it is passed through. Only
        // the two codes that are Apple's verdict on the password are listed —
        // -22406 "Enter the correct password for this Apple Account." and
        // -20101 "Your Apple ID or password was incorrect." — because this arm
        // is a 401 the client files as the user's fault, which never alerts.
        //
        // `Bad2faCode` is a refusal of the SMS code at
        // `/auth/verify/phone/securitycode` that Apple filed as -21669 (the
        // last wrong code it would take for the text) or gave no reason for (a
        // 5xx page). Any other reason Apple names there arrives as
        // `AuthSrpWithMessage` with its code, like -38607 above, so a refusal
        // that is not about the code no longer reads as a wrong one; only the
        // reasonless 5xx still can. The trusted-device path (`verify_2fa`,
        // through `check_error`) is not reached from `login`, which texts a
        // code instead.
        //
        // `IncorrectCode` is the retypable kind of wrong code, which `login`
        // answers by asking for the code again; it reaches here only from a
        // direct `verify_sms_2fa` call, and means the same thing.
        E::AuthSrpWithMessage(-22406 | -20101, _) | E::Bad2faCode | E::IncorrectCode => {
            PipelineError::BadCredentials(format!("Apple sign-in failed: {e}"))
        }
        // An `ec` this tool has not met. It used to fall into `bad_credentials`
        // above, and that default is how -80045 (2026-10-13) and then -22410
        // (2026-11-18) — Apple refusing every sign-in before any password proof
        // — each read as a day of mistyped passwords with no alert. A code we
        // cannot name is not a verdict on the password, so it goes where the
        // client alerts; Apple's own text and code are passed through, which
        // is also what names the next code to pin above.
        E::AuthSrpWithMessage(..) => PipelineError::Apple(format!("Apple sign-in failed: {e}")),
        // The credentials are fine; the *account* is in a state that blocks
        // this login. Not `bad_credentials`: re-typing the password cannot fix
        // any of them. Each Display string is rustpush's own fixed text, not
        // something Apple sent — `ExtraStep` in particular is the catch-all for
        // any `au` value rustpush does not recognise and drops its payload, so
        // "log in to appleid.apple.com" is a decent guess rather than Apple's
        // instruction. The dropped payload is the reason the log keeps `{:?}`.
        //
        // The other two come from `AppleAccount::get_auth_extras`, which the
        // login calls on every two-factor sign-in to pick the SMS phone.
        // `HardwareKeyError` reaches us: the account has no trusted phone, so
        // no SMS can succeed. `FailedGetting2FAConfig` does not — the login
        // swallows it and sends the code to phone id 1 — and is listed only
        // because the match is exhaustive.
        E::ExtraStep(_) | E::FailedGetting2FAConfig | E::HardwareKeyError => {
            PipelineError::Apple(format!("Apple sign-in failed: {e}"))
        }
        // Apple refused to text the code, after it had accepted the password,
        // so not `bad_credentials` either. Its Display is Apple's own reason
        // when the response carried one (a send limit, a blocked number), else
        // a fixed line naming the step; both beat `LOGIN_UPSTREAM`'s "wait a
        // minute", which sent users into a retry loop Apple kept refusing.
        //
        // Two answers are `sms_refused`: a 423, the status that means "locked",
        // not "broken", and Apple's -28248, which names the phone number as the
        // reason although it comes on a 500. Any other status or code could be
        // Apple's endpoint failing, so it stays `apple_error` and still alerts.
        // The reason is shown in parentheses, not as a quote "Apple said":
        // when the body carries no message, rustpush substitutes its own
        // fallback sentence, which Apple never wrote.
        E::SmsSendFailed { status: 423, message, .. }
        | E::SmsSendFailed { code: Some(-28248), message, .. } => PipelineError::SmsRefused(format!(
            "Apple won't text a verification code to your phone right now \
             ({message}). This is a limit on Apple's side, not a problem with \
             your Apple ID or password, so trying again straight away won't \
             help. Please wait a few hours, then try again."
        )),
        E::SmsSendFailed { .. } => PipelineError::Apple(format!("Apple sign-in failed: {e}")),
        // Our own provisioning dependency, not Apple's service — see
        // `LOGIN_ANISETTE`.
        E::ErrorGettingAnisette(_) => PipelineError::AnisetteUnavailable,
        // Apple's HTML error page where a plist was promised: its own code so
        // it can alert apart from codes we do not know (see `AppleUnavailable`).
        E::PlistError(_) => PipelineError::AppleUnavailable,
        // Transport or a response we could not parse — nothing about the
        // user's input. The variant and its payload are in the log line above;
        // the user gets a sentence they can act on instead.
        E::Parse
        | E::AuthSrp
        | E::HappyBirthdayError
        | E::ReqwestError(_)
        | E::SerdeError(_) => PipelineError::Apple(LOGIN_UPSTREAM.to_string()),
    }
}

/// Supplies the three inputs that arrive mid-login. Must be `Send + Sync` so the
/// server can drive the pipeline from a spawned task (`&dyn Interact` is captured
/// by the login closure). `get_2fa_code` is rustpush's login closure: the prompt
/// carries the account's trusted phones, the one the code was texted to and why
/// (`sent_to()` is its masked number, e.g. "+1 (•••) •••-••12", `None` when
/// rustpush could not tell), and `refused`, how many codes Apple has refused for
/// that text; above 0 the ask is a retype of the same text. The answer is the
/// code, or `TfaAnswer::TextPhone` with one of `other_phones` to text that phone
/// instead and be asked again. `None` (no answer arrived) fails the login
/// without sending Apple anything.
pub trait Interact: Send + Sync {
    fn get_2fa_code(&self, prompt: TfaPrompt<'_>) -> Option<TfaAnswer>;
    fn choose_bottle(&self, devices: &[DeviceInfo]) -> Result<usize, PipelineError>;
    fn get_passcode(&self) -> Result<String, PipelineError>;
    /// A join failed in a way a *different* device can get past, and the
    /// pipeline is about to ask again. Implementors show this to the user; the
    /// next `choose_bottle` is the retry. Defaulted to nothing so a driver that
    /// only ever offers one device needn't care.
    fn join_retryable(&self, _error: &'static str, _detail: &str) {}
}

/// How many devices the user may try before the attempt is spent. A signature
/// failure is a property of the device chosen, not of the login, so the user
/// gets to work down the list — but not forever: each try is a real escrow
/// recovery against Apple, and an unbounded loop would let a stuck client spend
/// them all.
const MAX_JOIN_ATTEMPTS: usize = 3;

/// How many codes the user may type for one text before the sign-in is spent.
/// Enough for a typo and then the stale-text mix-up (a code from an earlier
/// attempt's text), which are the refusals production shows. Not more: each
/// refused code counts toward Apple locking the account, and once the text is
/// the problem a fresh sign-in, which sends a new one, is the way through.
/// Apple can stop the retypes sooner (see `icloud_auth::TfaPrompt`).
const MAX_CODE_TRIES: u32 = 3;

/// How many times one sign-in may switch phones. Enough to reach every phone on
/// a three-phone account. Not more: each switch is a text toward Apple's send
/// limit (`sms_refused`, which then blocks a fresh sign-in too), and brings three
/// fresh code tries toward its lock.
const MAX_PHONE_SWITCHES: u32 = 2;

/// The account's trusted phones other than the one the code went to: the ones a
/// user who does not have that phone can ask to be texted instead. None once the
/// sign-in has used its `MAX_PHONE_SWITCHES`.
pub fn other_phones<'a>(prompt: &TfaPrompt<'a>) -> impl Iterator<Item = &'a TrustedPhoneNumber> {
    let texted = prompt.texted.map(|t| t.id);
    // `texts` counts the first text too, so the switches made are one fewer.
    let can_switch = prompt.texts <= MAX_PHONE_SWITCHES;
    prompt.phones.iter().filter(move |p| can_switch && Some(p.id) != texted)
}

/// The next 2FA answer for the login, or `None` once `MAX_CODE_TRIES` codes for
/// this text have been refused, which fails the sign-in as a wrong code
/// without asking the user for another.
fn next_code(io: &dyn Interact, prompt: TfaPrompt<'_>) -> Option<TfaAnswer> {
    if prompt.refused >= MAX_CODE_TRIES {
        return None;
    }
    io.get_2fa_code(prompt)
}

pub struct ExportOpts {
    pub apple_id: String,
    pub password: String,
    pub anisette: AnisetteServer,
    pub debug: bool,
    /// Short tag identifying this run in the log. In `--serve` this is the
    /// session id the HTTP API handed the caller, so a line here can be joined
    /// to the caller's own record of the same attempt; the CLI passes "cli".
    /// One Apple ID can have two attempts in flight (a user who retries), and
    /// their lines interleave — the Apple ID prefix alone doesn't separate them.
    pub session_id: String,
}

/// What this process calls itself to `gsa.apple.com`: `akd` on macOS 26.5.
/// Since 2026-12-28 Apple's edge resets the connection, before any reply, when
/// an `akd` agent names an old CFNetwork: 1568.300.101 and below are refused,
/// 3826.600.41 and above get an answer. Darwin is not checked. rustpush
/// hard-codes 1494.0.7, which every sign-in then died on.
const AKD_USER_AGENT: &str = "akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0";

fn sign_in_config(config: &dyn OSConfig) -> omnisette::LoginClientInfo {
    let mut info = config.get_gsa_config(&APSState::default(), false);
    info.akd_user_agent = AKD_USER_AGENT.into();
    info
}

/// Signs in as the Mac a headers server named. Apple accepted that Mac's
/// anisette under every identity tried, but only the matching one is what a
/// real Mac sends; the Android ADI it replaces is what Apple refuses (-80045).
fn claim_anisette_machine(mut info: omnisette::LoginClientInfo, identity: &str) -> omnisette::LoginClientInfo {
    info.mme_client_info = identity.into();
    info.mme_client_info_akd = identity.into();
    info
}

pub async fn run_export(
    opts: ExportOpts,
    io: &dyn Interact,
) -> Result<Vec<BeaconExport>, PipelineError> {
    let debug = opts.debug;
    let config: Arc<dyn OSConfig> = Arc::new(FakeIOSConfig::new());
    let started = std::time::Instant::now();

    // `apple_id` arrives unvalidated from the caller's JSON body. Interpolated
    // raw, a newline in it forges a whole log record — including one carrying
    // another session's tag, which poisons exactly the cross-log join these
    // lines exist to support.
    let apple_id = sanitize(&opts.apple_id);

    // Every log line is prefixed with the Apple ID and the run's session tag so
    // concurrent `--serve` runs — including two attempts by the same account —
    // can be told apart in interleaved output.
    macro_rules! log {
        ($($arg:tt)*) => {
            eprintln!("[{}] [sess={}] {}", apple_id, opts.session_id, format_args!($($arg)*))
        };
    }

    // Until this existed, a failed export logged NOTHING: every `?` turned into
    // an HTTP error body for the caller and the log simply stopped at the last
    // step that had succeeded, so a user's screenshot could not be tied to the
    // step that produced it. Both `{}` and `{:?}` are logged on purpose —
    // rustpush's Display collapses unrelated failures onto the same words (the
    // "Bad message" users report is `PushError::BadMsg`), and only the Debug
    // form names the variant. The step number and elapsed time separate an
    // Apple rejection from a stall.
    macro_rules! step_failed {
        ($step:expr, $variant:path, $msg:literal, $e:expr) => {{
            let e = $e;
            log!("!! FAILED at {} after {:.1}s: {} [{:?}]", $step, started.elapsed().as_secs_f32(), e, e);
            $variant(format!(concat!($msg, ": {}"), e))
        }};
        // No underlying error — a response that is simply missing a field we
        // need. The `{:?}` form above earns its place only for a rustpush error
        // whose variant name it reveals; for a message we wrote ourselves it
        // would just print the same words twice, in the log and in the API's
        // `detail`.
        ($step:expr, $variant:path, $msg:literal) => {{
            log!("!! FAILED at {} after {:.1}s: {}", $step, started.elapsed().as_secs_f32(), $msg);
            $variant($msg.to_string())
        }};
    }

    // ── Step 1: Create anisette client ──────────────────────────────
    // The anisette server is third-party and has broken before; naming which
    // one this run used is the difference between "Apple rejected us" and "our
    // provisioning host was down".
    log!("[1/7] Connecting to anisette server ({})...", opts.anisette);
    let anisette_config_path = PathBuf::from_str("anisette_state").unwrap();
    std::fs::create_dir_all(&anisette_config_path).ok();

    let mut login_info = sign_in_config(config.as_ref());

    let anisette_client: ArcAnisetteClient<Provider> = Arc::new(Mutex::new(AnisetteClient::new(
        Provider::new(&opts.anisette, login_info.clone(), anisette_config_path),
    )));
    if let AnisetteServer::Headers(_) = &opts.anisette {
        let identity = anisette_client.lock().await.get_headers().await
            .map_err(|e| format!("{e} [{e:?}]"))
            // A host that answers without this header is as unusable as one
            // that is down; indexing the map would panic the task instead.
            .and_then(|headers| headers.get("X-Mme-Client-Info").cloned()
                .ok_or_else(|| "headers host sent no X-Mme-Client-Info".to_string()))
            .map_err(|e| {
                log!("!! FAILED at [1/7] anisette after {:.1}s: {}",
                     started.elapsed().as_secs_f32(), e);
                // The same host `login_error` reports as `anisette_unavailable`
                // for `ErrorGettingAnisette`; this is its first contact, so an
                // outage lands here, not there.
                PipelineError::AnisetteUnavailable
            })?;
        // Device model and OS only: which identity Apple was shown.
        log!("  Signing in as anisette machine {}", identity);
        login_info = claim_anisette_machine(login_info, &identity);
    }

    // ── Step 2: Login to Apple ──────────────────────────────────────
    log!("[2/7] Logging in to Apple ID...");
    let apple_id_clone = opts.apple_id.clone();
    let password_hash: Vec<u8> = Sha256::digest(opts.password.as_bytes()).to_vec();
    let appleid_closure = move || (apple_id_clone.clone(), password_hash.clone());
    let tfa_closure = |prompt: TfaPrompt<'_>| {
        if prompt.refused > 0 {
            log!("   Apple refused code {}/{} for this text", prompt.refused, MAX_CODE_TRIES);
        }
        next_code(io, prompt)
    };

    let account =
        AppleAccount::login(appleid_closure, tfa_closure, login_info, anisette_client.clone())
            .await
            .map_err(|e| {
                // Not `step_failed!`: the log keeps the full error (and its
                // variant, via `{:?}`) while the user-facing message depends on
                // which kind of failure it was — see `login_error`.
                log!("!! FAILED at [2/7] login after {:.1}s: {} [{:?}]",
                     started.elapsed().as_secs_f32(), e, e);
                login_error(&e)
            })?;

    // These three were `expect`/`unwrap`: a panic unwinding out of the pipeline
    // task, which the server can only report as `extractor_panic` with no step
    // attribution. A login that returns no SPD is a real (if rare) Apple
    // response, so it gets a logged, attributable failure like any other.
    // `spd["DsPrsId"]` would be the same panic by another route — plist's
    // `Dictionary` indexes through `IndexMap`, which panics on an absent key
    // (rustpush's own code writes `.expect("no dsid???")` there, so a missing
    // key is the expected failure, not an impossible one) — hence `get`.
    let spd = account.spd.as_ref().ok_or_else(|| {
        step_failed!("[2/7] login", PipelineError::Apple, "No SPD after login")
    })?;
    let dsid = spd
        .get("DsPrsId")
        .and_then(|v| v.as_unsigned_integer())
        .ok_or_else(|| {
            step_failed!("[2/7] login", PipelineError::Apple, "No DsPrsId in SPD")
        })?
        .to_string();
    let adsid = spd
        .get("adsid")
        .and_then(|v| v.as_string())
        .ok_or_else(|| {
            step_failed!("[2/7] login", PipelineError::Apple, "No adsid in SPD")
        })?
        .to_string();
    log!("  Logged in (dsid={}) after {:.1}s", dsid, started.elapsed().as_secs_f32());

    // ── Step 3: Get MobileMe delegate ───────────────────────────────
    log!("[3/7] Fetching MobileMe delegate...");
    let delegates =
        login_apple_delegates(&account, None, config.as_ref(), &[LoginDelegate::MobileMe])
            .await
            .map_err(|e| {
                step_failed!("[3/7] MobileMe delegate", PipelineError::Apple, "MobileMe delegate failed", e)
            })?;
    let mobileme = delegates.mobileme.ok_or_else(|| {
        step_failed!("[3/7] MobileMe delegate", PipelineError::Apple, "No MobileMe delegate returned")
    })?;

    // ── Step 4: Create CloudKit + Keychain clients ──────────────────
    log!("[4/7] Setting up CloudKit & Keychain...");
    let keychain_state = KeychainClientState::new(dsid.clone(), adsid.clone(), &mobileme)
        .unwrap_or_else(|| {
            log!("  (escrowProxyUrl not in MobileMe config, using default)");
            KeychainClientState::new_with_host(
                dsid.clone(),
                adsid.clone(),
                "https://p97-escrowproxy.icloud.com:443".to_string(),
            )
        });

    let account_arc = Arc::new(DebugMutex::new(account));
    let token_provider = TokenProvider::new(account_arc.clone(), config.clone());
    token_provider.set_mme_delegate(mobileme).await;

    let cloudkit_state = CloudKitState::new(dsid.clone()).ok_or_else(|| {
        step_failed!("[4/7] CloudKit setup", PipelineError::Apple, "Failed to create CloudKitState")
    })?;
    let cloudkit = Arc::new(CloudKitClient {
        state: DebugRwLock::new(cloudkit_state),
        anisette: anisette_client.clone(),
        config: config.clone(),
        token_provider: token_provider.clone(),
    });

    let keychain = Arc::new(KeychainClient {
        anisette: anisette_client.clone(),
        token_provider: token_provider.clone(),
        state: DebugRwLock::new(keychain_state),
        config: config.clone(),
        update_state: Box::new(|_| {}),
        container: tokio::sync::Mutex::new(None),
        security_container: tokio::sync::Mutex::new(None),
        client: cloudkit.clone(),
    });

    // ── Step 5: Join iCloud Keychain circle via escrow ────────────
    log!("[5/7] Joining iCloud Keychain trust circle...");
    let all_bottles = keychain
        .get_viable_bottles()
        .await
        .map_err(|e| {
            step_failed!("[5/7] fetch escrow bottles", PipelineError::Apple,
                         "Fetching escrow bottles failed", e)
        })?;
    let total_bottles = all_bottles.len();
    // Drop this tool's own phantom device (one per past run) so the picker only
    // offers real, usable trusted devices.
    let bottles: Vec<_> = all_bottles
        .into_iter()
        .filter(|(_, meta)| meta.serial != FAKE_SERIAL)
        .collect();
    // Both counts: "no usable devices" reads very differently when Apple
    // returned nothing at all than when every bottle we got was our own phantom.
    log!("  Escrow bottles: {} returned, {} usable (dropped {} of our own)",
         total_bottles, bottles.len(), total_bottles - bottles.len());
    if bottles.is_empty() {
        log!("!! FAILED at [5/7] escrow bottles after {:.1}s: no usable bottles",
             started.elapsed().as_secs_f32());
        return Err(PipelineError::NoBottles);
    }
    let devices: Vec<DeviceInfo> = bottles
        .iter()
        .map(|(_, meta)| DeviceInfo::from_metadata(&meta.serial, &meta.client_metadata))
        .collect();
    log!("  Found {} usable device(s):", devices.len());
    for (i, d) in devices.iter().enumerate() {
        // Device names come from Apple, i.e. from whatever the user typed into
        // Settings — the same forged-record hole as `apple_id`, from the other
        // direction.
        log!("    [{}] {} ({}) [{}]", i, sanitize(&d.name), sanitize(&d.model), sanitize(&d.serial));
    }
    // A signature failure or a peer with no key shares is a property of the
    // device the user picked, not of the login: the passcode was right, and
    // what failed is that device's part of the circle. The way through is
    // another device — so ask again rather than failing the attempt, which
    // would cost the user their password and 2FA to retry the one thing the
    // error tells them to do.
    //
    // Only devices not yet tried are offered: both failures are properties of
    // the device, so the same one fails the same way and would spend an attempt.
    // The index the driver returns is into what it was offered.
    let mut untried: Vec<usize> = (0..bottles.len()).collect();
    // Which device the join went through, for step 6's advice.
    let mut joined = None;
    for attempt in 1..=MAX_JOIN_ATTEMPTS {
        let offered: Vec<DeviceInfo> = untried.iter().map(|&i| devices[i].clone()).collect();
        let pick = io.choose_bottle(&offered).inspect_err(|e| {
            log!("!! FAILED at [5/7] device choice after {:.1}s: {} [{:?}]",
                 started.elapsed().as_secs_f32(), e, e);
        })?;
        if pick >= offered.len() {
            log!("!! FAILED at [5/7] device choice: index {} out of range 0-{}",
                 pick, offered.len().saturating_sub(1));
            return Err(PipelineError::BadDeviceIndex(format!(
                "Invalid device index {pick}. Must be 0-{}.",
                offered.len().saturating_sub(1)
            )));
        }
        let bottle_idx = untried.remove(pick);
        let (bottle, _) = &bottles[bottle_idx];
        let passcode = io.get_passcode().inspect_err(|e| {
            log!("!! FAILED at [5/7] passcode input after {:.1}s: {} [{:?}]",
                 started.elapsed().as_secs_f32(), e, e);
        })?;
        // The passcode's length, never the passcode: a Mac wants its login
        // password while a phone wants 4/6 digits, and the commonest support case
        // is someone typing the wrong one of those for the device they picked.
        // Characters, not `len()`'s UTF-8 bytes — an accented Mac password would
        // otherwise report a length the user never typed, undercutting the one
        // thing the line is for.
        log!("  Attempt {}/{} — using device [{}]: {} ({}) [{}], passcode {} chars",
             attempt, MAX_JOIN_ATTEMPTS, bottle_idx,
             sanitize(&devices[bottle_idx].name), sanitize(&devices[bottle_idx].model),
             sanitize(&devices[bottle_idx].serial), passcode.chars().count());

        let join_started = std::time::Instant::now();
        let Err(e) = keychain
            .join_clique_from_escrow(bottle, passcode.as_bytes(), b"findmy-export")
            .await
        else {
            log!("  Joined keychain trust circle in {:.1}s!", join_started.elapsed().as_secs_f32());
            joined = Some(bottle_idx);
            break;
        };

        log!("!! FAILED at [5/7] join trust circle after {:.1}s ({:.1}s in the join): {} [{:?}]",
             started.elapsed().as_secs_f32(), join_started.elapsed().as_secs_f32(), e, e);
        // This call fails for several unrelated reasons and only some of them
        // are the passcode. `PushError::BadMsg` in particular is a *signature*
        // verification failure, reached only after the passcode has already
        // unlocked the bottle — a genuinely wrong passcode fails earlier, in the
        // escrow SRP exchange, as an escrow/HTTP error. So BadMsg gets its own
        // message: telling that user to re-check their passcode sends them round
        // a loop that cannot terminate.
        //
        // rustpush logs the identical "Signature verification failed" at all
        // four sites, so which one it was comes from `logging`'s checkpoint —
        // available here at the default log level, with no keychain contents
        // spilled to get it. See `logging::CHECKPOINTS`.
        let err = if matches!(e, PushError::BadMsg) {
            let failing = match logging::last_checkpoint() {
                Some(c) => {
                    log!("   last keychain checkpoint: {:?}", c.prefix());
                    c.verifies()
                }
                // Nothing reached: the first check in the join is the bottle's own
                // escrowed-key signature, which rustpush verifies before the peer
                // lookup that logs the first checkpoint.
                None => Some("the escrow bottle's own escrowed-key signature"),
            };
            match failing {
                Some(what) => log!("   => signature check failed on {what} — NOT a rejected \
                                    passcode (the bottle had already decrypted)"),
                // A checkpoint with no check after it. Saying which signature failed
                // would be a guess, and the guess is the thing this whole path
                // exists to stop.
                None => log!("   => BadMsg at a point with no expected signature check; \
                              not one of the known join sites"),
            }
            PipelineError::TrustCircleSignature(format!(
                "Joining the keychain trust circle failed a signature check on {}. \
                 This is not a wrong passcode — the device passcode already worked.",
                failing.unwrap_or("an unidentified signature")
            ))
        } else {
            join_error(&e)
        };
        if !another_device_may_help(&err) {
            return Err(err);
        }
        // Retrying needs somewhere to go: an untried device, and an attempt left.
        let attempts_left = attempt < MAX_JOIN_ATTEMPTS;
        let err = with_next_step(err, next_step(devices.len(), untried.len(), attempts_left));
        if untried.is_empty() || !attempts_left {
            log!("   => no retry ({}); ending the attempt",
                 if untried.is_empty() { "no untried device" } else { "attempts spent" });
            return Err(err);
        }
        // Round again: `join_retryable` lets the driver report this, and the
        // next `choose_bottle` collects another device.
        log!("   => asking for another device (attempt {}/{})", attempt + 1, MAX_JOIN_ATTEMPTS);
        io.join_retryable(err.code(), &err.to_string());
    }

    // ── Step 6: Fetch BeaconStore records from CloudKit ─────────────
    log!("[6/7] Fetching FindMy accessories from CloudKit...");
    let container = SEARCH_PARTY_CONTAINER
        .init(cloudkit.clone())
        .await
        .map_err(|e| {
            step_failed!("[6/7] CloudKit container init", PipelineError::Apple,
                         "CloudKit container init failed", e)
        })?;
    let beacon_zone = container.private_zone("BeaconStore".to_string());
    let key = container
        .get_zone_encryption_config(&beacon_zone, &keychain, &FIND_MY_SERVICE)
        .await
        .map_err(|e| {
            log!("!! FAILED at [6/7] zone encryption config after {:.1}s: {} [{:?}]",
                 started.elapsed().as_secs_f32(), e, e);
            let joined_name = joined.map_or("the device you picked", |i| devices[i].name.as_str());
            zone_config_error(&e, &step6_next_step(devices.len(), untried.len(), joined_name))
        })?;

    let mut beacon_records: HashMap<String, MasterBeaconRecord> = HashMap::new();
    let mut naming_records: HashMap<String, (String, BeaconNamingRecord)> = HashMap::new();
    let mut alignment_records: HashMap<String, (String, KeyAlignmentRecord)> = HashMap::new();

    let mut result =
        FetchRecordChangesOperation::do_sync(&container, &[(beacon_zone.clone(), None)], &NO_ASSETS)
            .await;
    if should_reset(result.as_ref().err()) {
        // A retried sync that then succeeds looks identical to a first-try
        // success, and a second failure looks like a single one.
        log!("  CloudKit sync asked for a reset; retrying once");
        result = FetchRecordChangesOperation::do_sync(
            &container,
            &[(beacon_zone.clone(), None)],
            &NO_ASSETS,
        )
        .await;
    }

    // `.remove(0)` and the per-change field accesses below were unwraps on data
    // Apple controls — the least predictable input in the whole pipeline, and
    // the panic source `spawn_session_with` names when it explains why the
    // pipeline runs on its own task. A panic here reaches the user as
    // `extractor_panic` with no step attribution at all, which is the failure
    // class this instrumentation exists to remove.
    let mut zones = result.map_err(|e| {
        step_failed!("[6/7] CloudKit fetch", PipelineError::Apple, "CloudKit fetch failed", e)
    })?;
    if zones.is_empty() {
        return Err(step_failed!("[6/7] CloudKit fetch", PipelineError::Apple,
                                "CloudKit returned no BeaconStore zone"));
    }
    let (_, changes, _) = zones.remove(0);

    log!("  CloudKit returned {} change(s)", changes.len());

    let mut skipped = 0usize;
    for change in changes {
        // A single malformed change must not kill an otherwise good export, but
        // it must not vanish either: the count below is what says whether a
        // short export is Apple's doing or ours.
        let Some(identifier) = change
            .identifier
            .as_ref()
            .and_then(|i| i.value.as_ref())
            .map(|v| v.name().to_string())
        else {
            log!("  skipping a change with no record identifier");
            skipped += 1;
            continue;
        };
        let Some(record) = change.record else { continue };
        let Some(record_type) = record.r#type.as_ref().map(|t| t.name().to_string()) else {
            log!("  skipping change {}: record has no type", sanitize(&identifier));
            skipped += 1;
            continue;
        };

        if record_type == MasterBeaconRecord::record_type() {
            let pcs = pcs_keys_for_record(&record, &key)
                .map_err(|e| {
                    step_failed!("[6/7] PCS record keys", PipelineError::Apple, "PCS keys failed", e)
                })?;
            let item = MasterBeaconRecord::from_record_encrypted(&record.record_field, Some(&pcs));
            beacon_records.insert(identifier, item);
        } else if record_type == BeaconNamingRecord::record_type() {
            let pcs = pcs_keys_for_record(&record, &key)
                .map_err(|e| {
                    step_failed!("[6/7] PCS record keys", PipelineError::Apple, "PCS keys failed", e)
                })?;
            let item = BeaconNamingRecord::from_record_encrypted(&record.record_field, Some(&pcs));
            naming_records.insert(item.associated_beacon.clone(), (identifier, item));
        } else if record_type == KeyAlignmentRecord::record_type() {
            let pcs = pcs_keys_for_record(&record, &key)
                .map_err(|e| {
                    step_failed!("[6/7] PCS record keys", PipelineError::Apple, "PCS keys failed", e)
                })?;
            let item = KeyAlignmentRecord::from_record_encrypted(&record.record_field, Some(&pcs));
            alignment_records.insert(item.beacon_identifier.clone(), (identifier, item));
        } else if debug && record_type == SharedBeaconRecord::record_type() {
            log!("  [debug] Shared beacon id={} (not exported)", sanitize(&identifier));
        }
    }
    if skipped > 0 {
        log!("  Skipped {} malformed change(s) from CloudKit", skipped);
    }

    // An export that "succeeds" with nothing in it is the hardest failure to
    // read from outside — the wizard finishes and the user's map stays empty.
    // The per-type counts say whether CloudKit gave us no beacons at all or we
    // dropped them while assembling.
    log!("  Records decrypted: {} master, {} naming, {} alignment",
         beacon_records.len(), naming_records.len(), alignment_records.len());

    // ── Assemble accessories ────────────────────────────────────────
    let mut accessories: HashMap<String, BeaconAccessory> = HashMap::new();
    for (id, master) in beacon_records {
        let stable_id = master.stable_identifier.clone();
        // associated_beacon / beacon_identifier hold the master's CloudKit UUID
        // (`id`), not its stable_identifier — see the CLI's long-form note.
        let naming = naming_records.remove(&id).unwrap_or_else(|| {
            (
                String::new(),
                BeaconNamingRecord {
                    emoji: "".to_string(),
                    name: format!("Unknown-{}", stable_id),
                    associated_beacon: id.clone(),
                    role_id: 0,
                },
            )
        });
        let alignment = alignment_records.remove(&id).unwrap_or_default();
        accessories.insert(
            id,
            BeaconAccessory {
                master_record: master,
                naming: naming.1,
                naming_id: naming.0,
                naming_prot_tag: None,
                alignment: alignment.1.clone(),
                alignment_id: alignment.0,
                aligment_prot_tag: None,
                local_alignment: alignment.1,
                last_report: None,
                primary_ratchet: BeaconRatchet::default(),
                secondary_ratchet: BeaconRatchet::default(),
            },
        );
    }

    log!("[7/7] Assembling {} accessory export(s)... (total {:.1}s)",
         accessories.len(), started.elapsed().as_secs_f32());
    if accessories.is_empty() {
        log!("!! WARNING: export succeeded with zero accessories — the caller will \
              report a connected account with no tags");
    }
    // Move the accessories (and their secret key bytes) into the exports rather
    // than cloning — accessories is dropped right after.
    Ok(accessories.into_values().map(beacon_export).collect())
}

fn beacon_export(acc: BeaconAccessory) -> BeaconExport {
    let m = acc.master_record;
    BeaconExport {
        identifier: m.stable_identifier,
        name: acc.naming.name,
        emoji: acc.naming.emoji,
        model: m.model,
        private_key: m.private_key,
        shared_secret: m.shared_secret,
        secondary_shared_secret: m.shared_secret_2,
        secure_locations_shared_secret: m.secure_locations_shared_secret,
        public_key: Some(m.public_key),
        pairing_date: m.pairing_date.map(rfc3339_secs),
    }
}

/// Strip control characters from anything interpolated into a log line. The
/// Apple ID comes straight from the caller's JSON body and device names come
/// from Apple; a newline in either ends the current record and starts one the
/// attacker writes, which is enough to forge a `[sess=…]`-tagged success line
/// for somebody else's attempt.
fn sanitize(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

/// Whole-second RFC3339 (`2026-01-11T19:57:42Z`). Apple's plist parser and
/// `datetime.fromisoformat` both reject the nanosecond precision CloudKit carries.
fn rfc3339_secs(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    chrono::DateTime::<chrono::Utc>::from(UNIX_EPOCH + Duration::from_secs(secs))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts how often the user was asked for a code.
    struct CodeAsks(std::sync::Mutex<u32>);

    impl Interact for CodeAsks {
        fn get_2fa_code(&self, _prompt: TfaPrompt<'_>) -> Option<TfaAnswer> {
            *self.0.lock().unwrap() += 1;
            Some(TfaAnswer::Code("123456".into()))
        }
        fn choose_bottle(&self, _devices: &[DeviceInfo]) -> Result<usize, PipelineError> {
            unreachable!()
        }
        fn get_passcode(&self) -> Result<String, PipelineError> {
            unreachable!()
        }
    }

    /// A wrong code is retyped into the same sign-in, but not without end:
    /// every refused code counts toward Apple locking the account, so after
    /// the last try the login fails without asking the user again.
    #[test]
    fn a_text_gets_max_code_tries_codes_then_the_sign_in_fails() {
        let io = CodeAsks(std::sync::Mutex::new(0));
        let prompt = |refused| TfaPrompt {
            refused, phones: &[], texted: None, receipt: None, apple_default: None, texts: 1, switch_refused: None,
        };
        for refused in 0..MAX_CODE_TRIES {
            assert!(next_code(&io, prompt(refused)).is_some(), "{refused}");
        }
        assert_eq!(next_code(&io, prompt(MAX_CODE_TRIES)), None);
        assert_eq!(*io.0.lock().unwrap(), MAX_CODE_TRIES, "asked the user past the last try");
    }

    /// The phones a user can switch to are the account's others: offering the
    /// one already texted would send a second code to the phone they lack.
    #[test]
    fn other_phones_leaves_out_the_texted_one() {
        let phones: Vec<TrustedPhoneNumber> = serde_json::from_value(serde_json::json!([
            {"numberWithDialCode": "+386 •• ••• ••34", "lastTwoDigits": "34", "pushMode": "sms", "id": 2},
            {"numberWithDialCode": "+1 (•••) •••-••12", "lastTwoDigits": "12", "pushMode": "sms", "id": 3},
        ]))
        .unwrap();
        let texted = Some(icloud_auth::PhoneChoice { id: 3, reason: icloud_auth::PhoneReason::AppleDefault });
        let prompt = TfaPrompt {
            refused: 0, phones: &phones, texted, receipt: None, apple_default: Some(3), texts: 1, switch_refused: None,
        };
        let ids: Vec<u32> = other_phones(&prompt).map(|p| p.id).collect();
        assert_eq!(ids, [2]);
    }

    /// Each switch is a text toward Apple's send limit, which then blocks a
    /// fresh sign-in too, so the offer stops after MAX_PHONE_SWITCHES.
    #[test]
    fn other_phones_stops_after_max_phone_switches() {
        let phones: Vec<TrustedPhoneNumber> = serde_json::from_value(serde_json::json!([
            {"numberWithDialCode": "+386 •• ••• ••34", "lastTwoDigits": "34", "pushMode": "sms", "id": 2},
            {"numberWithDialCode": "+1 (•••) •••-••12", "lastTwoDigits": "12", "pushMode": "sms", "id": 3},
        ]))
        .unwrap();
        let texted = Some(icloud_auth::PhoneChoice { id: 3, reason: icloud_auth::PhoneReason::UserSwitch });
        let after = |texts| TfaPrompt {
            refused: 0, phones: &phones, texted, receipt: None, apple_default: None, texts, switch_refused: None,
        };
        // The first text plus MAX_PHONE_SWITCHES - 1 switches: one more allowed.
        assert_eq!(other_phones(&after(MAX_PHONE_SWITCHES)).count(), 1);
        assert_eq!(other_phones(&after(MAX_PHONE_SWITCHES + 1)).count(), 0);
    }

    /// Apple resets every sign-in from an `akd` whose CFNetwork is 1568.300.101
    /// or older (2026-12-28), so rustpush's own 1494.0.7 must not reach the
    /// login, nor come back when the Mac's identity is claimed.
    #[test]
    fn sign_in_names_a_cfnetwork_apple_still_answers() {
        let info = claim_anisette_machine(sign_in_config(&FakeIOSConfig::new()), "<Mac>");
        let cfnetwork = info.akd_user_agent.split("CFNetwork/").nth(1).unwrap();
        let major: u32 = cfnetwork.split('.').next().unwrap().parse().unwrap();
        assert!(info.akd_user_agent.starts_with("akd/1.0 "), "{}", info.akd_user_agent);
        assert!(major >= 3826, "{}", info.akd_user_agent);
    }

    /// Only the sign-in identity changes: the service requests that follow keep
    /// FakeIOSConfig's iPhone identity and iosbuddy endpoint, as before 2026-10-13.
    #[test]
    fn headers_server_sign_in_claims_the_anisette_machine() {
        let service = FakeIOSConfig::new();
        let before = service.get_gsa_config(&APSState::default(), false);
        let mac = "<Mac17,4> <macOS;26.5;25F71> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";
        let auth = claim_anisette_machine(before.clone(), mac);
        assert_eq!((auth.mme_client_info.as_str(), auth.mme_client_info_akd.as_str()), (mac, mac));
        assert_eq!(auth.akd_user_agent, before.akd_user_agent);
        assert_eq!(service.get_login_url(), "https://setup.icloud.com/setup/iosbuddy/loginDelegates");
    }

    fn md(pairs: &[(&str, &str)]) -> plist::Value {
        let mut d = plist::Dictionary::new();
        for (k, v) in pairs {
            d.insert((*k).into(), plist::Value::String((*v).into()));
        }
        plist::Value::Dictionary(d)
    }

    #[test]
    fn device_info_prefers_name_and_model_class() {
        let info = DeviceInfo::from_metadata(
            "GYK3003QMY",
            &md(&[
                ("device_name", "Grega's MacBook Air"),
                ("device_model_class", "MacBook Air"),
                ("device_model", "Mac17,4"),
            ]),
        );
        assert_eq!(info.serial, "GYK3003QMY");
        assert_eq!(info.name, "Grega's MacBook Air");
        assert_eq!(info.model, "MacBook Air"); // class preferred over device_model
    }

    #[test]
    fn device_info_falls_back_to_model_then_serial() {
        // No model_class → device_model; no device_name → serial.
        let info = DeviceInfo::from_metadata("J9NQHW229W", &md(&[("device_model", "iPhone 16")]));
        assert_eq!(info.name, "J9NQHW229W");
        assert_eq!(info.model, "iPhone 16");

        // Empty metadata → serial as name, empty model.
        let info = DeviceInfo::from_metadata("SER", &md(&[]));
        assert_eq!(info.name, "SER");
        assert_eq!(info.model, "");
    }

    #[test]
    fn rfc3339_secs_truncates_to_whole_seconds() {
        assert_eq!(rfc3339_secs(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        // Sub-second precision is dropped — Apple's plist parser rejects it.
        let t = UNIX_EPOCH + Duration::from_millis(1_500);
        assert_eq!(rfc3339_secs(t), "1970-01-01T00:00:01Z");
        let t = UNIX_EPOCH + Duration::from_nanos(1_736_625_462_920_991_898);
        let s = rfc3339_secs(t);
        assert!(!s.contains('.') && s.ends_with('Z'), "no fractional seconds: {s}");
    }

    #[test]
    fn sanitize_stops_a_caller_forging_a_log_record() {
        // The Apple ID is caller-supplied. A newline in it would close our line
        // and open one attributed to another session — defeating the cross-log
        // join the tag exists for.
        let forged = "a@b.com\n[victim@icloud.com] [sess=3f2a1b8c]   Joined trust circle!";
        let clean = sanitize(forged);
        assert!(!clean.contains('\n'), "{clean}");
        assert!(!clean.contains('\r'));
        assert!(clean.starts_with("a@b.com"));
        // Ordinary text, including non-ASCII, is untouched.
        assert_eq!(sanitize("Grega's MacBook Air"), "Grega's MacBook Air");
        assert_eq!(sanitize("iPhone de José"), "iPhone de José");
    }

    #[test]
    fn passcode_length_counts_characters_not_bytes() {
        // The log reports a passcode's length to tell a Mac login password from
        // a 4/6-digit phone passcode. Counting UTF-8 bytes would report 10 for
        // an 8-character accented password and send support down the wrong path.
        assert_eq!("pässwörd".chars().count(), 8);
        assert_eq!("pässwörd".len(), 10);
    }

    /// The bug this file's `login_error` exists to stop: five sessions in one
    /// eight-minute window were told "Apple sign-in failed: Failed to parse a
    /// plist Serde(invalid type: string "<html>", expected a map)" under
    /// `bad_credentials` — i.e. a user whose password was never even checked
    /// was told to check their password. If any arm here starts returning
    /// `bad_credentials` again, that support case is back.
    #[test]
    fn login_error_does_not_blame_the_password_for_an_upstream_failure() {
        use icloud_auth::Error as E;

        // Exactly what production hit: an HTML error page where a plist was
        // promised, which `?` converts into `Error::PlistError`.
        let html: E = plist::from_bytes::<plist::Dictionary>(b"<html>Bad Gateway</html>")
            .unwrap_err()
            .into();
        // Its own code, so a client can alert on Apple's error page alone; the
        // same sentence, because the user's way past it is the same: retry.
        let mapped = login_error(&html);
        assert_eq!(mapped.code(), "apple_unavailable");
        assert_eq!(mapped.to_string(), LOGIN_UPSTREAM);
        // Reads like a rejected password; is not one. Every `AuthSrp` site in
        // icloud_auth is `if !res.status().is_success()` against a GSA endpoint.
        for e in [E::AuthSrp, E::Parse, E::HappyBirthdayError] {
            let mapped = login_error(&e);
            assert_ne!(mapped.code(), "bad_credentials", "{e:?} must not blame the password");
            assert_eq!(mapped.code(), "apple_error");
            assert_eq!(mapped.to_string(), LOGIN_UPSTREAM);
        }

        // Account state: the credentials are right, so re-typing them is not the
        // way out, and the specific advice must survive. Asserting it is *not*
        // `LOGIN_UPSTREAM` is the load-bearing half — `contains(e)` alone holds
        // by construction of the arm and would still pass if the arm were
        // deleted into the generic bucket, which is the regression to catch.
        // A refused SMS send that is neither a 423 nor -28248 belongs here too: it
        // may be Apple's endpoint failing rather than a limit, so it must keep
        // alerting. The bare 500 is the one a -28248 must not drag along.
        let sms = E::SmsSendFailed { status: 400, code: Some(-1), message: "Not allowed".into() };
        let sms_500 = E::SmsSendFailed { status: 500, code: None, message: "Not sent".into() };
        for e in [E::ExtraStep("repair".into()), E::FailedGetting2FAConfig, E::HardwareKeyError, sms, sms_500] {
            let mapped = login_error(&e);
            assert_ne!(mapped.code(), "bad_credentials", "{e:?} must not blame the password");
            assert_eq!(mapped.code(), "apple_error");
            assert_ne!(mapped.to_string(), LOGIN_UPSTREAM, "{e:?} lost its specific advice");
            assert!(mapped.to_string().contains(&e.to_string()), "{mapped} drops the advice");
        }
    }

    /// A dead anisette host is *ours*, not Apple's. Telling the user "could not
    /// reach Apple's sign-in service, wait a minute" points support at Apple
    /// for an outage only we can clear — and step 1 logs the anisette URL
    /// specifically to keep those two apart.
    #[test]
    fn login_error_does_not_blame_apple_for_our_own_provisioning_outage() {
        let e = icloud_auth::Error::ErrorGettingAnisette(
            omnisette::AnisetteError::AnisetteNotProvisioned,
        );
        let mapped = login_error(&e);
        // Its own code, so a client can tell "our host is down" from "Apple is
        // refusing us" without parsing the sentence.
        assert_eq!(mapped.code(), "anisette_unavailable");
        assert_ne!(mapped.to_string(), LOGIN_UPSTREAM, "anisette is not Apple's service");
        assert_eq!(mapped.to_string(), LOGIN_ANISETTE);
    }

    /// Apple's send limit is not an outage. Reported as `apple_error`, every
    /// throttled number paged whoever runs the extractor for something only
    /// time fixes, and the user's own retries — four in one minute in the
    /// production log — were each refused the same way. The messages are the
    /// ones Apple actually sent, verbatim. The last came on a 500 (2026-12-25,
    /// one number, three times in a minute, while other accounts got their
    /// texts), so the status alone does not tell a limit from an outage.
    #[test]
    fn login_error_reports_apples_sms_send_limit_as_its_own_code() {
        use icloud_auth::Error as E;
        for (status, code, message) in [
            (423, None, "This phone number cannot be used at this time. Try again later or choose a different number."),
            (423, None, "Enter the last code you received or try again later."),
            (500, Some(-28248), "Verification codes can’t be sent to this phone number at this time. Please try again later."),
        ] {
            let e = E::SmsSendFailed { status, code, message: message.into() };
            let mapped = login_error(&e);
            assert_eq!(mapped.code(), "sms_refused", "{e:?}");
            let detail = mapped.to_string();
            // Apple's own reason survives — "choose a different number" is a
            // way out we cannot offer ourselves.
            assert!(detail.contains(message), "{detail}");
            // The user is told to wait, and that retyping cannot help: the two
            // things the old "Apple sign-in failed" wording did not say.
            assert!(detail.contains("wait"), "{detail}");
            assert!(detail.contains("not a problem with your Apple ID or password"), "{detail}");
        }
    }

    /// The other half: a genuinely wrong password must still say so, or the fix
    /// above has simply moved the confusion to the users who *did* mistype.
    /// -22406 and -20101 are the two codes that mean exactly that, and the only
    /// `ec`s that may land here now that an unknown one alerts instead.
    #[test]
    fn login_error_keeps_apples_own_verdict_on_the_credentials() {
        use icloud_auth::Error as E;

        // Apple rejects a password with HTTP 200 and `ec != 0` — this variant,
        // not `AuthSrp`. -22406 is the code our reporters actually saw.
        let rejected = E::AuthSrpWithMessage(
            -22406,
            "Enter the correct password for this Apple Account".into(),
        );
        let mapped = login_error(&rejected);
        assert_eq!(mapped.code(), "bad_credentials");
        assert!(mapped.to_string().contains("-22406"), "{mapped}");
        assert!(mapped.to_string().contains("Enter the correct password"), "{mapped}");

        let incorrect = E::AuthSrpWithMessage(-20101, "Your Apple ID or password was incorrect.".into());
        let mapped = login_error(&incorrect);
        assert_eq!(mapped.code(), "bad_credentials");
        assert!(mapped.to_string().contains("-20101"), "{mapped}");

        assert_eq!(login_error(&E::Bad2faCode).code(), "bad_credentials");
        assert_eq!(login_error(&E::IncorrectCode).code(), "bad_credentials");
    }

    /// From 2026-10-13 00:40 UTC Apple answered every sign-in with -80045, and
    /// as `bad_credentials` it was a 401 that the client's alerting counts as
    /// user error: no sign-in got through for a day while the alerts stayed
    /// green, and each user was told their password was wrong. The message is
    /// verbatim from the production log.
    #[test]
    fn login_error_reports_apple_refusing_the_sign_in_as_its_own_code() {
        use icloud_auth::Error as E;
        let e = E::AuthSrpWithMessage(-80045, "This action cannot be completed at this time.".into());
        let mapped = login_error(&e);
        assert_eq!(mapped.code(), "signin_refused");
        let detail = mapped.to_string();
        assert!(detail.contains("This action cannot be completed at this time."), "{detail}");
        // What the old wording could not say: retyping cannot help, and the
        // way out is time.
        assert!(detail.contains("not Apple saying your password is wrong"), "{detail}");
        assert!(detail.contains("try again later"), "{detail}");
        // -20101 is Apple's verdict on what was typed, so it stays a retype.
        let other = E::AuthSrpWithMessage(-20101, "Your Apple ID or password was incorrect.".into());
        assert_eq!(login_error(&other).code(), "bad_credentials");
    }

    /// -80045 and -22410 each hid for a day because the default for an `ec`
    /// this tool had not seen was `bad_credentials`: a 401 the client counts as
    /// user error and never alerts on. The next code Apple invents must alert
    /// on first sight, and must not tell the user to retype a password Apple
    /// may never have checked.
    #[test]
    fn login_error_alerts_on_an_srp_code_it_has_not_seen() {
        use icloud_auth::Error as E;
        let e = E::AuthSrpWithMessage(-99999, "Something went wrong. Try again later.".into());
        let mapped = login_error(&e);
        assert_ne!(mapped.code(), "bad_credentials", "{mapped}");
        assert_eq!(mapped.code(), "apple_error");
        // Apple's own words and the code reach the log and the user: they are
        // what tells the next outage from the next typo, and name the code to
        // pin once it is understood.
        let detail = mapped.to_string();
        assert!(detail.contains("Something went wrong. Try again later."), "{detail}");
        assert!(detail.contains("-99999"), "{detail}");
    }

    /// From 2026-11-18 23:34 UTC every sign-in got -22410 at SRP init, four
    /// Apple IDs in a row and no other answer. Apple refuses before any password
    /// proof is sent, yet as `bad_credentials` each user was told to retype it,
    /// and the outage read as user error. The message is verbatim from the
    /// production log.
    #[test]
    fn login_error_reports_22410_as_apple_refusing_the_sign_in() {
        use icloud_auth::Error as E;
        let e = E::AuthSrpWithMessage(-22410, "This action could not be completed. Try again.".into());
        let mapped = login_error(&e);
        assert_eq!(mapped.code(), "signin_refused");
        let detail = mapped.to_string();
        assert!(detail.contains("This action could not be completed. Try again."), "{detail}");
        assert!(detail.contains("not Apple saying your password is wrong"), "{detail}");
    }

    /// Between 2026-10-19 and 10-22 three sign-ins came back -20209, and as
    /// `bad_credentials` each was a 401 telling the user to retype. One user
    /// resubmitted four times in two minutes into a lock no password lifts.
    /// The message is verbatim from the production log.
    #[test]
    fn login_error_reports_a_locked_account_as_its_own_code() {
        use icloud_auth::Error as E;
        let e = E::AuthSrpWithMessage(
            -20209,
            "This Apple Account has been locked for security reasons. Visit iForgot to \
             reset your account (https://iforgot.apple.com)."
                .into(),
        );
        let mapped = login_error(&e);
        assert_eq!(mapped.code(), "account_locked");
        // Apple's text carries the way out; it must reach the user intact.
        assert!(mapped.to_string().contains("https://iforgot.apple.com"), "{mapped}");
        // A wrong password is still a retype, not a lock.
        let wrong = E::AuthSrpWithMessage(-22406, "Enter the correct password for this Apple Account.".into());
        assert_eq!(login_error(&wrong).code(), "bad_credentials");
    }

    /// On 2026-12-18 one Apple ID got -38607 at the SMS code on all fourteen
    /// sign-ins in two hours. As `bad_credentials` each said "Bad 2fa code",
    /// and the customer kept retyping codes that were right. Apple's text is
    /// verbatim from the production log.
    #[test]
    fn login_error_does_not_call_a_refused_device_a_wrong_code() {
        use icloud_auth::Error as E;
        let e = E::AuthSrpWithMessage(
            -38607,
            "This device is already associated with other accounts in the Apple \
             Developer Program or the Apple Developer Enterprise Program. Please use a \
             different device."
                .into(),
        );
        let mapped = login_error(&e);
        assert_eq!(mapped.code(), "signin_device_refused");
        let text = mapped.to_string();
        assert!(text.contains("-38607") && text.contains("won't help"), "{text}");
        // "Use a different device" means our anisette machine, not anything the
        // user owns; passed through, it would send them to another phone.
        assert!(!text.contains("different device"), "{text}");
    }

    #[test]
    fn escrow_error_shows_apples_message_not_the_reply_blob() {
        // The reply a user hit on 2026-10-18: the base64 respBlob was printed
        // on the connect page verbatim.
        let mut d = plist::Dictionary::new();
        d.insert("version".into(), plist::Value::Integer(1.into()));
        d.insert("status".into(), "-6015".into());
        d.insert("respBlob".into(), "AAAAYAAAAKYAAAACN7W0".into());
        d.insert("message".into(), "CLUBH ERROR: Credential is not verified.".into());
        let detail = join_error_detail(&PushError::EscrowError(plist::Value::Dictionary(d)));
        assert_eq!(detail, "Apple said \"CLUBH ERROR: Credential is not verified.\" (status -6015)");

        let mut d = plist::Dictionary::new();
        d.insert("status".into(), plist::Value::Integer((-1).into()));
        d.insert("dsid".into(), "1234567890".into());
        let detail = join_error_detail(&PushError::EscrowError(plist::Value::Dictionary(d)));
        assert_eq!(detail, "Apple's escrow service returned status -1");
        assert!(!detail.contains("1234567890"), "{detail}");

        // A reply with neither field still says nothing of its contents.
        let mut d = plist::Dictionary::new();
        d.insert("respBlob".into(), "AAAAYAAAAKYAAAACN7W0".into());
        let detail = join_error_detail(&PushError::EscrowError(plist::Value::Dictionary(d)));
        assert_eq!(detail, "Apple's escrow service returned an error");

        // Apple's text is printed to the CLI's terminal: an escape or newline in
        // it must not reach the screen as one.
        let mut d = plist::Dictionary::new();
        d.insert("message".into(), "bad\n\u{1b}[2Jthing".into());
        let detail = join_error_detail(&PushError::EscrowError(plist::Value::Dictionary(d)));
        assert!(!detail.contains('\n') && !detail.contains('\u{1b}'), "{detail:?}");

        // No other variant's Display text reaches the user either, debug dumps
        // included: every one gets the same fixed sentence.
        let cloudkit = PushError::CloudKitError(Default::default());
        assert_eq!(join_error_detail(&cloudkit), "an unexpected error occurred");
        assert_eq!(join_error_detail(&PushError::PeerNoShares), join_error_detail(&cloudkit));
    }

    fn escrow_reply(status: plist::Value) -> PushError {
        let mut d = plist::Dictionary::new();
        d.insert("status".into(), status);
        d.insert("message".into(), "CLUBH ERROR: Credential is not verified.".into());
        PushError::EscrowError(plist::Value::Dictionary(d))
    }

    #[test]
    fn only_apples_passcode_verdict_is_bad_passcode() {
        // -6015 is Apple refusing the SRP proof built from the passcode, in
        // either encoding: the user can fix it.
        for status in ["-6015".into(), plist::Value::Integer((-6015).into())] {
            assert_eq!(join_error(&escrow_reply(status)).code(), "bad_passcode");
        }
        // Any other escrow refusal is Apple's side. Filed under the user, an
        // escrow outage would fail every connect without alerting.
        assert_eq!(join_error(&escrow_reply("-6001".into())).code(), "apple_error");
        assert_eq!(join_error(&PushError::CloudKitError(Default::default())).code(), "apple_error");
        // A device with no key shares: the passcode worked, another device is
        // the way through, so it must not tell the user to re-check it.
        let no_shares = join_error(&PushError::PeerNoShares);
        assert_eq!(no_shares.code(), "device_no_shares");
        assert!(no_shares.to_string().contains("passcode was accepted"), "{no_shares}");
        // And it keeps the session for that other device: ending the attempt
        // would cost the user their password and 2FA just to pick again.
        assert!(another_device_may_help(&no_shares));
        assert!(another_device_may_help(&PipelineError::TrustCircleSignature("x".into())));
        assert!(!another_device_may_help(&join_error(&escrow_reply("-6015".into()))));
        assert!(!another_device_may_help(&join_error(&escrow_reply("-6001".into()))));
    }

    #[test]
    fn the_next_step_never_names_a_device_the_user_does_not_have() {
        // One device on the account: "a different trusted device" is a dead end
        // (user 139), so it says how to get one instead.
        assert!(next_step(1, 0, true).contains("only trusted device"));
        // Every device tried: nothing left to pick.
        assert!(!next_step(3, 0, true).contains("different"));
        assert!(next_step(3, 1, true).contains("different trusted device"));
        assert!(next_step(3, 1, false).contains("not tried yet"));
        // No attempts left means the session is over: another device costs a
        // new sign-in, password and 2FA, and the user must hear that up front.
        assert!(next_step(3, 1, false).contains("signing in again"));
        // Appended only to the device-side failures.
        let e = with_next_step(PipelineError::DeviceNoShares("No shares.".into()), "Next.");
        assert_eq!(e.to_string(), "No shares. Next.");
        let e = with_next_step(PipelineError::Apple("Down.".into()), "Next.");
        assert_eq!(e.to_string(), "Down.");
    }

    fn zone_key_missing(reason: ZoneKeyMissingReason) -> PushError {
        PushError::ZoneKeyMissing { zone: "Manatee".into(), reason }
    }

    /// Step 6 panicked with "Insert class key not found" until rustpush
    /// returned `ZoneKeyMissing`; prod hit it 14 times on 2026-11-30..12-03,
    /// one user retrying 11 times. Only a share that failed its check is a
    /// signature fault. A zone nobody sent a share for must not send the user
    /// (or us) chasing a signature bug that is not there.
    #[test]
    fn a_zone_missing_its_key_is_a_signature_fault_only_when_its_share_failed_one() {
        let next = &step6_next_step(3, 1, "iPhone");

        let skipped = zone_config_error(&zone_key_missing(ZoneKeyMissingReason::ShareFailedSignature), next);
        assert_eq!(skipped.code(), TRUST_CIRCLE_SIGNATURE);
        assert_eq!(skipped.to_string(), ZONE_KEY_UNVERIFIED);

        let never_sent = zone_config_error(&zone_key_missing(ZoneKeyMissingReason::NoShare), next);
        assert_eq!(never_sent.code(), "device_no_shares");
        assert!(!never_sent.to_string().contains("signature"), "{never_sent}");
        assert_eq!(never_sent.to_string(), format!("{ZONE_KEY_NOT_SHARED} {next}"));

        // Any other failure here is still Apple's, with rustpush's own text kept.
        let other = zone_config_error(&PushError::NotInClique, next);
        assert_eq!(other.code(), "apple_error");
        assert_eq!(other.to_string(), "Zone encryption config failed: Not in clique!");
    }

    /// A one-device account told to "try a different trusted device" goes
    /// looking for a device it does not have (user 139).
    #[test]
    fn a_zone_missing_its_key_on_a_one_device_account_names_no_other_device() {
        let e = zone_config_error(&zone_key_missing(ZoneKeyMissingReason::NoShare),
                                  &step6_next_step(1, 0, "iPhone"));
        assert!(e.to_string().contains("only trusted device"), "{e}");
        assert!(!e.to_string().contains("other than"), "{e}");
    }

    /// Our verifier fails every share carrying `tlkOwnershipProof`, whichever
    /// device sent it. Sending the user to sign in again with another device
    /// costs them a 2FA code to fail the same way, so no device advice at all.
    #[test]
    fn a_share_that_failed_our_signature_check_sends_no_one_to_another_device() {
        for (devices, untried) in [(1, 0), (3, 0), (3, 2)] {
            let next = step6_next_step(devices, untried, "iPhone");
            let e = zone_config_error(&zone_key_missing(ZoneKeyMissingReason::ShareFailedSignature), &next);
            assert!(!e.to_string().contains("new connection"), "{e}");
            assert!(e.to_string().contains("would not get past it"), "{e}");
        }
    }

    /// The next sign-in lists every device again, so the advice names the one
    /// that already failed; and once every device has been tried, it says the
    /// others failed the join rather than "could not be used for this step".
    #[test]
    fn step_6_advice_names_the_device_that_failed_and_why_none_is_left() {
        let some_left = step6_next_step(3, 1, "Grega's iPhone");
        assert!(some_left.contains("other than Grega's iPhone"), "{some_left}");
        assert!(some_left.contains("signing in again"), "{some_left}");

        let none_left = step6_next_step(3, 0, "Grega's iPhone");
        assert!(none_left.contains("could not join"), "{none_left}");
        assert!(!none_left.contains("this step"), "{none_left}");
    }

    /// Step 6 needs a live CloudKit session, so no test can drive the call
    /// itself; this reads it from the source instead. Put back to
    /// `step_failed!(..., PipelineError::Apple, ...)`, a `ZoneKeyMissing` would
    /// reach the user as `apple_error` again and every test above still pass.
    #[test]
    fn step_6_maps_its_zone_config_failure_through_zone_config_error() {
        let src = include_str!("pipeline.rs");
        let run = &src[src.find("pub async fn run_export(").expect("run_export")..];
        let call = &run[run.find(".get_zone_encryption_config(").expect("the step-6 call")..];
        let handling: String = call[..call.find(")?;").expect("the end of the step-6 call")]
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(handling.contains("zone_config_error("), "{handling}");
        assert!(!handling.contains("PipelineError::Apple"), "{handling}");
    }

    #[test]
    fn pipeline_error_codes_and_messages() {
        assert_eq!(PipelineError::BadCredentials("x".into()).code(), "bad_credentials");
        assert_eq!(PipelineError::SigninRefused("x".into()).code(), "signin_refused");
        assert_eq!(PipelineError::AccountLocked("x".into()).code(), "account_locked");
        assert_eq!(PipelineError::SigninDeviceRefused("x".into()).code(), "signin_device_refused");
        assert_eq!(PipelineError::BadPasscode("x".into()).code(), "bad_passcode");
        // Distinct from bad_passcode on purpose: a client that tells the user to
        // re-enter their passcode here would be telling them to retry the one
        // thing that already worked.
        assert_eq!(
            PipelineError::TrustCircleSignature("x".into()).code(),
            "trust_circle_signature"
        );
        assert_eq!(PipelineError::BadDeviceIndex("x".into()).code(), "bad_device_index");
        assert_eq!(PipelineError::NoBottles.code(), "no_bottles");
        assert_eq!(PipelineError::SmsRefused("x".into()).code(), "sms_refused");
        assert_eq!(PipelineError::AnisetteUnavailable.code(), "anisette_unavailable");
        assert_eq!(PipelineError::AppleUnavailable.code(), "apple_unavailable");
        assert_eq!(PipelineError::Apple("x".into()).code(), "apple_error");
        // A local input timeout is not Apple's fault.
        assert_eq!(PipelineError::Aborted.code(), "session_expired");
        // Display is never empty — it becomes the JSON `detail`.
        assert!(!PipelineError::NoBottles.to_string().is_empty());
        assert!(!PipelineError::AnisetteUnavailable.to_string().is_empty());
        assert!(!PipelineError::Aborted.to_string().is_empty());
    }
}
