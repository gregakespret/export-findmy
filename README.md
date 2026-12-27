# export-findmy

Export AirTag/FindMy accessory private keys from iCloud, producing `.plist` files compatible with [FindMy.py](https://github.com/malmeloo/FindMy.py).

Should works on any platform? --- Tested on MacOS 26

## Prerequisites

- [Rust toolchain](https://rustup.rs/)
- `openssl` CLI (for building — generates dummy FairPlay certs needed by rustpush)
- `protoc` (protobuf compiler) — `brew install protobuf` on macOS

## Build

```bash
git clone https://github.com/thisiscam/export-findmy.git
cd export-findmy
cargo build --release
```

## Usage

```bash
./target/release/export-findmy \
  --apple-id you@example.com \
  --output-dir ./keys
```

The tool will prompt for:
1. **Password** (hidden input)
2. **2FA code** — enter the **SMS code** sent to your phone, not the code shown on other devices
3. **Device passcode** — the screen lock passcode (iPhone PIN) or login password (Mac) of the device listed

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--apple-id <email>` | Apple ID email | prompted if omitted |
| `--anisette-url <url>` | Anisette v3 server URL | `https://ani.sidestore.io` |
| `--anisette-headers-url <url>` | Server returning a real Mac's anisette headers as JSON on `GET`; replaces `--anisette-url`. Since 2026-10-13 Apple refuses (-80045) the Android anisette every v3 server runs. It must also serve the Mac's own `X-Mme-Device-Id`: since 2026-11-18 Apple refuses (-22410) a Mac sign-in whose device id is not the anisette machine's. Use a Mac that is not in your own iCloud Keychain circle: its machine id becomes this run's keychain peer id | — |
| `--output-dir <dir>` | Where to write plist files | `.` |
| `--serve` | Run the localhost REST API instead of the CLI export (see below) | off |
| `--port <n>` | Port for `--serve` (binds `127.0.0.1` only) | `5301` |

### Example

```
$ ./target/release/export-findmy --apple-id xxxx@xxx --output-dir ./keys
Password:
[xxxx@xxx] [sess=cli] [1/7] Connecting to anisette server (https://ani.sidestore.io)...
[xxxx@xxx] [sess=cli] [2/7] Logging in to Apple ID...
2FA code: 123456
[xxxx@xxx] [sess=cli]   Logged in (dsid=......) after 4.2s
[xxxx@xxx] [sess=cli] [3/7] Fetching MobileMe delegate...
[xxxx@xxx] [sess=cli] [4/7] Setting up CloudKit & Keychain...
[xxxx@xxx] [sess=cli] [5/7] Joining iCloud Keychain trust circle...
[xxxx@xxx] [sess=cli]   Escrow bottles: 2 returned, 1 usable (dropped 1 of our own)
[xxxx@xxx] [sess=cli]   Found 1 usable device(s):
[xxxx@xxx] [sess=cli]     [0] Wilbur's Mac (MacBook Air) [L2MPKH342P]
  Enter the passcode of that device:
[xxxx@xxx] [sess=cli]   Using device [0]: Wilbur's Mac (MacBook Air) [L2MPKH342P], passcode 6 chars
[xxxx@xxx] [sess=cli]   Joined keychain trust circle in 11.3s!
[xxxx@xxx] [sess=cli] [6/7] Fetching FindMy accessories from CloudKit...
[xxxx@xxx] [sess=cli]   CloudKit returned 7 change(s)
[xxxx@xxx] [sess=cli]   Records decrypted: 1 master, 1 naming, 1 alignment
[xxxx@xxx] [sess=cli] [7/7] Assembling 1 accessory export(s)... (total 21.7s)
  🎧 Wilbur's AirTag (AirTag) -> ./keys/Wilbur_s_AirTag.plist

Done! Exported 1 accessory plist file(s) to ./keys
```

## Server mode (`--serve`)

For driving the export from a web UI (rather than a terminal), `--serve`
exposes the same login → escrow → CloudKit pipeline as a small REST API. It
holds the Apple login session open between requests so the 2FA code, device
choice, and passcode can arrive one HTTP call at a time. The server binds
`127.0.0.1` by default (set `EXPORT_FINDMY_BIND`, e.g. `::`, to listen on
another interface such as a private container network) and keeps all session
state in memory (10-minute idle TTL); credentials are never written to disk or
logged.

```bash
./target/release/export-findmy --serve --port 5301
```

| Method & path | Body | Response |
|---|---|---|
| `POST /sessions` | `{"apple_id","password"}` | `201 {"session_id","state":"awaiting_2fa","sent_to","code_via","other_phones"}` (`code_via`: `"sms"`, or `"trusted_device"` when Apple would not text the code, see below; `sent_to`: Apple's masked number of the phone the code was texted to, e.g. `"+1 (•••) •••-••12"`, or `null`; `other_phones`: the account's other trusted phones, `[{"id","number"}]` with masked numbers, see below) — or `"awaiting_passcode"` + `devices` if Apple already trusts the session and skips 2FA |
| `POST /sessions/{id}/2fa` | `{"code"}` | `200 {"state":"awaiting_passcode","devices":[{"serial","name","model"},…]}` — or `401 {"error":"bad_2fa_code","retryable":true,"state":"awaiting_2fa","sent_to","code_via","other_phones",…}` when Apple refused the code and will take another for the same text (see below) |
| `POST /sessions/{id}/sms` | `{"phone_id"}` | `200 {"state":"awaiting_2fa","sent_to","code_via","other_phones"}`: the code was texted to that phone (one of `other_phones`) instead, so post its code to `/2fa` (see below) |
| `POST /sessions/{id}/escrow` | `{"device_index","passcode"}` | `200 {"state":"done","beacons":[…]}` |
| `GET /healthz` | — | `200 {"status":"ok"}` |

### Reading the logs

Everything goes to stderr, prefixed with the Apple ID and a session tag — the
first 8 characters of the `session_id` returned by `POST /sessions`, so one
attempt can be followed through interleaved output and joined to whatever the
caller recorded for the same session:

```
[sess=3f2a1b8c] POST /escrow: device_index=0 passcode 14 chars, session at awaiting_passcode
[wilbur@icloud.com] [sess=3f2a1b8c]   Using device [0]: Wilbur's Mac (MacBook Air) [L2MPKH342P], passcode 14 chars
[wilbur@icloud.com] [sess=3f2a1b8c] !! FAILED at [5/7] join trust circle after 31.4s (9.2s in the join): Bad message [BadMsg]
```

Failures are logged where they happen, with the step, the elapsed time, and the
error in both its `Display` and `Debug` forms. The Debug form is the useful one:
rustpush collapses unrelated failures onto the same words, and only the variant
name tells them apart. In particular **`Bad message` / `BadMsg` is a signature
check inside escrow recovery, not a rejected passcode** — it is reached after
the passcode has already opened the bottle, so it gets its own user-facing
message (`trust_circle_signature`). A genuinely wrong passcode fails earlier,
in the SRP exchange, as an escrow/HTTP error.

Passwords, passcodes and 2FA codes are never logged — only their lengths, which
is what distinguishes an empty field, or a Mac login password typed where a
phone passcode was wanted, from a real Apple rejection.

`RUST_LOG` controls rustpush's own logging, which carries the reason behind
several of the opaque errors above (`Signature verification failed` for
`BadMsg`). Those records are stamped with the same `[sess=…]` tag as the lines
around them, so a warning can be tied to the attempt that produced it even with
two exports in flight:

```
[sess=3f2a1b8c] WARN  rustpush::icloud::keychain > Signature verification failed
```

It defaults to `warn,export_findmy=info,rustpush::icloud::keychain=info`; an
empty `RUST_LOG` counts as unset (a cleared-but-present env var would otherwise
silence everything). The filter in force is logged at startup.

The keychain module is turned up because it is the only place that says *why* a
trust-circle join stopped where it did, and the only place that reports what
became of the escrow bottles. Everything it logs below `warn` is dropped unless
it is on the allowlist in `src/logging.rs` — the join checkpoints, and the
escrow-lookup counts. That allowlist is a redaction guard, not a verbosity
setting: it outranks `RUST_LOG`, because the same module `info!`s decrypted
keychain contents as hex. The other half of the escrow diagnosis, the metadata
schema mismatch, is a `warn!` and prints without it.

**Do not widen the filter to `rustpush=debug` on a deployed instance:** the
allowlist covers only `rustpush::icloud::keychain`, and rustpush debug-logs the
whole SPD after login, which contains every Apple service token for the session,
including the IDMS PET.

When Apple already trusts the session (a recent successful login from the same
anisette identity), the login skips 2FA — then `POST /sessions` returns
`awaiting_passcode` with the `devices` list directly, and the client goes
straight to `/escrow` without calling `/2fa`.

`devices` are the account's trusted devices (this tool's own phantom
`F2LZN0FAKE00` bottles are filtered out), each `{serial, name, model}` — e.g.
`{"serial":"GYK3003QMY","name":"Grega's MacBook Air","model":"MacBook Air"}` —
so a UI can show a name rather than a serial. `device_index` in the escrow call
is the position in this list.

Each `beacon` returns the same key material as the plist output, base64-encoded
(`private_key`, `shared_secret`, `secondary_shared_secret`,
`secure_locations_shared_secret`, `public_key`) plus `identifier`, `name`,
`emoji`, `model`, and `pairing_date` (RFC3339). Errors are
`{"error":"<code>","detail":"<message>"}` with codes `bad_credentials`
(a wrong password *or* a wrong 2FA code — Apple judged what was typed and
rejected it; at sign-in only Apple's -22406 and -20101 mean that, and any
other sign-in code is `apple_error`), `bad_2fa_code`, `unknown_phone`, `signin_refused`, `account_locked`, `signin_device_refused`, `bad_passcode`, `trust_circle_signature`, `device_no_shares`, `bad_device_index`,
`no_bottles`, `wrong_step`, `session_not_found`, `session_expired`,
`sms_refused`, `anisette_unavailable`, `apple_unavailable`, `extractor_panic`, `apple_error`.

A sign-in that fails *without* Apple ever judging the credentials — a non-2xx
from a GSA endpoint or a
sign-in error code this tool does not know (`detail` carries Apple's text and
the code) — is
`apple_error` (HTTP 502), **not** `bad_credentials`. Four failures that used to
share `apple_error` have their own code, also HTTP 502, because each needs
different handling: `apple_unavailable` is Apple's sign-in service answering
with an HTML error page where a plist was promised (its "503 Service
Temporarily Unavailable", about one sign-in start in three from 2026-12-18 to
2026-12-21; a retry usually gets through), `sms_refused` is Apple declining to
text the 2FA code (Apple answers the send with its own HTTP 423, or with its
error -28248: a send limit that only waiting lifts), `anisette_unavailable` is
the anisette provisioning host failing,
whether at first contact or mid-login, and `extractor_panic` is a bug in this
tool. Clients
must not treat every `POST /sessions` failure as a wrong password: the whole
point of the split is that `detail` now tells the user whether retyping the
password can possibly help, so surface `detail` rather than a message of your
own.

`bad_2fa_code` (HTTP 401) is a wrong SMS code that **does not end the
attempt**. Apple refused it with -21669 ("Try entering your verification code
again.") and will take another code for the same text, so the login is still
waiting: the body carries `"retryable": true`, `"state": "awaiting_2fa"` and
`sent_to`, and the client should ask for the code again and post it to the same
session. Starting over instead texts a new code, and the one the user has stops
working. Nothing new is sent for a retype. A text gets three codes; the third
refusal, or a refusal Apple marks as final, comes back as `bad_credentials` and
retires the session. All of one text's codes share the 600s wait the first ask
opened.

When Apple will not text the account's number (HTTP 423, or error -28248), the
login waits for the code in the sign-in popup on the account's Apple devices
instead: `code_via` is `"trusted_device"`, `sent_to` is `null` and `other_phones`
is empty. That is a different code from a texted one and the only one accepted,
so tell the user which to type. Every body with `"state": "awaiting_2fa"` carries
`code_via`. An account without trusted devices still gets `sms_refused`.

The code goes to Apple's own default trusted phone, the one the account holder
picked; without one, to phone id 1, the account's oldest number. When that is not
the user's phone, `POST /sessions/{id}/sms` with one of `other_phones` texts that
phone instead. It is a new text, with its own three codes and 600s, and its code
is the one to post. A `phone_id` not in
`other_phones` is `unknown_phone` (HTTP 400) and leaves the session as it was;
its body carries `retryable`, `state`, `sent_to`, `code_via` and `other_phones` like
`bad_2fa_code`. A switch posted while a code is with Apple sends nothing: if
Apple refuses that code, `/sms` answers with the same `bad_2fa_code` body as
`/2fa`, and if the code got through, `wrong_step` (409) with the session kept.
If Apple will not send the new text (its send limit, say), the session stays on
the text before, whose code still works: `/sms` answers `sms_refused` with the
same kept-session body and a `detail` that says so. A sign-in can switch twice;
after that `other_phones` is empty. Each new text logs one line:

    [sess=…] SMS_PHONE phones=[2:34:sms:+386,3:12:sms:+1] apple_default=3 texted=3 reason=apple_default status=200 mode=sms push_mode=sms code_length=6 tooManyCodesSent=false tooManyCodesValidated=false securityCodeLocked=false securityCodeCooldown=false

with each phone as id, last two digits, Apple's `pushMode` and the dial code
(`?` when Apple's shape was not the expected one), and `reason` one of
`apple_default`, `id_1`, `first_listed`, `lookup_failed` (the phones could not
be read; id 1 blind), `apple_sent` (Apple texted the code itself) or
`user_switch`. The rest is what Apple's reply to that text said: its HTTP status
(a 201 for `apple_sent`), `mode`, `pushMode`, the code's length and the
`securityCode` flags, each `?` when the reply left it out. The reply itself is
never logged: it carries the masked numbers and the account's email.

`signin_refused` (HTTP 502) is Apple turning the sign-in itself away with
-80045 "This action cannot be completed at this time." or -22410 "This
action could not be completed. Try again." It can arrive before
Apple has checked the password, so it says nothing either way about the
credentials. Since 2026-10-13 it is what Apple returns for the Android
anisette every v3 server runs; a Mac's anisette, through
`--anisette-headers-url`, gets past it.

`account_locked` (HTTP 403) is Apple's -20209: the Apple ID is locked for
security reasons, often after several wrong passwords, and no password works
until its owner unlocks it at iforgot.apple.com. `detail` carries Apple's own
text, which says so.

`signin_device_refused` (HTTP 403) is Apple's -38607 at the SMS code: "This
device is already associated with other accounts in the Apple Developer
Program". The code was not the problem, so retyping cannot help. The device is
the one the sign-in runs from (the anisette machine), not the user's, so
`detail` is our own text rather than Apple's "use a different device".

`bad_passcode` (HTTP 400) is only Apple's escrow refusing the passcode itself
(status -6015, "Credential is not verified."). Two join failures come after
the passcode worked and get HTTP 409 instead; any other join failure is
`apple_error`.

`trust_circle_signature` means the escrow bottle decrypted and the join then
failed verifying one of the trust circle's signatures. The server log names
which signature failed. `device_no_shares` means the chosen device has no
keychain key shares to join with. Prompting for the passcode again resolves
neither; the user should try a different trusted device.

**At the join, neither ends the attempt.** When an untried device
is available, `POST /escrow` answers with the session still live and the body
carries `"retryable": true`, `"state": "awaiting_passcode"` and a `devices`
list of the devices not yet tried — the login and 2FA are still held, so the
client should re-render device selection from that list, index into it, and
post to the same session rather than starting over. Up to three devices may be
tried per attempt; the last failure comes back without `retryable` and retires
the session as any other failure does. On an account with one trusted device,
its `detail` says so instead of suggesting another device. A client that
ignores `retryable` and treats the 409 as fatal still behaves correctly, just
less kindly.

The same two codes can also come after a successful join, while the export
reads the Find My keys, when a keychain zone the export needs has no key.
These end the session. `trust_circle_signature` then means the zone's key
share failed our signature check, which fails the same way for every device,
so `detail` suggests none. `device_no_shares` means no share for the zone
arrived; `detail` names the device the join went through and, when another
device is left, says that trying it means signing in again.

## Output format

Each accessory produces a `.plist` file containing:

| Key | Description |
|-----|-------------|
| `privateKey` | EC private key (for deriving rolling BLE keys) |
| `sharedSecret` | Primary shared secret |
| `secondarySharedSecret` | Secondary shared secret (if present) |
| `publicKey` | EC public key |
| `identifier` | Stable accessory identifier |
| `name` | User-assigned name |
| `emoji` | User-assigned emoji |
| `model` | Hardware model |
| `pairingDate` | When the accessory was paired |

These files can be used directly with [FindMy.py](https://github.com/malmeloo/FindMy.py) for tracking AirTag locations.

## Security notes

- **Output plist files contain private key material.** Treat them like passwords.
- Your Apple ID password and device passcode are never written to disk.
- `anisette_state/` and `keystore.plist` are created in the working directory at runtime — these contain device provisioning state and keychain crypto keys. Delete them after use if you don't plan to run the tool again.
- The anisette server only sees OTP header requests from your IP. It never sees your Apple ID, password, or iCloud data.

## How it works

1. Authenticates to Apple via SRP (using remote anisette for device identity tokens)
2. Fetches MobileMe delegate tokens via the iOS `iosbuddy` login endpoint
3. Joins the iCloud Keychain trust circle via escrow recovery (using your device passcode)
4. Fetches encrypted `BeaconStore` records from CloudKit
5. Decrypts records using PCS (Protected CloudStorage) keys from the keychain
6. Writes accessory data to plist files

## Deployment

In production this runs as a private `--serve` service on Railway, reachable only
by the airtag-tracker backend over Railway's internal network. It builds with
Rust 1.89 (see `rust-toolchain.toml`), needs `protoc` at build time, and binds
`EXPORT_FINDMY_BIND=::`. Every push to `main` auto-deploys.

Built on [rustpush](https://github.com/OpenBubbles/rustpush) by the OpenBubbles project.
