//! The device side of the VaultSpec account protocol (spec/account.md) for the native apps, through UniFFI.
//!
//! Everything secret happens here: OPAQUE, the account key and its slots, the recovery key, the identity keys and
//! product keys. The apps make the HTTP calls themselves. Envelopes and the sign-up keys cross as JSON text, in the
//! exact shape the server takes, so an app puts them straight into a request body.

use std::sync::Mutex;

use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use vaultspec_account as core;
use vaultspec_account::{opaque, Envelope};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum AccountError {
    /// Wrong username or password (OPAQUE couldn't finish). Show the same message for both.
    #[error("wrong username or password")]
    WrongPassword,
    /// A key didn't open an envelope: the wrong key, or the data was changed.
    #[error("that key doesn't open this")]
    WrongKey,
    /// Not a recovery key (typo, wrong length).
    #[error("that isn't a recovery key")]
    BadRecoveryKey,
    /// Malformed input from the server or the app.
    #[error("{reason}")]
    Invalid { reason: String },
}

fn invalid(message: impl std::fmt::Display) -> AccountError {
    AccountError::Invalid { reason: message.to_string() }
}

fn key32(bytes: &[u8]) -> Result<[u8; 32], AccountError> {
    bytes.try_into().map_err(|_| invalid("a key must be 32 bytes"))
}

fn envelope(json: &str) -> Result<Envelope, AccountError> {
    serde_json::from_str(json).map_err(invalid)
}

fn envelope_json(envelope: &Envelope) -> String {
    serde_json::to_string(envelope).expect("an envelope serializes")
}

fn opened(result: Result<Vec<u8>, core::Error>) -> Result<Vec<u8>, AccountError> {
    result.map_err(|_| AccountError::WrongKey)
}

// ----- names (§2): instant feedback while typing; the server decides

/// Why `name` can't be a username, as the protocol's problem code (`too_short`, `bad_start`, `reserved`…), or None.
#[uniffi::export]
pub fn name_problem(name: String) -> Option<String> {
    core::check_name(&name, &core::Reserved::bundled())
        .err()
        .and_then(|p| serde_json::to_value(p).ok()?.as_str().map(str::to_string))
}

/// The form two names are compared in: lower case, without `.`, `-` and `_`.
#[uniffi::export]
pub fn canonical_name(name: String) -> String {
    core::canonical(&core::normalize_name(&name))
}

// ----- sign-up proof of work (§4.1)

/// The nonce that makes SHA-256(`challenge:nonce`) start with `bits` zero bits. Run it off the main thread.
#[uniffi::export]
pub fn solve_challenge(challenge: String, bits: u32) -> String {
    let prefix = format!("{challenge}:");
    let mut n: u64 = 0;
    loop {
        let digest = Sha256::new().chain_update(prefix.as_bytes()).chain_update(n.to_string().as_bytes()).finalize();
        let mut zeros = 0u32;
        for byte in digest.iter() {
            if *byte == 0 {
                zeros += 8;
                continue;
            }
            zeros += byte.leading_zeros();
            break;
        }
        if zeros >= bits {
            return n.to_string();
        }
        n += 1;
    }
}

// ----- OPAQUE (§3). Argon2id runs inside the finish calls: keep them off the main thread.

#[derive(uniffi::Record)]
pub struct OpaqueStart {
    /// Kept on the device until the finish call.
    pub state: Vec<u8>,
    /// `registrationRequest` or `startLoginRequest`.
    pub request: String,
}

#[derive(uniffi::Record)]
pub struct RegistrationFinish {
    /// `registrationRecord`.
    pub record: String,
    pub export_key: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct LoginFinish {
    /// `finishLoginRequest`.
    pub finalization: String,
    pub export_key: Vec<u8>,
}

#[uniffi::export]
pub fn registration_start(password: String) -> Result<OpaqueStart, AccountError> {
    let s = opaque::client_registration_start(&mut OsRng, &password).map_err(invalid)?;
    Ok(OpaqueStart { state: s.state, request: s.request })
}

#[uniffi::export]
pub fn registration_finish(state: Vec<u8>, password: String, response: String) -> Result<RegistrationFinish, AccountError> {
    let f = opaque::client_registration_finish(&mut OsRng, &state, &password, &response).map_err(invalid)?;
    Ok(RegistrationFinish { record: f.record, export_key: f.export_key })
}

#[uniffi::export]
pub fn login_start(password: String) -> Result<OpaqueStart, AccountError> {
    let s = opaque::client_login_start(&mut OsRng, &password).map_err(invalid)?;
    Ok(OpaqueStart { state: s.state, request: s.request })
}

/// `WrongPassword` for a wrong password or an unknown name.
#[uniffi::export]
pub fn login_finish(state: Vec<u8>, password: String, response: String) -> Result<LoginFinish, AccountError> {
    let f = opaque::client_login_finish(&mut OsRng, &state, &password, &response).map_err(|_| AccountError::WrongPassword)?;
    Ok(LoginFinish { finalization: f.finalization, export_key: f.export_key })
}

// ----- a new account's keys (§4.1), also used to upgrade a version 1 account (§9)

/// Fresh account key, recovery key and identity keys, made on this device.
#[derive(uniffi::Object)]
pub struct NewAccount {
    inner: Mutex<core::NewAccount>,
}

#[uniffi::export]
impl NewAccount {
    #[uniffi::constructor]
    pub fn new() -> Self {
        NewAccount { inner: Mutex::new(core::NewAccount::generate(&mut OsRng)) }
    }

    /// The sealed keys for `POST /v2/signup/finish` (or `/v2/upgrade/finish`), as JSON with the server's field names:
    /// passwordSlot, recoverySlot, recoveryAuthKey, identityPublic, identityPrivate, identitySignature.
    pub fn signup_keys_json(&self, account_id: String, export_key: Vec<u8>) -> String {
        let keys = self.inner.lock().unwrap().signup_keys(&mut OsRng, &account_id, &export_key);
        serde_json::to_string(&keys).expect("sign-up keys serialize")
    }

    pub fn account_key(&self) -> Vec<u8> {
        self.inner.lock().unwrap().account_key.to_vec()
    }

    /// For the recovery kit: 52 characters in groups of four.
    pub fn recovery_key_text(&self) -> String {
        core::recovery_key_text(&self.inner.lock().unwrap().recovery_key)
    }
}

// ----- the account key's slots (§5)

/// The account key, from the password slot and a sign-in's export key.
#[uniffi::export]
pub fn open_password_slot(export_key: Vec<u8>, slot_json: String, account_id: String) -> Result<Vec<u8>, AccountError> {
    opened(core::open(&core::enc_key(&export_key), &envelope(&slot_json)?, &core::aad_password_slot(&account_id)))
}

/// A new password slot (password change, recovery), from the new password's export key.
#[uniffi::export]
pub fn seal_password_slot(export_key: Vec<u8>, account_key: Vec<u8>, account_id: String) -> Result<String, AccountError> {
    let sealed = core::seal(&mut OsRng, &core::enc_key(&export_key), &key32(&account_key)?, &core::aad_password_slot(&account_id));
    Ok(envelope_json(&sealed))
}

/// The recovery key as typed by the person: 32 bytes, or `BadRecoveryKey`.
#[uniffi::export]
pub fn parse_recovery_key(text: String) -> Result<Vec<u8>, AccountError> {
    core::parse_recovery_key(&text).map(|k| k.to_vec()).map_err(|_| AccountError::BadRecoveryKey)
}

/// `recoveryAuthKey` for `POST /v2/recover/start`.
#[uniffi::export]
pub fn recovery_auth_key(recovery_key: Vec<u8>) -> Result<String, AccountError> {
    Ok(core::b64(&core::recovery_auth_key(&key32(&recovery_key)?)))
}

/// The account key, from the recovery slot `/v2/recover/start` returns.
#[uniffi::export]
pub fn open_recovery_slot(recovery_key: Vec<u8>, slot_json: String, account_id: String) -> Result<Vec<u8>, AccountError> {
    opened(core::open(&key32(&recovery_key)?, &envelope(&slot_json)?, &core::aad_recovery_slot(&account_id)))
}

// ----- product keys (§5.4): each app's own root key, sealed under the account key

/// `envelope` for `PUT /v2/product-keys/{product}`.
#[uniffi::export]
pub fn seal_product_key(account_key: Vec<u8>, product: String, account_id: String, key: Vec<u8>) -> Result<String, AccountError> {
    let sealed = core::seal(&mut OsRng, &key32(&account_key)?, &key, &core::aad_product_key(&product, &account_id));
    Ok(envelope_json(&sealed))
}

#[uniffi::export]
pub fn open_product_key(account_key: Vec<u8>, product: String, account_id: String, envelope_json_text: String) -> Result<Vec<u8>, AccountError> {
    opened(core::open(&key32(&account_key)?, &envelope(&envelope_json_text)?, &core::aad_product_key(&product, &account_id)))
}

#[cfg(test)]
mod tests;
