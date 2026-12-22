//! Reference implementation of the VaultSpec account protocol, version 2 (`spec/account.md`).
//!
//! Section numbers in comments point at the spec. `account-vectors.json` is generated from this crate by
//! `cargo run --bin vectors`; every platform's tests must pass every vector.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;

pub mod opaque;
pub mod vectors;

type HmacSha256 = Hmac<Sha256>;

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Encoding)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Version,
    Decrypt,
    Signature,
    RecoveryKey,
    Opaque,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------------------------------------------
// §2 Names

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameProblem {
    TooShort,
    TooLong,
    BadCharacter,
    BadStart,
    BadEnd,
    DoubleSeparator,
    Reserved,
}

fn is_separator(c: char) -> bool {
    matches!(c, '.' | '-' | '_')
}

/// §2.1: trims and lowercases what the person typed. The result is the spelling the account keeps.
pub fn normalize_name(input: &str) -> String {
    input.trim().to_ascii_lowercase()
}

/// §2.2: the form used to compare names. Assumes `name` is already normalized.
pub fn canonical(name: &str) -> String {
    name.chars().filter(|c| !is_separator(*c)).collect()
}

/// §2.1 and §2.3. `reserved` is the parsed reserved list. Returns the normalized name when it can be registered.
pub fn check_name(input: &str, reserved: &Reserved) -> Result<String, NameProblem> {
    let name = normalize_name(input);
    let length = name.chars().count();
    if length < 3 {
        return Err(NameProblem::TooShort);
    }
    if length > 32 {
        return Err(NameProblem::TooLong);
    }
    if !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || is_separator(c)) {
        return Err(NameProblem::BadCharacter);
    }
    let first = name.chars().next().unwrap();
    let last = name.chars().last().unwrap();
    if !first.is_ascii_lowercase() {
        return Err(NameProblem::BadStart);
    }
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return Err(NameProblem::BadEnd);
    }
    let chars: Vec<char> = name.chars().collect();
    if chars.windows(2).any(|w| is_separator(w[0]) && is_separator(w[1])) {
        return Err(NameProblem::DoubleSeparator);
    }
    let canon = canonical(&name);
    if canon.len() < 3 {
        return Err(NameProblem::TooShort);
    }
    if reserved.blocks(&canon) {
        return Err(NameProblem::Reserved);
    }
    Ok(name)
}

/// §2.3: the reserved list. Entries are compared by canonical form.
#[derive(Debug, Clone, Default)]
pub struct Reserved {
    exact: std::collections::HashSet<String>,
    prefixes: Vec<String>,
}

impl Reserved {
    pub fn parse(text: &str) -> Self {
        let mut reserved = Reserved::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.strip_prefix("prefix:") {
                Some(p) => reserved.prefixes.push(canonical(&normalize_name(p))),
                None => {
                    reserved.exact.insert(canonical(&normalize_name(line)));
                }
            }
        }
        reserved
    }

    /// The list shipped in `spec/reserved-usernames.txt`.
    pub fn bundled() -> Self {
        Self::parse(include_str!("../../spec/reserved-usernames.txt"))
    }

    pub fn blocks(&self, canon: &str) -> bool {
        self.exact.contains(canon) || self.prefixes.iter().any(|p| canon.starts_with(p.as_str()))
    }
}

/// §2.5: how mail delivery reads a local part. Returns the canonical name and the `+tag`, if any.
pub fn delivery_key(local_part: &str) -> (String, Option<String>) {
    let lower = local_part.trim().to_ascii_lowercase();
    match lower.split_once('+') {
        Some((name, tag)) => (canonical(name), Some(tag.to_string())),
        None => (canonical(&lower), None),
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// §2.4: what the server keeps for a name that has been retired.
pub fn retired_name_hash(name_pepper: &[u8], canon: &str) -> [u8; 32] {
    hmac(name_pepper, &[canon.as_bytes()])
}

/// §4.3: the credential identifier used for a name that doesn't exist.
pub fn fake_credential_id(name_pepper: &[u8], canon: &str) -> [u8; 32] {
    hmac(name_pepper, &[b"vsa:v1:fake:", canon.as_bytes()])
}

// ---------------------------------------------------------------------------------------------------------------
// §3 Password text and keys from OPAQUE

/// §3.1: password bytes given to OPAQUE.
pub fn password_bytes(password: &str) -> Vec<u8> {
    password.nfc().collect::<String>().into_bytes()
}

fn hkdf32(ikm: &[u8], info: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&[0u8; 32]), ikm)
        .expand(info.as_bytes(), &mut out)
        .expect("32 bytes is a valid HKDF length");
    out
}

/// §3.2
pub fn enc_key(export_key: &[u8]) -> [u8; 32] {
    hkdf32(export_key, "vsa:v1:enc")
}

/// §5.2
pub fn recovery_auth_key(recovery_key: &[u8; 32]) -> [u8; 32] {
    hkdf32(recovery_key, "vsa:v1:recovery-auth")
}

/// §5.2: stored by the server in place of `recoveryAuthKey`.
pub fn recovery_verifier(pepper: &[u8], recovery_auth_key: &[u8; 32]) -> [u8; 32] {
    hmac(pepper, &[recovery_auth_key])
}

// ---------------------------------------------------------------------------------------------------------------
// §1 / §5.1 Envelopes

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    pub n: String,
    pub c: String,
}

pub fn seal_with_nonce(key: &[u8; 32], plaintext: &[u8], aad: &str, nonce: &[u8; 12]) -> Envelope {
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    let c = cipher
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
        .expect("AES-GCM encryption of in-memory data can't fail");
    Envelope { v: 1, n: b64(nonce), c: b64(&c) }
}

pub fn seal<R: RngCore + CryptoRng>(rng: &mut R, key: &[u8; 32], plaintext: &[u8], aad: &str) -> Envelope {
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);
    seal_with_nonce(key, plaintext, aad, &nonce)
}

pub fn open(key: &[u8; 32], envelope: &Envelope, aad: &str) -> Result<Vec<u8>, Error> {
    if envelope.v != 1 {
        return Err(Error::Version);
    }
    let nonce = unb64(&envelope.n)?;
    if nonce.len() != 12 {
        return Err(Error::Encoding);
    }
    let c = unb64(&envelope.c)?;
    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &c, aad: aad.as_bytes() })
        .map_err(|_| Error::Decrypt)
}

pub fn aad_password_slot(account_id: &str) -> String {
    format!("vsa:v1:account-key:password:{account_id}")
}

pub fn aad_recovery_slot(account_id: &str) -> String {
    format!("vsa:v1:account-key:recovery:{account_id}")
}

pub fn aad_identity(account_id: &str) -> String {
    format!("vsa:v1:identity:{account_id}")
}

pub fn aad_product_key(product: &str, account_id: &str) -> String {
    format!("vsa:v1:product-key:{product}:{account_id}")
}

pub fn aad_address_key(address_id: &str) -> String {
    format!("vsa:v1:address-key:{address_id}")
}

/// Opens a slot that holds a 32-byte key.
pub fn open_key(key: &[u8; 32], envelope: &Envelope, aad: &str) -> Result<[u8; 32], Error> {
    open(key, envelope, aad)?.try_into().map_err(|_| Error::Decrypt)
}

// ---------------------------------------------------------------------------------------------------------------
// §5.2 Recovery key text

const BASE32: data_encoding::Encoding = data_encoding::BASE32_NOPAD;

pub fn recovery_key_text(key: &[u8; 32]) -> String {
    let raw = BASE32.encode(key); // 52 characters; the last carries 4 zero bits
    raw.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

pub fn parse_recovery_key(text: &str) -> Result<[u8; 32], Error> {
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() != 52 {
        return Err(Error::RecoveryKey);
    }
    // BASE32_NOPAD rejects characters outside the alphabet and non-zero trailing bits.
    let bytes = BASE32.decode(cleaned.as_bytes()).map_err(|_| Error::RecoveryKey)?;
    bytes.try_into().map_err(|_| Error::RecoveryKey)
}

// ---------------------------------------------------------------------------------------------------------------
// §5.3 Identity keys and hybrid signatures

pub mod identity {
    use super::*;
    use ed25519_dalek::Signer as _;
    use ml_dsa::signature::{Keypair as _, Signer, Verifier};
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, B32};

    pub const ED25519_PUBLIC_LEN: usize = 32;
    pub const MLDSA65_PUBLIC_LEN: usize = 1952;

    #[derive(Clone)]
    pub struct Seeds {
        pub ed25519: [u8; 32],
        pub mldsa65: [u8; 32],
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Public {
        pub ed25519: [u8; 32],
        pub mldsa65: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PublicJson {
        pub v: u8,
        pub ed25519: String,
        pub mldsa65: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Signature {
        pub v: u8,
        pub ed25519: String,
        pub mldsa65: String,
    }

    #[derive(Serialize, Deserialize)]
    struct PrivateJson {
        v: u8,
        ed25519: String,
        mldsa65: String,
    }

    impl Seeds {
        pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
            let mut s = Seeds { ed25519: [0; 32], mldsa65: [0; 32] };
            rng.fill_bytes(&mut s.ed25519);
            rng.fill_bytes(&mut s.mldsa65);
            s
        }

        fn ed(&self) -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&self.ed25519)
        }

        fn ml(&self) -> ml_dsa::SigningKey<MlDsa65> {
            let seed: B32 = self.mldsa65.into();
            ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed)
        }

        pub fn public(&self) -> Public {
            Public {
                ed25519: self.ed().verifying_key().to_bytes(),
                mldsa65: self.ml().verifying_key().encode().to_vec(),
            }
        }

        /// Hybrid signature (Pass protocol §5): Ed25519 plus deterministic ML-DSA-65 with an empty context.
        pub fn sign(&self, message: &[u8]) -> Signature {
            let ed = self.ed().sign(message);
            let ml = self.ml().sign(message);
            Signature { v: 1, ed25519: b64(&ed.to_bytes()), mldsa65: b64(&ml.encode()) }
        }

        pub fn seal<R: RngCore + CryptoRng>(&self, rng: &mut R, account_key: &[u8; 32], account_id: &str) -> Envelope {
            let json = serde_json::to_vec(&PrivateJson { v: 1, ed25519: b64(&self.ed25519), mldsa65: b64(&self.mldsa65) })
                .unwrap();
            super::seal(rng, account_key, &json, &aad_identity(account_id))
        }

        pub fn open(account_key: &[u8; 32], envelope: &Envelope, account_id: &str) -> Result<Self, Error> {
            let json = super::open(account_key, envelope, &aad_identity(account_id))?;
            let p: PrivateJson = serde_json::from_slice(&json).map_err(|_| Error::Encoding)?;
            if p.v != 1 {
                return Err(Error::Version);
            }
            Ok(Seeds {
                ed25519: unb64(&p.ed25519)?.try_into().map_err(|_| Error::Encoding)?,
                mldsa65: unb64(&p.mldsa65)?.try_into().map_err(|_| Error::Encoding)?,
            })
        }
    }

    impl Public {
        /// `encoded(identity) = ed25519 ‖ mldsa65`
        pub fn encoded(&self) -> Vec<u8> {
            [self.ed25519.as_slice(), self.mldsa65.as_slice()].concat()
        }

        pub fn to_json(&self) -> PublicJson {
            PublicJson { v: 1, ed25519: b64(&self.ed25519), mldsa65: b64(&self.mldsa65) }
        }

        pub fn from_json(json: &PublicJson) -> Result<Self, Error> {
            if json.v != 1 {
                return Err(Error::Version);
            }
            let ed25519: [u8; 32] = unb64(&json.ed25519)?.try_into().map_err(|_| Error::Encoding)?;
            let mldsa65 = unb64(&json.mldsa65)?;
            if mldsa65.len() != MLDSA65_PUBLIC_LEN {
                return Err(Error::Encoding);
            }
            Ok(Public { ed25519, mldsa65 })
        }

        /// Valid only if both parts verify.
        pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), Error> {
            if signature.v != 1 {
                return Err(Error::Version);
            }
            let ed_key = ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519).map_err(|_| Error::Signature)?;
            let ed_sig: [u8; 64] = unb64(&signature.ed25519)?.try_into().map_err(|_| Error::Signature)?;
            ed_key
                .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&ed_sig))
                .map_err(|_| Error::Signature)?;

            let ml_key_bytes = EncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa65.as_slice())
                .map_err(|_| Error::Signature)?;
            let ml_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&ml_key_bytes);
            let ml_sig_bytes = unb64(&signature.mldsa65)?;
            let ml_sig_enc = ml_dsa::EncodedSignature::<MlDsa65>::try_from(ml_sig_bytes.as_slice())
                .map_err(|_| Error::Signature)?;
            let ml_sig = ml_dsa::Signature::<MlDsa65>::decode(&ml_sig_enc).ok_or(Error::Signature)?;
            ml_key.verify(message, &ml_sig).map_err(|_| Error::Signature)
        }
    }

    /// §5.3: the message the identity signs at sign-up.
    pub fn signup_message(account_id: &str, public: &Public) -> Vec<u8> {
        [b"vsa:v1:identity:".as_slice(), account_id.as_bytes(), b":", &public.encoded()].concat()
    }
}

// ---------------------------------------------------------------------------------------------------------------
// §4.1 What the client makes at sign-up (everything except the OPAQUE record)

pub struct NewAccount {
    pub account_key: [u8; 32],
    pub recovery_key: [u8; 32],
    pub identity: identity::Seeds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignupKeys {
    pub password_slot: Envelope,
    pub recovery_slot: Envelope,
    pub recovery_auth_key: String,
    pub identity_public: identity::PublicJson,
    pub identity_private: Envelope,
    pub identity_signature: identity::Signature,
}

impl NewAccount {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut account_key = [0u8; 32];
        let mut recovery_key = [0u8; 32];
        rng.fill_bytes(&mut account_key);
        rng.fill_bytes(&mut recovery_key);
        NewAccount { account_key, recovery_key, identity: identity::Seeds::generate(rng) }
    }

    /// The values sent in `POST /v2/signup/finish`, given the export key from OPAQUE registration.
    pub fn signup_keys<R: RngCore + CryptoRng>(&self, rng: &mut R, account_id: &str, export_key: &[u8]) -> SignupKeys {
        let public = self.identity.public();
        SignupKeys {
            password_slot: seal(rng, &enc_key(export_key), &self.account_key, &aad_password_slot(account_id)),
            recovery_slot: seal(rng, &self.recovery_key, &self.account_key, &aad_recovery_slot(account_id)),
            recovery_auth_key: b64(&recovery_auth_key(&self.recovery_key)),
            identity_signature: self.identity.sign(&identity::signup_message(account_id, &public)),
            identity_public: public.to_json(),
            identity_private: self.identity.seal(rng, &self.account_key, account_id),
        }
    }
}

/// What the server checks in `POST /v2/signup/finish` (§4.1 step 4).
pub fn verify_signup(account_id: &str, keys: &SignupKeys) -> Result<identity::Public, Error> {
    let public = identity::Public::from_json(&keys.identity_public)?;
    public.verify(&identity::signup_message(account_id, &public), &keys.identity_signature)?;
    if unb64(&keys.recovery_auth_key)?.len() != 32 {
        return Err(Error::Encoding);
    }
    Ok(public)
}

#[cfg(test)]
mod tests;
