//! §3 OPAQUE (RFC 9807) with the VaultSpec cipher suite: ristretto255, 3DH with SHA-512, Argon2id KSF.
//!
//! Thin wrappers so every platform drives the same suite and the same KSF cost. Messages cross the network as
//! base64url without padding.

use crate::{b64, password_bytes, unb64, Error};
use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters,
    CredentialFinalization, CredentialRequest, CredentialResponse, Identifiers, RegistrationRequest,
    RegistrationResponse, RegistrationUpload, Ristretto255, ServerLogin, ServerLoginParameters, ServerRegistration,
    TripleDh,
};
use rand::{CryptoRng, RngCore};

pub struct Suite;

impl opaque_ke::CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2::Sha512>;
    type Ksf = Argon2<'static>;
}

pub type ServerSetup = opaque_ke::ServerSetup<Suite>;

/// Argon2id m = 65536 KiB, t = 3, p = 4 (§3.1).
pub const KSF_M: u32 = 65536;
pub const KSF_T: u32 = 3;
pub const KSF_P: u32 = 4;

pub fn ksf() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(KSF_M, KSF_T, KSF_P, None).expect("valid Argon2 params"))
}

fn err<E>(_: E) -> Error {
    Error::Opaque
}

// ----- server

pub fn new_server_setup<R: RngCore + CryptoRng>(rng: &mut R) -> String {
    b64(&ServerSetup::new(rng).serialize())
}

pub fn load_server_setup(text: &str) -> Result<ServerSetup, Error> {
    ServerSetup::deserialize(&unb64(text)?).map_err(err)
}

/// `POST /v2/signup/start` and `/v2/password/start`. `credential_id` is the account id (§3.1).
pub fn server_registration_response(setup: &ServerSetup, credential_id: &[u8], request: &str) -> Result<String, Error> {
    let request = RegistrationRequest::<Suite>::deserialize(&unb64(request)?).map_err(err)?;
    let result = ServerRegistration::<Suite>::start(setup, request, credential_id).map_err(err)?;
    Ok(b64(&result.message.serialize()))
}

/// Turns the uploaded registration record into what the server stores.
pub fn server_registration_finish(record: &str) -> Result<String, Error> {
    let upload = RegistrationUpload::<Suite>::deserialize(&unb64(record)?).map_err(err)?;
    Ok(b64(&ServerRegistration::<Suite>::finish(upload).serialize()))
}

pub struct ServerLoginStart {
    /// Kept by the server for 2 minutes, keyed by `loginId` (§4.2).
    pub state: String,
    pub response: String,
}

/// `POST /v2/login/start`. Pass `record: None` with the fake credential id for unknown names (§4.3).
pub fn server_login_start<R: RngCore + CryptoRng>(
    rng: &mut R,
    setup: &ServerSetup,
    record: Option<&str>,
    credential_id: &[u8],
    request: &str,
) -> Result<ServerLoginStart, Error> {
    let record = match record {
        Some(r) => Some(ServerRegistration::<Suite>::deserialize(&unb64(r)?).map_err(err)?),
        None => None,
    };
    let request = CredentialRequest::<Suite>::deserialize(&unb64(request)?).map_err(err)?;
    let result = ServerLogin::start(rng, setup, record, request, credential_id, ServerLoginParameters::default())
        .map_err(err)?;
    Ok(ServerLoginStart { state: b64(&result.state.serialize()), response: b64(&result.message.serialize()) })
}

/// `POST /v2/login/finish`. Returns the session key; an error means wrong name or password.
pub fn server_login_finish(state: &str, finalization: &str) -> Result<Vec<u8>, Error> {
    let state = ServerLogin::<Suite>::deserialize(&unb64(state)?).map_err(err)?;
    let finalization = CredentialFinalization::<Suite>::deserialize(&unb64(finalization)?).map_err(err)?;
    let result = state.finish(finalization, ServerLoginParameters::default()).map_err(err)?;
    Ok(result.session_key.to_vec())
}

// ----- client

pub struct ClientStart {
    pub state: Vec<u8>,
    pub request: String,
}

pub fn client_registration_start<R: RngCore + CryptoRng>(rng: &mut R, password: &str) -> Result<ClientStart, Error> {
    let result = ClientRegistration::<Suite>::start(rng, &password_bytes(password)).map_err(err)?;
    Ok(ClientStart { state: result.state.serialize().to_vec(), request: b64(&result.message.serialize()) })
}

pub struct ClientRegistrationFinish {
    pub record: String,
    pub export_key: Vec<u8>,
}

pub fn client_registration_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: &[u8],
    password: &str,
    response: &str,
) -> Result<ClientRegistrationFinish, Error> {
    let state = ClientRegistration::<Suite>::deserialize(state).map_err(err)?;
    let response = RegistrationResponse::<Suite>::deserialize(&unb64(response)?).map_err(err)?;
    let ksf = ksf();
    let params = ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&ksf));
    let result = state.finish(rng, &password_bytes(password), response, params).map_err(err)?;
    Ok(ClientRegistrationFinish { record: b64(&result.message.serialize()), export_key: result.export_key.to_vec() })
}

pub fn client_login_start<R: RngCore + CryptoRng>(rng: &mut R, password: &str) -> Result<ClientStart, Error> {
    let result = ClientLogin::<Suite>::start(rng, &password_bytes(password)).map_err(err)?;
    Ok(ClientStart { state: result.state.serialize().to_vec(), request: b64(&result.message.serialize()) })
}

pub struct ClientLoginFinish {
    pub finalization: String,
    pub session_key: Vec<u8>,
    pub export_key: Vec<u8>,
}

/// Returns `Err` for a wrong password (or a name that doesn't exist); the app says "Wrong username or password".
pub fn client_login_finish<R: RngCore + CryptoRng>(
    rng: &mut R,
    state: &[u8],
    password: &str,
    response: &str,
) -> Result<ClientLoginFinish, Error> {
    let state = ClientLogin::<Suite>::deserialize(state).map_err(err)?;
    let response = CredentialResponse::<Suite>::deserialize(&unb64(response)?).map_err(err)?;
    let ksf = ksf();
    let params = ClientLoginFinishParameters::new(None, Identifiers::default(), Some(&ksf));
    let result = state.finish(rng, &password_bytes(password), response, params).map_err(err)?;
    Ok(ClientLoginFinish {
        finalization: b64(&result.message.serialize()),
        session_key: result.session_key.to_vec(),
        export_key: result.export_key.to_vec(),
    })
}
