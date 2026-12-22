use super::*;
use crate::opaque as op;
use rand::rngs::OsRng;

fn reserved() -> Reserved {
    Reserved::bundled()
}

#[test]
fn name_rules() {
    let r = reserved();
    assert_eq!(check_name("  Asha.Verma ", &r), Ok("asha.verma".into()));
    assert_eq!(check_name("a_b-c9", &r), Ok("a_b-c9".into()));
    assert_eq!(check_name("ab", &r), Err(NameProblem::TooShort));
    assert_eq!(check_name("a.b", &r), Err(NameProblem::TooShort)); // canonical "ab"
    assert_eq!(check_name(&"a".repeat(33), &r), Err(NameProblem::TooLong));
    assert_eq!(check_name("9lives", &r), Err(NameProblem::BadStart));
    assert_eq!(check_name("asha.", &r), Err(NameProblem::BadEnd));
    assert_eq!(check_name("asha..v", &r), Err(NameProblem::DoubleSeparator));
    assert_eq!(check_name("asha-_v", &r), Err(NameProblem::DoubleSeparator));
    assert_eq!(check_name("ásha", &r), Err(NameProblem::BadCharacter));
    assert_eq!(check_name("аsha", &r), Err(NameProblem::BadCharacter)); // Cyrillic а
    assert_eq!(check_name("asha+x", &r), Err(NameProblem::BadCharacter));
}

#[test]
fn canonical_forms_collide() {
    assert_eq!(canonical("asha.verma"), "ashaverma");
    assert_eq!(canonical("asha_verma"), canonical("ash-averma"));
}

#[test]
fn reserved_names() {
    let r = reserved();
    for n in ["postmaster", "post.master", "abuse", "no-reply", "admin", "administrator", "support-team", "vaultspec",
        "vault.spec.help", "mailer-daemon", "pass"]
    {
        assert_eq!(check_name(n, &r), Err(NameProblem::Reserved), "{n}");
    }
    for n in ["passport", "asha", "infosec", "mailman"] {
        assert!(check_name(n, &r).is_ok(), "{n}");
    }
}

#[test]
fn delivery_keys() {
    assert_eq!(delivery_key("Asha.Verma"), ("ashaverma".into(), None));
    assert_eq!(delivery_key("asha_verma+bills"), ("ashaverma".into(), Some("bills".into())));
}

#[test]
fn recovery_key_text_round_trip() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let text = recovery_key_text(&key);
    assert_eq!(text.len(), 52 + 12);
    assert_eq!(parse_recovery_key(&text), Ok(key));
    assert_eq!(parse_recovery_key(&text.to_lowercase().replace('-', " ")), Ok(key));
    // Non-zero padding bits in the last character.
    let mut bad = text.clone();
    bad.pop();
    bad.push('B');
    assert_eq!(parse_recovery_key(&bad), Err(Error::RecoveryKey));
    assert_eq!(parse_recovery_key(&text[..text.len() - 1]), Err(Error::RecoveryKey));
    assert_eq!(parse_recovery_key(&text.replacen('A', "1", 1)), Err(Error::RecoveryKey));
}

#[test]
fn envelopes_bind_their_aad() {
    let key = [7u8; 32];
    let env = seal(&mut OsRng, &key, b"secret", &aad_password_slot("a"));
    assert_eq!(open(&key, &env, &aad_password_slot("a")).unwrap(), b"secret");
    assert_eq!(open(&key, &env, &aad_password_slot("b")), Err(Error::Decrypt));
    assert_eq!(open(&key, &env, &aad_recovery_slot("a")), Err(Error::Decrypt));
    let mut v2 = env.clone();
    v2.v = 2;
    assert_eq!(open(&key, &v2, &aad_password_slot("a")), Err(Error::Version));
}

#[test]
fn hybrid_signature_needs_both_parts() {
    let a = identity::Seeds::generate(&mut OsRng);
    let b = identity::Seeds::generate(&mut OsRng);
    let pa = a.public();
    assert_eq!(pa.mldsa65.len(), identity::MLDSA65_PUBLIC_LEN);
    let sig = a.sign(b"hello");
    assert!(pa.verify(b"hello", &sig).is_ok());
    assert!(pa.verify(b"hellO", &sig).is_err());
    let other = b.sign(b"hello");
    let mixed1 = identity::Signature { ed25519: other.ed25519.clone(), ..sig.clone() };
    let mixed2 = identity::Signature { mldsa65: other.mldsa65.clone(), ..sig.clone() };
    assert!(pa.verify(b"hello", &mixed1).is_err());
    assert!(pa.verify(b"hello", &mixed2).is_err());
}

/// The whole §4.1 → §4.2 → §4.4 → §4.5 story, with the real Argon2id cost.
#[test]
fn signup_login_change_password_recover() {
    let rng = &mut OsRng;
    let setup_text = op::new_server_setup(rng);
    let setup = op::load_server_setup(&setup_text).unwrap();
    let account_id = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
    let cred = account_id.as_bytes();

    // Sign-up
    let start = op::client_registration_start(rng, "correct horse battery").unwrap();
    let response = op::server_registration_response(&setup, cred, &start.request).unwrap();
    let fin = op::client_registration_finish(rng, &start.state, "correct horse battery", &response).unwrap();
    let stored = op::server_registration_finish(&fin.record).unwrap();
    let new = NewAccount::generate(rng);
    let keys = new.signup_keys(rng, account_id, &fin.export_key);
    verify_signup(account_id, &keys).unwrap();
    // A signature for another account id is refused.
    assert!(verify_signup("someone-else", &keys).is_err());

    // Sign-in with the right password opens the password slot and the identity.
    let login = |password: &str, record: Option<&str>, cred: &[u8]| -> Result<Vec<u8>, Error> {
        let mut rng = OsRng;
        let c = op::client_login_start(&mut rng, password)?;
        let s = op::server_login_start(&mut rng, &setup, record, cred, &c.request)?;
        let f = op::client_login_finish(&mut rng, &c.state, password, &s.response)?;
        let server_session = op::server_login_finish(&s.state, &f.finalization)?;
        assert_eq!(server_session, f.session_key);
        Ok(f.export_key)
    };
    let export = login("correct horse battery", Some(&stored), cred).unwrap();
    assert_eq!(export, fin.export_key);
    let account_key = open_key(&enc_key(&export), &keys.password_slot, &aad_password_slot(account_id)).unwrap();
    assert_eq!(account_key, new.account_key);
    let seeds = identity::Seeds::open(&account_key, &keys.identity_private, account_id).unwrap();
    assert_eq!(seeds.public(), new.identity.public());

    // Wrong password and unknown names fail the same way.
    assert_eq!(login("wrong horse battery", Some(&stored), cred), Err(Error::Opaque));
    let fake = fake_credential_id(b"pepper", "nobody");
    assert_eq!(login("anything at all", None, &fake), Err(Error::Opaque));

    // Change the password: new record, re-sealed password slot, same account key.
    let start = op::client_registration_start(rng, "new password 2027").unwrap();
    let response = op::server_registration_response(&setup, cred, &start.request).unwrap();
    let fin2 = op::client_registration_finish(rng, &start.state, "new password 2027", &response).unwrap();
    let stored2 = op::server_registration_finish(&fin2.record).unwrap();
    let slot2 = seal(rng, &enc_key(&fin2.export_key), &account_key, &aad_password_slot(account_id));
    assert_eq!(login("correct horse battery", Some(&stored2), cred), Err(Error::Opaque));
    let export2 = login("new password 2027", Some(&stored2), cred).unwrap();
    assert_eq!(open_key(&enc_key(&export2), &slot2, &aad_password_slot(account_id)).unwrap(), new.account_key);

    // Recover with the recovery key text.
    let text = recovery_key_text(&new.recovery_key);
    let rk = parse_recovery_key(&text).unwrap();
    assert_eq!(b64(&recovery_auth_key(&rk)), keys.recovery_auth_key);
    assert_eq!(open_key(&rk, &keys.recovery_slot, &aad_recovery_slot(account_id)).unwrap(), new.account_key);
}

#[test]
fn unknown_name_response_is_stable() {
    // §4.3: the same fake credential id gives the same masked key material, so repeated probes look alike.
    let setup = op::load_server_setup(&op::new_server_setup(&mut OsRng)).unwrap();
    let fake = fake_credential_id(b"pepper", "nobody");
    let c = op::client_login_start(&mut OsRng, "x").unwrap();
    let a = op::server_login_start(&mut OsRng, &setup, None, &fake, &c.request).unwrap();
    let b = op::server_login_start(&mut OsRng, &setup, None, &fake, &c.request).unwrap();
    // Both decode as real responses of the same length.
    assert_eq!(unb64(&a.response).unwrap().len(), unb64(&b.response).unwrap().len());
}

#[test]
fn vectors_file_matches_reference() {
    let committed: serde_json::Value =
        serde_json::from_str(include_str!("../../spec/account-vectors.json")).expect("run `cargo run --bin vectors`");
    assert_eq!(committed, crate::vectors::generate(), "spec/account-vectors.json is stale: run `cargo run --bin vectors`");
}

#[test]
fn ksf_cost_is_applied() {
    // A record made with a different Argon2 cost must not sign in with ours, so the cost really is part of it.
    use opaque_ke::argon2::{Algorithm, Argon2, Params, Version};
    use opaque_ke::*;
    let rng = &mut OsRng;
    let setup = op::load_server_setup(&op::new_server_setup(rng)).unwrap();
    let start = ClientRegistration::<op::Suite>::start(rng, b"pw-123456789").unwrap();
    let resp = ServerRegistration::<op::Suite>::start(&setup, start.message, b"id").unwrap();
    let cheap = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(8, 1, 1, None).unwrap());
    let fin = start
        .state
        .finish(rng, b"pw-123456789", resp.message, ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&cheap)))
        .unwrap();
    let stored = b64(&ServerRegistration::<op::Suite>::finish(fin.message).serialize());
    let c = op::client_login_start(rng, "pw-123456789").unwrap();
    let s = op::server_login_start(rng, &setup, Some(&stored), b"id", &c.request).unwrap();
    assert!(op::client_login_finish(rng, &c.state, "pw-123456789", &s.response).is_err());
}
