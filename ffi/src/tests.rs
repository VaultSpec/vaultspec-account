use super::*;

/// A whole sign-up, sign-in, password change and recovery, with the core's server side standing in for Cloud.
#[test]
fn the_device_side_works_end_to_end() {
    let setup = opaque::load_server_setup(&opaque::new_server_setup(&mut OsRng)).unwrap();
    let id = "acct_123";

    // Sign-up
    let reg = registration_start("first password 1".into()).unwrap();
    let response = opaque::server_registration_response(&setup, id.as_bytes(), &reg.request).unwrap();
    let fin = registration_finish(reg.state, "first password 1".into(), response).unwrap();
    let record = opaque::server_registration_finish(&fin.record).unwrap();
    let account = NewAccount::new();
    let keys: core::SignupKeys = serde_json::from_str(&account.signup_keys_json(id.into(), fin.export_key.clone())).unwrap();
    core::verify_signup(id, &keys).expect("the server accepts the sign-up keys");
    let json: serde_json::Value = serde_json::from_str(&account.signup_keys_json(id.into(), fin.export_key)).unwrap();
    for field in ["passwordSlot", "recoverySlot", "recoveryAuthKey", "identityPublic", "identityPrivate", "identitySignature"] {
        assert!(json.get(field).is_some(), "{field}");
    }
    let slot = envelope_json(&keys.password_slot);

    // Sign-in, wrong and right
    let login = |password: &str| {
        let start = login_start(password.into()).unwrap();
        let s = opaque::server_login_start(&mut OsRng, &setup, Some(&record), id.as_bytes(), &start.request).unwrap();
        login_finish(start.state, password.into(), s.response)
    };
    assert!(matches!(login("not my password"), Err(AccountError::WrongPassword)));
    let ok = login("first password 1").unwrap();
    assert_eq!(open_password_slot(ok.export_key.clone(), slot.clone(), id.into()).unwrap(), account.account_key());
    // The slot is bound to the account
    assert!(matches!(open_password_slot(ok.export_key.clone(), slot, "acct_other".into()), Err(AccountError::WrongKey)));

    // A new password slot opens with the new export key
    let reg2 = registration_start("second password 2".into()).unwrap();
    let r2 = opaque::server_registration_response(&setup, id.as_bytes(), &reg2.request).unwrap();
    let fin2 = registration_finish(reg2.state, "second password 2".into(), r2).unwrap();
    let slot2 = seal_password_slot(fin2.export_key.clone(), account.account_key(), id.into()).unwrap();
    assert_eq!(open_password_slot(fin2.export_key, slot2, id.into()).unwrap(), account.account_key());

    // Recovery: the typed key (any case, spaces) opens the recovery slot
    let typed = account.recovery_key_text().to_lowercase().replace('-', " ");
    let rk = parse_recovery_key(typed).unwrap();
    assert_eq!(recovery_auth_key(rk.clone()).unwrap(), keys.recovery_auth_key);
    assert_eq!(open_recovery_slot(rk, envelope_json(&keys.recovery_slot), id.into()).unwrap(), account.account_key());
    assert!(matches!(parse_recovery_key("AAAA-BBBB".into()), Err(AccountError::BadRecoveryKey)));

    // Product keys
    let pass_key = vec![7u8; 32];
    let sealed = seal_product_key(account.account_key(), "pass".into(), id.into(), pass_key.clone()).unwrap();
    assert_eq!(open_product_key(account.account_key(), "pass".into(), id.into(), sealed.clone()).unwrap(), pass_key);
    assert!(open_product_key(account.account_key(), "mail".into(), id.into(), sealed).is_err());
}

#[test]
fn names_and_proof_of_work() {
    assert_eq!(name_problem("ab".into()).as_deref(), Some("too_short"));
    assert_eq!(name_problem("postmaster".into()).as_deref(), Some("reserved"));
    assert_eq!(name_problem("asha.verma".into()), None);
    assert_eq!(canonical_name("Asha.Ver-ma".into()), "ashaverma");
    let nonce = solve_challenge("abc".into(), 12);
    let digest = Sha256::digest(format!("abc:{nonce}").as_bytes());
    assert_eq!(digest[0], 0);
    assert!(digest[1] < 16);
}
