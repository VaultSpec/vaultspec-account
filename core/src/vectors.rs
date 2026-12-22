//! Deterministic test vectors (`spec/account-vectors.json`). Every value here is fixed, so the file only changes
//! when the protocol does.

use crate::*;
use serde_json::{json, Value};

fn bytes(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

fn arr32(start: u8) -> [u8; 32] {
    bytes(start, 32).try_into().unwrap()
}

fn arr12(start: u8) -> [u8; 12] {
    bytes(start, 12).try_into().unwrap()
}

pub fn generate() -> Value {
    let reserved = Reserved::bundled();
    let name_inputs = [
        "asha", "  Asha.Verma ", "a_b-c9", "ab", "a.b", "abcdefghijklmnopqrstuvwxyz0123456", "9lives", "asha.",
        "asha..v", "ásha", "\u{0430}sha", "asha+x", "postmaster", "Post.Master", "no-reply", "administrator",
        "vault.spec.help", "passport", "pass", "infosec",
    ];
    let names: Vec<Value> = name_inputs
        .iter()
        .map(|input| match check_name(input, &reserved) {
            Ok(name) => json!({"input": input, "ok": name, "canonical": canonical(&name)}),
            Err(problem) => json!({"input": input, "error": problem}),
        })
        .collect();

    let delivery: Vec<Value> = ["Asha.Verma", "asha_verma+bills", "ASHA-VERMA+Work+2"]
        .iter()
        .map(|lp| {
            let (canon, tag) = delivery_key(lp);
            json!({"localPart": lp, "canonical": canon, "tag": tag})
        })
        .collect();

    let name_pepper = bytes(0xa0, 32);
    let export_key = bytes(0x00, 64);
    let recovery_key = arr32(0x40);
    let account_key = arr32(0x80);
    let pass_key = arr32(0xc0);
    let account_id = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
    let address_id = "6f9619ff-8b86-4d01-b42d-00cf4fc964ff";
    let seeds = identity::Seeds { ed25519: arr32(0x10), mldsa65: arr32(0x30) };
    let public = seeds.public();
    let signup_msg = identity::signup_message(account_id, &public);
    let ek = enc_key(&export_key);

    let slot = |key: &[u8; 32], plain: &[u8], aad: String, nonce: u8| {
        json!({"key": b64(key), "plaintext": b64(plain), "aad": aad, "nonce": b64(&arr12(nonce)),
               "envelope": seal_with_nonce(key, plain, &aad, &arr12(nonce))})
    };

    json!({
        "version": 1,
        "names": names,
        "delivery": delivery,
        "namePepper": b64(&name_pepper),
        "retired": [{"canonical": "ashaverma", "hash": b64(&retired_name_hash(&name_pepper, "ashaverma"))}],
        "fakeCredentialId": [{"canonical": "nobody", "id": b64(&fake_credential_id(&name_pepper, "nobody"))}],
        "passwordNfc": [{"password": "Cafe\u{0301} 2027", "bytes": b64(&password_bytes("Cafe\u{0301} 2027"))}],
        "opaque": {"suite": "ristretto255, 3DH SHA-512, Argon2id", "ksf": {"m": opaque::KSF_M, "t": opaque::KSF_T, "p": opaque::KSF_P}},
        "encKey": {"exportKey": b64(&export_key), "encKey": b64(&ek)},
        "recoveryKey": {
            "key": b64(&recovery_key),
            "text": recovery_key_text(&recovery_key),
            "recoveryAuthKey": b64(&recovery_auth_key(&recovery_key)),
            "invalidTexts": [
                recovery_key_text(&recovery_key)[..63].to_string(),
                format!("{}B", &recovery_key_text(&recovery_key)[..63]),
                recovery_key_text(&recovery_key).replacen('I', "1", 1),
            ],
        },
        "accountId": account_id,
        "slots": {
            "password": slot(&ek, &account_key, aad_password_slot(account_id), 0x01),
            "recovery": slot(&recovery_key, &account_key, aad_recovery_slot(account_id), 0x21),
            "passProductKey": slot(&account_key, &pass_key, aad_product_key("pass", account_id), 0x41),
            "addressKeyAad": aad_address_key(address_id),
        },
        "identity": {
            "seeds": {"ed25519": b64(&seeds.ed25519), "mldsa65": b64(&seeds.mldsa65)},
            "public": public.to_json(),
            "signupMessage": b64(&signup_msg),
            "signupSignature": seeds.sign(&signup_msg),
        },
    })
}
