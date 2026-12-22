//! One OPAQUE step per call, for the cross-implementation test in `ts/opaque-interop.test.ts`.
//! Usage: opaque-step <step> [args...]; prints JSON. Test passwords only.

use rand::rngs::OsRng;
use serde_json::json;
use vaultspec_account::{b64, opaque as op, unb64};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let rng = &mut OsRng;
    let out = match a[0].as_str() {
        "setup" => json!({"setup": op::new_server_setup(rng)}),
        "client-reg-start" => {
            let r = op::client_registration_start(rng, &a[1]).unwrap();
            json!({"state": b64(&r.state), "request": r.request})
        }
        "client-reg-finish" => {
            let r = op::client_registration_finish(rng, &unb64(&a[1]).unwrap(), &a[2], &a[3]).unwrap();
            json!({"record": r.record, "exportKey": b64(&r.export_key)})
        }
        "client-login-start" => {
            let r = op::client_login_start(rng, &a[1]).unwrap();
            json!({"state": b64(&r.state), "request": r.request})
        }
        "client-login-finish" => match op::client_login_finish(rng, &unb64(&a[1]).unwrap(), &a[2], &a[3]) {
            Ok(r) => json!({"finalization": r.finalization, "sessionKey": b64(&r.session_key), "exportKey": b64(&r.export_key)}),
            Err(_) => json!({"failed": true}),
        },
        "server-reg-response" => {
            let setup = op::load_server_setup(&a[1]).unwrap();
            json!({"response": op::server_registration_response(&setup, a[2].as_bytes(), &a[3]).unwrap()})
        }
        "server-reg-finish" => json!({"stored": op::server_registration_finish(&a[1]).unwrap()}),
        "server-login-start" => {
            let setup = op::load_server_setup(&a[1]).unwrap();
            let r = op::server_login_start(rng, &setup, Some(&a[2]), a[3].as_bytes(), &a[4]).unwrap();
            json!({"state": r.state, "response": r.response})
        }
        "server-login-finish" => match op::server_login_finish(&a[1], &a[2]) {
            Ok(k) => json!({"sessionKey": b64(&k)}),
            Err(_) => json!({"failed": true}),
        },
        other => panic!("unknown step {other}"),
    };
    println!("{out}");
}
