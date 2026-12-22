# VaultSpec account

The VaultSpec account, version 2: one account and one password for Mail, Pass, Authenticator, Drive and Meet.
Phase A0 of `vaultspec-mail/PLAN.md`.

| Path | What it is |
|---|---|
| `spec/account.md` | The protocol: names and addresses, OPAQUE sign-in, account key, recovery, identity keys, moving from version 1 |
| `spec/reserved-usernames.txt` | Names nobody can register |
| `spec/account-vectors.json` | Test vectors every platform must pass (generated, don't edit) |
| `core/` | Rust reference implementation; later the shared core for iOS, Android and the desktop apps |
| `client/` | `@vaultspec/account-client`: the device side in TypeScript (keys, envelopes, recovery key) and every account flow over HTTP; shared by the web, the extension and the Tauri apps. Includes the OPAQUE interop test |
| `ffi/` | Swift and Kotlin bindings for the native apps (UniFFI), with each platform's account client |
| `web/` | account.vaultspec.me: create an account, sign in (two-step, old accounts upgrade), recover with the recovery key, addresses, password, recovery email, deletion |

```bash
cd core && cargo test                  # reference tests, including the vectors file being current
cd core && cargo run --bin vectors     # regenerate spec/account-vectors.json after a protocol change
cd client && npm install && npm test   # vectors, OPAQUE interop; add CLOUD_URL=http://127.0.0.1:8095 for the live flows
cd web && npm install && npm run dev   # account pages; set CLOUD_API_TARGET to a Cloud with /v2 on
```
