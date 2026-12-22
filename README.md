# VaultSpec account

The VaultSpec account, version 2: one account and one password for Mail, Pass, Authenticator, Drive and Meet.
Phase A0 of `vaultspec-mail/PLAN.md`.

| Path | What it is |
|---|---|
| `spec/account.md` | The protocol: names and addresses, OPAQUE sign-in, account key, recovery, identity keys, moving from version 1 |
| `spec/reserved-usernames.txt` | Names nobody can register |
| `spec/account-vectors.json` | Test vectors every platform must pass (generated, don't edit) |
| `core/` | Rust reference implementation; later the shared core for iOS, Android and the desktop apps |
| `ts/` | Interop test between `@serenity-kit/opaque` (Cloud and web) and `core/` |

```bash
cd core && cargo test                  # reference tests, including the vectors file being current
cd core && cargo run --bin vectors     # regenerate spec/account-vectors.json after a protocol change
cd ts && npm install && npm test       # OPAQUE interop, both directions
```
