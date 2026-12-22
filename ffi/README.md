# vaultspec-account-ffi

The device side of the account protocol (`../spec/account.md`) for the native apps, from the Rust core through
[UniFFI](https://mozilla.github.io/uniffi-rs/). Rust does everything secret: OPAQUE (with the Argon2id cost the
web uses), the account key and its slots, the recovery key, the identity keys and product keys. Each platform's
account client does the HTTP.

| Build | Output | Used by |
|---|---|---|
| `./build-apple.sh` | `dist/apple/VaultSpecAccount`: a Swift package with `VaultSpecAccountFFI.xcframework` (iPhone, Simulator, macOS, Mac Catalyst) and `AccountClient` | Pass for iPhone and Mac, Authenticator for iPhone and Mac |
| `./build-android.sh` | `dist/android/vaultspec-account`: an Android library module with `arm64-v8a`, `armeabi-v7a`, `x86_64` and `AccountClient` | Pass and Authenticator for Android |

The clients are `swift/AccountClient.swift` and `kotlin/AccountClient.kt`, the same flows as `../client/src/client.ts`:
sign-up, sign-in (two-step), the old sign-in's upgrade, password change, recovery, product keys and sessions.
Argon2id runs off the caller's thread.

Checks:

```sh
cargo test --release                                                     # the wrapper, against the core's server side
swift run --package-path swift/LiveCheck -c release LiveCheck http://127.0.0.1:8095   # Swift client against a Cloud with v2 on
../../vaultspec-pass/FE/android/gradlew -p kotlin/LiveCheck run --args=http://127.0.0.1:8095   # Kotlin client, on the JVM
```

Needs the Rust targets `aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin
aarch64-apple-ios-macabi x86_64-apple-ios-macabi aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`,
`cargo-ndk`, Xcode and the Android NDK.
