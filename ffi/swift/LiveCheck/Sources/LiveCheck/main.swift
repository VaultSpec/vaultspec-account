import Foundation
import VaultSpecAccount

func check(_ ok: Bool, _ what: String) {
    print(ok ? "✓ \(what)" : "✗ \(what)")
    if !ok { exit(1) }
}

let url = URL(string: CommandLine.arguments.dropFirst().first ?? "http://127.0.0.1:8095")!
let client = AccountClient(baseURL: url, app: "pass", device: "mac")
let name = "sw.\(UUID().uuidString.prefix(6).lowercased())"

check(await client.available(), "Cloud has version 2 on")
check(try await client.checkName(name) == .available(name: name), "\(name) is available")
check(try await client.checkName("postmaster") == .unavailable(problem: "reserved"), "reserved names are refused")

let made = try await client.signUp(name: name, domain: "vaultspec.me", password: "swift password 1")
check(made.signedIn.account.mainAddress == "\(name)@vaultspec.me", "sign-up: \(name)@vaultspec.me is the main address")
check(made.recoveryKey.count == 64, "sign-up: a recovery key to save")

if case .failed(let legacy) = try await client.signIn(name: name, password: "wrong one") { check(!legacy, "a wrong password fails") } else { check(false, "a wrong password fails") }
guard case .signedIn(let me) = try await client.signIn(name: "\(name)@vaultspecmail.com", password: "swift password 1") else { check(false, "sign-in"); exit(1) }
check(me.accountKey == made.signedIn.accountKey, "sign-in by the other address opens the same account key")
if case .failed(let legacy) = try await client.signIn(name: "someone@example.com", password: "x") { check(legacy, "an outside email points to the old sign-in") }

let passKey = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
try await client.setProductKey(me, product: "pass", key: passKey)
guard case .signedIn(let again) = try await client.signIn(name: name, password: "swift password 1") else { exit(1) }
check(try client.productKey(again, product: "pass") == passKey, "Pass's key comes back sealed under the account key")

let newSession = try await client.changePassword(session: again.session, account: again.account, current: "swift password 1", new: "swift password 2")
check(try await client.refresh(newSession).accessToken.isEmpty == false, "password changed; this device stays signed in")
do {
    _ = try await client.changePassword(session: newSession, account: again.account, current: "not it", new: "x y z 123456")
    check(false, "a wrong current password is refused")
} catch AccountError.WrongPassword {
    check(true, "a wrong current password is refused")
}

guard case .verified(let v) = try await client.startRecovery(name: name, recoveryKey: made.recoveryKey.lowercased()) else { exit(1) }
let recovered = try await client.finishRecovery(v, newPassword: "swift password 3")
check(recovered.accountKey == made.signedIn.accountKey, "recovery with the recovery key keeps the account key")
guard case .signedIn = try await client.signIn(name: name, password: "swift password 3") else { check(false, "signs in with the recovered password"); exit(1) }
check(true, "signs in with the recovered password")
print("all good")
