// The VaultSpec account client for the Apple apps (spec/account.md), the same flows as client/src/client.ts.
// Keys, OPAQUE and envelopes come from the Rust core (vaultspec_account_ffi.swift); this file only talks HTTP.
import Foundation

public struct AccountSession: Codable, Sendable, Equatable {
    public var accessToken: String
    public var refreshToken: String
    public init(accessToken: String, refreshToken: String) { self.accessToken = accessToken; self.refreshToken = refreshToken }
}

public struct AccountAddress: Sendable, Equatable {
    public let id: String
    public let address: String
    public let active: Bool
    public let main: Bool
}

/// The account as Cloud describes it. Envelopes stay as JSON text, ready for the core.
public struct VaultSpecAccount: Sendable {
    public let id: String
    public let version: Int
    public let username: String?
    public let addresses: [AccountAddress]
    public let recoveryEmail: (address: String, verified: Bool)?
    public let passwordSlot: String?
    public let productKeys: [String: String]
    public let twoFactorOn: Bool
    public var mainAddress: String? { addresses.first(where: \.main)?.address }

    init(_ json: [String: Any]) throws {
        guard let id = json["id"] as? String else { throw AccountClientError.unexpected }
        self.id = id
        version = json["version"] as? Int ?? 1
        username = json["username"] as? String
        addresses = (json["addresses"] as? [[String: Any]] ?? []).compactMap {
            guard let id = $0["id"] as? String, let address = $0["address"] as? String else { return nil }
            return AccountAddress(id: id, address: address, active: $0["active"] as? Bool ?? false, main: $0["main"] as? Bool ?? false)
        }
        if let r = json["recoveryEmail"] as? [String: Any], let a = r["address"] as? String {
            recoveryEmail = (a, r["verified"] as? Bool ?? false)
        } else {
            recoveryEmail = nil
        }
        passwordSlot = try json["passwordSlot"].flatMap { $0 is NSNull ? nil : try jsonText($0) }
        productKeys = try (json["productKeys"] as? [String: Any] ?? [:]).mapValues(jsonText)
        twoFactorOn = (json["twoFactor"] as? [String: Any])?["totp"] as? Bool ?? false
    }
}

/// Signed in and unlocked: the session, the account, and the account key opened on this device. Keep the key in memory
/// (or the Keychain behind biometrics); never write it anywhere else.
public struct SignedIn: Sendable {
    public var session: AccountSession
    public var account: VaultSpecAccount
    public let accountKey: Data

    public init(session: AccountSession, account: VaultSpecAccount, accountKey: Data) {
        self.session = session
        self.account = account
        self.accountKey = accountKey
    }
}

public enum SignInResult: Sendable {
    case signedIn(SignedIn)
    /// Two-step sign-in is on: call `askPhone`, or `completeTwoFactor` with the authenticator (or recovery) code.
    case twoFactorRequired(TwoFactorPending)
    /// Wrong name or password. `legacy` is true when the name is an outside email: try the version 1 sign-in.
    case failed(legacy: Bool)
}

public struct TwoFactorPending: Sendable {
    let loginId: String
    let exportKey: Data
}

/// A sign-in the user's phone was asked to approve: VaultSpec Authenticator shows three numbers and they tap `number`.
public struct PhoneApproval: Sendable, Equatable {
    public let requestId: String
    public let number: Int
    /// Once approved, the code for `completeTwoFactor`.
    public let pollToken: String
    /// How long they have, in seconds from now.
    public let expiresIn: Int

    public init(requestId: String, number: Int, pollToken: String, expiresIn: Int) {
        self.requestId = requestId
        self.number = number
        self.pollToken = pollToken
        self.expiresIn = expiresIn
    }
}

public enum RecoveryStart: Sendable {
    /// A confirmed recovery address got a code: call `startRecovery` again with it.
    case codeSent
    case verified(RecoveryVerified)
}

public struct RecoveryVerified: Sendable {
    public let accountId: String
    let recoveryToken: String
    let accountKey: Data
}

public enum NameStatus: Sendable, Equatable {
    case available(name: String)
    case taken
    /// A protocol problem code: too_short, too_long, bad_character, bad_start, bad_end, double_separator, reserved.
    case unavailable(problem: String)
}

public enum AccountClientError: Error, Sendable, Equatable {
    /// Cloud said no: its status, error code and the message to show.
    case server(status: Int, code: String, message: String)
    case offline
    case unexpected
}

public let accountDomains = ["vaultspecmail.com", "vaultspec.me"]

/// Talks to VaultSpec Cloud's /v2 (and the session routes in /v1/auth).
public final class AccountClient: Sendable {
    private let base: URL
    private let app: String
    private let device: String
    private let session: URLSession

    /// `app`: "pass" or "authenticator". `device`: "ios", "mac" or "android".
    public init(baseURL: URL, app: String, device: String, session: URLSession = .shared) {
        self.base = baseURL
        self.app = app
        self.device = device
        self.session = session
    }

    // MARK: HTTP

    @discardableResult
    private func call(_ method: String, _ path: String, _ body: [String: Any?]? = nil, token: String? = nil) async throws -> [String: Any] {
        var request = URLRequest(url: base.appendingPathComponent(path))
        request.httpMethod = method
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONSerialization.data(withJSONObject: body.compactMapValues { $0 })
        }
        if let token { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let data: Data, response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw AccountClientError.offline
        }
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let json = (data.isEmpty ? [:] : (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        guard (200..<300).contains(status) else {
            throw AccountClientError.server(status: status, code: json["error"] as? String ?? "error",
                                            message: json["message"] as? String ?? "Something went wrong. Try again.")
        }
        return json
    }

    /// Argon2id runs inside the core's finish calls: off the caller's thread.
    private func work<T: Sendable>(_ body: @escaping @Sendable () throws -> T) async throws -> T {
        try await Task.detached(priority: .userInitiated) { try body() }.value
    }

    private var who: [String: Any?] { ["app": app, "device": device] }

    /// Whether this Cloud has version 2 accounts on.
    public func available() async -> Bool {
        (try? await call("GET", "/v2/signup/challenge"))?["challenge"] is String
    }

    // MARK: Names

    public func checkName(_ name: String) async throws -> NameStatus {
        if let problem = nameProblem(name: name) { return .unavailable(problem: problem) }
        let r = try await call("GET", "/v2/names/\(name.trimmingCharacters(in: .whitespaces).lowercased())")
        switch r["status"] as? String {
        case "available": return .available(name: r["name"] as? String ?? name)
        case "taken": return .taken
        default: return .unavailable(problem: r["problem"] as? String ?? "reserved")
        }
    }

    // MARK: Sign-up (§4.1)

    /// Makes the account. Show `recoveryKey` once, before anything else, and make the person confirm they saved it.
    public func signUp(name: String, domain: String, password: String, recoveryEmail: String? = nil) async throws -> (signedIn: SignedIn, recoveryKey: String) {
        let c = try await call("GET", "/v2/signup/challenge")
        guard let challenge = c["challenge"] as? String, let bits = c["bits"] as? Int else { throw AccountClientError.unexpected }
        let nonce = try await work { solveChallenge(challenge: challenge, bits: UInt32(bits)) }
        let reg = try registrationStart(password: password)
        let start = try await call("POST", "/v2/signup/start", [
            "name": name, "domain": domain, "registrationRequest": reg.request, "challenge": challenge, "nonce": nonce,
        ])
        guard let accountId = start["accountId"] as? String, let response = start["registrationResponse"] as? String else { throw AccountClientError.unexpected }
        let fin = try await work { try registrationFinish(state: reg.state, password: password, response: response) }
        let keys = NewAccount()
        var body = try jsonObject(keys.signupKeysJson(accountId: accountId, exportKey: fin.exportKey))
        body["accountId"] = accountId
        body["registrationRecord"] = fin.record
        if let recoveryEmail, !recoveryEmail.isEmpty { body["recoveryEmail"] = recoveryEmail }
        body.merge(who.compactMapValues { $0 }) { a, _ in a }
        let res = try await call("POST", "/v2/signup/finish", body)
        return (try signedIn(res, accountKey: keys.accountKey()), keys.recoveryKeyText())
    }

    // MARK: Sign-in (§4.2)

    public func signIn(name: String, password: String) async throws -> SignInResult {
        let legacy = isOutsideEmail(name)
        let start = try loginStart(password: password)
        let s = try await call("POST", "/v2/login/start", ["name": name, "startLoginRequest": start.request].merging(who) { a, _ in a })
        guard let loginId = s["loginId"] as? String, let response = s["loginResponse"] as? String else { throw AccountClientError.unexpected }
        let fin: LoginFinish
        do {
            fin = try await work { try loginFinish(state: start.state, password: password, response: response) }
        } catch AccountError.WrongPassword {
            return .failed(legacy: legacy)
        }
        let res: [String: Any]
        do {
            res = try await call("POST", "/v2/login/finish", ["loginId": loginId, "finishLoginRequest": fin.finalization])
        } catch AccountClientError.server(_, "login_failed", _) {
            return .failed(legacy: legacy)
        }
        if res["status"] as? String == "two_factor_required" {
            return .twoFactorRequired(TwoFactorPending(loginId: res["loginId"] as? String ?? loginId, exportKey: fin.exportKey))
        }
        return .signedIn(try unlock(res, exportKey: fin.exportKey))
    }

    public func completeTwoFactor(_ pending: TwoFactorPending, code: String) async throws -> SignedIn {
        let res = try await call("POST", "/v2/login/two-factor", ["loginId": pending.loginId, "code": code.filter { !$0.isWhitespace }])
        return try unlock(res, exportKey: pending.exportKey)
    }

    /// Asks the user's phone (VaultSpec Authenticator) to approve instead of a code. Nil when no phone is set up for it,
    /// or this Cloud doesn't have it: ask for a code. Calling it again sends a new request.
    public func askPhone(_ pending: TwoFactorPending) async throws -> PhoneApproval? {
        let r: [String: Any]
        do {
            r = try await call("POST", "/v2/login/approval", ["loginId": pending.loginId])
        } catch AccountClientError.server(status: 404, _, _) {
            return nil
        }
        guard r["status"] as? String == "approval_pending" else { return nil }
        guard let id = r["requestId"] as? String, let number = r["number"] as? Int, let token = r["pollToken"] as? String else {
            throw AccountClientError.unexpected
        }
        return PhoneApproval(requestId: id, number: number, pollToken: token, expiresIn: r["expiresIn"] as? Int ?? 120)
    }

    /// Whether the phone has approved: finish with `completeTwoFactor` and the approval's `pollToken` as the code.
    /// Denied is a 401 `approval_denied`; too late, a 410 `approval_expired`.
    public func phoneApproved(_ pending: TwoFactorPending, _ approval: PhoneApproval) async throws -> Bool {
        let r = try await call("POST", "/v2/login/approval/check",
                               ["loginId": pending.loginId, "requestId": approval.requestId, "pollToken": approval.pollToken])
        return r["status"] as? String == "approved"
    }

    // MARK: Version 1 accounts (§9)

    /// After the old sign-in, with the password just checked: new sign-in and keys. Show `recoveryKey` once.
    public func upgrade(session: AccountSession, password: String) async throws -> (account: VaultSpecAccount, accountKey: Data, recoveryKey: String) {
        let reg = try registrationStart(password: password)
        let s = try await call("POST", "/v2/upgrade/start", ["password": password, "registrationRequest": reg.request], token: session.accessToken)
        guard let response = s["registrationResponse"] as? String else { throw AccountClientError.unexpected }
        let fin = try await work { try registrationFinish(state: reg.state, password: password, response: response) }
        let me = try await call("GET", "/v2/account", token: session.accessToken)
        guard let id = me["id"] as? String else { throw AccountClientError.unexpected }
        let keys = NewAccount()
        var body = try jsonObject(keys.signupKeysJson(accountId: id, exportKey: fin.exportKey))
        body["password"] = password
        body["registrationRecord"] = fin.record
        let res = try await call("POST", "/v2/upgrade/finish", body, token: session.accessToken)
        guard let account = res["account"] as? [String: Any] else { throw AccountClientError.unexpected }
        return (try VaultSpecAccount(account), keys.accountKey(), keys.recoveryKeyText())
    }

    // MARK: Password

    /// A fresh password check (needed before sensitive changes). Returns the reauth token.
    public func reauth(session: AccountSession, password: String) async throws -> String {
        try await reauthWithKey(session: session, password: password).token
    }

    private func reauthWithKey(session: AccountSession, password: String) async throws -> (token: String, exportKey: Data) {
        let start = try loginStart(password: password)
        let s = try await call("POST", "/v2/reauth/start", ["startLoginRequest": start.request], token: session.accessToken)
        guard let loginId = s["loginId"] as? String, let response = s["loginResponse"] as? String else { throw AccountClientError.unexpected }
        let fin = try await work { try loginFinish(state: start.state, password: password, response: response) }
        let r = try await call("POST", "/v2/reauth/finish", ["loginId": loginId, "finishLoginRequest": fin.finalization], token: session.accessToken)
        guard let token = r["reauthToken"] as? String else { throw AccountClientError.unexpected }
        return (token, fin.exportKey)
    }

    /// New password; the account key stays. Signs other devices out and returns this device's new session.
    /// Throws `AccountError.WrongPassword` if `current` is wrong.
    public func changePassword(session: AccountSession, account: VaultSpecAccount, current: String, new: String) async throws -> AccountSession {
        let (token, exportKey) = try await reauthWithKey(session: session, password: current)
        guard let slot = account.passwordSlot else { throw AccountClientError.unexpected }
        let accountKey = try openPasswordSlot(exportKey: exportKey, slotJson: slot, accountId: account.id)
        let res = try await register("/v2/password", ["reauthToken": token], accountId: account.id, accountKey: accountKey, password: new, token: session.accessToken)
        return try sessionOf(res)
    }

    private func register(_ base: String, _ auth: [String: Any], accountId: String, accountKey: Data, password: String, token: String?, extra: [String: Any] = [:]) async throws -> [String: Any] {
        let reg = try registrationStart(password: password)
        let s = try await call("POST", "\(base)/start", auth.merging(["registrationRequest": reg.request]) { a, _ in a }, token: token)
        guard let response = s["registrationResponse"] as? String else { throw AccountClientError.unexpected }
        let fin = try await work { try registrationFinish(state: reg.state, password: password, response: response) }
        let slot = try jsonObjectAny(sealPasswordSlot(exportKey: fin.exportKey, accountKey: accountKey, accountId: accountId))
        return try await call("POST", "\(base)/finish", auth.merging(extra) { a, _ in a }.merging([
            "registrationRecord": fin.record, "passwordSlot": slot,
        ]) { a, _ in a }, token: token)
    }

    // MARK: Recovery (§4.5)

    /// Checks the recovery key. With a confirmed recovery address the first call emails a code: call again with it.
    /// Throws `AccountError.BadRecoveryKey` for a mistyped key.
    public func startRecovery(name: String, recoveryKey: String, code: String? = nil) async throws -> RecoveryStart {
        let key = try parseRecoveryKey(text: recoveryKey)
        let r = try await call("POST", "/v2/recover/start", ["name": name, "recoveryAuthKey": try recoveryAuthKey(recoveryKey: key), "code": code])
        if r["status"] as? String == "code_sent" { return .codeSent }
        guard let id = r["accountId"] as? String, let token = r["recoveryToken"] as? String, let slot = r["recoverySlot"] else { throw AccountClientError.unexpected }
        let accountKey = try openRecoverySlot(recoveryKey: key, slotJson: try jsonText(slot), accountId: id)
        return .verified(RecoveryVerified(accountId: id, recoveryToken: token, accountKey: accountKey))
    }

    /// A new password after `startRecovery`. Every device is signed out; this one comes back signed in.
    public func finishRecovery(_ verified: RecoveryVerified, newPassword: String) async throws -> SignedIn {
        let res = try await register("/v2/recover/password", ["recoveryToken": verified.recoveryToken], accountId: verified.accountId,
                                     accountKey: verified.accountKey, password: newPassword, token: nil, extra: who.compactMapValues { $0 })
        return try signedIn(res, accountKey: verified.accountKey)
    }

    // MARK: Account and product keys

    public func account(session: AccountSession) async throws -> VaultSpecAccount {
        try VaultSpecAccount(try await call("GET", "/v2/account", token: session.accessToken))
    }

    /// Seals this app's root key under the account key, so the recovery key (and a password changed elsewhere) reach it.
    public func setProductKey(_ signedIn: SignedIn, product: String, key: Data) async throws {
        let envelope = try jsonObjectAny(sealProductKey(accountKey: signedIn.accountKey, product: product, accountId: signedIn.account.id, key: key))
        try await call("PUT", "/v2/product-keys/\(product)", ["envelope": envelope], token: signedIn.session.accessToken)
    }

    /// This app's root key, or nil if it was never stored. Throws `AccountError.WrongKey` if it was sealed under another account key.
    public func productKey(_ signedIn: SignedIn, product: String) throws -> Data? {
        guard let envelope = signedIn.account.productKeys[product] else { return nil }
        return try openProductKey(accountKey: signedIn.accountKey, product: product, accountId: signedIn.account.id, envelopeJsonText: envelope)
    }

    // MARK: Sessions

    public func refresh(_ session: AccountSession) async throws -> AccountSession {
        try sessionOf(try await call("POST", "/v1/auth/refresh", ["refreshToken": session.refreshToken]))
    }

    public func signOut(_ session: AccountSession) async {
        _ = try? await call("POST", "/v1/auth/logout", ["refreshToken": session.refreshToken])
    }

    // MARK: Helpers

    private func sessionOf(_ json: [String: Any]) throws -> AccountSession {
        guard let a = json["accessToken"] as? String, let r = json["refreshToken"] as? String else { throw AccountClientError.unexpected }
        return AccountSession(accessToken: a, refreshToken: r)
    }

    private func signedIn(_ json: [String: Any], accountKey: Data) throws -> SignedIn {
        guard let account = json["account"] as? [String: Any] else { throw AccountClientError.unexpected }
        return SignedIn(session: try sessionOf(json), account: try VaultSpecAccount(account), accountKey: accountKey)
    }

    private func unlock(_ json: [String: Any], exportKey: Data) throws -> SignedIn {
        guard let account = json["account"] as? [String: Any] else { throw AccountClientError.unexpected }
        let parsed = try VaultSpecAccount(account)
        guard let slot = parsed.passwordSlot else { throw AccountClientError.unexpected }
        let key = try openPasswordSlot(exportKey: exportKey, slotJson: slot, accountId: parsed.id)
        return SignedIn(session: try sessionOf(json), account: parsed, accountKey: key)
    }
}

func isOutsideEmail(_ name: String) -> Bool {
    guard let at = name.lastIndex(of: "@"), at != name.startIndex else { return false }
    let domain = name[name.index(after: at)...].trimmingCharacters(in: .whitespaces).lowercased()
    return !accountDomains.contains(domain)
}

private func jsonText(_ value: Any) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
}

private func jsonObjectAny(_ text: String) throws -> Any {
    try JSONSerialization.jsonObject(with: Data(text.utf8))
}

private func jsonObject(_ text: String) throws -> [String: Any] {
    guard let o = try jsonObjectAny(text) as? [String: Any] else { throw AccountClientError.unexpected }
    return o
}
