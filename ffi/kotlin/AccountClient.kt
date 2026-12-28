// The VaultSpec account client for the Android apps (spec/account.md), the same flows as client/src/client.ts.
// Keys, OPAQUE and envelopes come from the Rust core (vaultspec_account_ffi.kt); this file only talks HTTP.
package me.vaultspec.account

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.net.URLEncoder

data class AccountSession(val accessToken: String, val refreshToken: String)

data class AccountAddress(val id: String, val address: String, val active: Boolean, val main: Boolean)

/** The account as Cloud describes it. Envelopes stay as JSON text, ready for the core. */
class VaultSpecAccount internal constructor(json: JSONObject) {
    val id: String = json.getString("id")
    val version: Int = json.optInt("version", 1)
    val username: String? = json.optStringOrNull("username")
    val addresses: List<AccountAddress> = json.optJSONArray("addresses")?.let { a ->
        (0 until a.length()).map { i ->
            val o = a.getJSONObject(i)
            AccountAddress(o.getString("id"), o.getString("address"), o.optBoolean("active"), o.optBoolean("main"))
        }
    } ?: emptyList()
    val recoveryEmail: Pair<String, Boolean>? = json.optJSONObject("recoveryEmail")?.let { it.getString("address") to it.optBoolean("verified") }
    val passwordSlot: String? = json.optJSONObject("passwordSlot")?.toString()
    val productKeys: Map<String, String> = json.optJSONObject("productKeys")?.let { o -> o.keys().asSequence().associateWith { o.get(it).toString() } } ?: emptyMap()
    val twoFactorOn: Boolean = json.optJSONObject("twoFactor")?.optBoolean("totp") ?: false
    val mainAddress: String? get() = addresses.firstOrNull { it.main }?.address
}

/** Signed in and unlocked. Keep [accountKey] in memory (or the Keystore behind biometrics); never write it elsewhere. */
class SignedIn(val session: AccountSession, val account: VaultSpecAccount, val accountKey: ByteArray)

sealed interface SignInResult {
    data class Success(val signedIn: SignedIn) : SignInResult
    /** Two-step sign-in is on: call [AccountClient.askPhone], or [AccountClient.completeTwoFactor] with the authenticator (or recovery) code. */
    class TwoFactorRequired internal constructor(internal val loginId: String, internal val exportKey: ByteArray) : SignInResult
    /** Wrong name or password. [legacy] is true when the name is an outside email: try the version 1 sign-in. */
    data class Failed(val legacy: Boolean) : SignInResult
}

/** A sign-in waiting for the user's phone: VaultSpec Authenticator shows three numbers and they tap [number]. */
data class PhoneApproval(
    val requestId: String,
    val number: Int,
    /** Once approved, the code for [AccountClient.completeTwoFactor]. */
    val pollToken: String,
    /** How long they have, in seconds from now. */
    val expiresIn: Int,
)

sealed interface RecoveryStart {
    /** A confirmed recovery address got a code: call [AccountClient.startRecovery] again with it. */
    data object CodeSent : RecoveryStart
    class Verified internal constructor(val accountId: String, internal val recoveryToken: String, internal val accountKey: ByteArray) : RecoveryStart
}

sealed interface NameStatus {
    data class Available(val name: String) : NameStatus
    data object Taken : NameStatus
    /** A protocol problem code: too_short, too_long, bad_character, bad_start, bad_end, double_separator, reserved. */
    data class Unavailable(val problem: String) : NameStatus
}

/** Cloud said no: its status, error code and the message to show. */
class AccountServerException(val status: Int, val code: String, message: String) : Exception(message)
class AccountOfflineException : IOException("Can't reach VaultSpec. Check your connection.")

val accountDomains = listOf("vaultspecmail.com", "vaultspec.me")

data class NewAccountResult(val signedIn: SignedIn, val recoveryKey: String)
data class Upgraded(val account: VaultSpecAccount, val accountKey: ByteArray, val recoveryKey: String)

/** Talks to VaultSpec Cloud's /v2 (and the session routes in /v1/auth). `app`: pass, mail, drive or authenticator; `device`: android. */
class AccountClient(
    baseUrl: String,
    private val app: String,
    private val device: String = "android",
    private val http: OkHttpClient = OkHttpClient(),
) {
    private val base = baseUrl.trimEnd('/')
    private val jsonType = "application/json".toMediaType()
    private val who get() = mapOf("app" to app, "device" to device)

    private suspend fun call(method: String, path: String, body: Map<String, Any?>? = null, token: String? = null): JSONObject =
        withContext(Dispatchers.IO) {
            val payload = body?.let { b -> JSONObject().apply { b.forEach { (k, v) -> if (v != null) put(k, v) } }.toString().toRequestBody(jsonType) }
            val request = Request.Builder().url(base + path)
                .method(method, payload ?: if (method == "GET") null else "".toRequestBody(jsonType))
                .apply { if (token != null) header("Authorization", "Bearer $token") }
                .build()
            val response = try { http.newCall(request).execute() } catch (e: IOException) { throw AccountOfflineException() }
            response.use {
                val text = it.body?.string().orEmpty()
                val json = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
                if (!it.isSuccessful) {
                    throw AccountServerException(it.code, json.optString("error", "error"), json.optString("message", "Something went wrong. Try again."))
                }
                json
            }
        }

    /** Argon2id runs inside the core's finish calls: off the caller's thread. */
    private suspend fun <T> work(block: () -> T): T = withContext(Dispatchers.Default) { block() }

    /** Whether this Cloud has version 2 accounts on. */
    suspend fun available(): Boolean = runCatching { call("GET", "/v2/signup/challenge").has("challenge") }.getOrDefault(false)

    // ----- names

    suspend fun checkName(name: String): NameStatus {
        nameProblem(name)?.let { return NameStatus.Unavailable(it) }
        val r = call("GET", "/v2/names/" + URLEncoder.encode(name.trim(), "UTF-8"))
        return when (r.optString("status")) {
            "available" -> NameStatus.Available(r.optString("name", name))
            "taken" -> NameStatus.Taken
            else -> NameStatus.Unavailable(r.optString("problem", "reserved"))
        }
    }

    // ----- sign-up (§4.1)

    /** Makes the account. Show [NewAccountResult.recoveryKey] once, before anything else, and have the person confirm they saved it. */
    suspend fun signUp(name: String, domain: String, password: String, recoveryEmail: String? = null): NewAccountResult {
        val c = call("GET", "/v2/signup/challenge")
        val challenge = c.getString("challenge")
        val nonce = work { solveChallenge(challenge, c.getInt("bits").toUInt()) }
        val reg = registrationStart(password)
        val start = call("POST", "/v2/signup/start", mapOf(
            "name" to name, "domain" to domain, "registrationRequest" to reg.request, "challenge" to challenge, "nonce" to nonce,
        ))
        val accountId = start.getString("accountId")
        val fin = work { registrationFinish(reg.state, password, start.getString("registrationResponse")) }
        val keys = NewAccount()
        val body = JSONObject(keys.signupKeysJson(accountId, fin.exportKey)).toMap() + mapOf(
            "accountId" to accountId, "registrationRecord" to fin.record, "recoveryEmail" to recoveryEmail?.ifBlank { null },
        ) + who
        val res = call("POST", "/v2/signup/finish", body)
        return NewAccountResult(signedIn(res, keys.accountKey()), keys.recoveryKeyText())
    }

    // ----- sign-in (§4.2)

    suspend fun signIn(name: String, password: String): SignInResult {
        val legacy = isOutsideEmail(name)
        val start = loginStart(password)
        val s = call("POST", "/v2/login/start", mapOf("name" to name, "startLoginRequest" to start.request) + who)
        val loginId = s.getString("loginId")
        val fin = try {
            work { loginFinish(start.state, password, s.getString("loginResponse")) }
        } catch (e: AccountException.WrongPassword) {
            return SignInResult.Failed(legacy)
        }
        val res = try {
            call("POST", "/v2/login/finish", mapOf("loginId" to loginId, "finishLoginRequest" to fin.finalization))
        } catch (e: AccountServerException) {
            if (e.code == "login_failed") return SignInResult.Failed(legacy) else throw e
        }
        if (res.optString("status") == "two_factor_required") return SignInResult.TwoFactorRequired(res.optString("loginId", loginId), fin.exportKey)
        return SignInResult.Success(unlock(res, fin.exportKey))
    }

    suspend fun completeTwoFactor(pending: SignInResult.TwoFactorRequired, code: String): SignedIn =
        unlock(call("POST", "/v2/login/two-factor", mapOf("loginId" to pending.loginId, "code" to code.filterNot { it.isWhitespace() })), pending.exportKey)

    /**
     * Asks the user's phone (VaultSpec Authenticator) to approve instead of a code. Null when no phone is set up for it,
     * or this Cloud doesn't have it: ask for a code. Calling it again sends a new request.
     */
    suspend fun askPhone(pending: SignInResult.TwoFactorRequired): PhoneApproval? {
        val r = try {
            call("POST", "/v2/login/approval", mapOf("loginId" to pending.loginId))
        } catch (e: AccountServerException) {
            if (e.status == 404) return null else throw e
        }
        if (r.optString("status") != "approval_pending") return null
        return PhoneApproval(r.getString("requestId"), r.getInt("number"), r.getString("pollToken"), r.optInt("expiresIn", 120))
    }

    /**
     * Whether the phone has approved: finish with [completeTwoFactor] and the approval's [PhoneApproval.pollToken] as
     * the code. Denied is a 401 `approval_denied`; too late, a 410 `approval_expired`.
     */
    suspend fun phoneApproved(pending: SignInResult.TwoFactorRequired, approval: PhoneApproval): Boolean =
        call("POST", "/v2/login/approval/check", mapOf("loginId" to pending.loginId, "requestId" to approval.requestId, "pollToken" to approval.pollToken))
            .optString("status") == "approved"

    // ----- version 1 accounts (§9)

    /** After the old sign-in, with the password just checked: new sign-in and keys. Show the recovery key once. */
    suspend fun upgrade(session: AccountSession, password: String): Upgraded {
        val reg = registrationStart(password)
        val s = call("POST", "/v2/upgrade/start", mapOf("password" to password, "registrationRequest" to reg.request), session.accessToken)
        val fin = work { registrationFinish(reg.state, password, s.getString("registrationResponse")) }
        val id = call("GET", "/v2/account", token = session.accessToken).getString("id")
        val keys = NewAccount()
        val body = JSONObject(keys.signupKeysJson(id, fin.exportKey)).toMap() + mapOf("password" to password, "registrationRecord" to fin.record)
        val res = call("POST", "/v2/upgrade/finish", body, session.accessToken)
        return Upgraded(VaultSpecAccount(res.getJSONObject("account")), keys.accountKey(), keys.recoveryKeyText())
    }

    // ----- password

    /** A fresh password check, needed before sensitive changes. Returns the reauth token. */
    suspend fun reauth(session: AccountSession, password: String): String = reauthWithKey(session, password).first

    private suspend fun reauthWithKey(session: AccountSession, password: String): Pair<String, ByteArray> {
        val start = loginStart(password)
        val s = call("POST", "/v2/reauth/start", mapOf("startLoginRequest" to start.request), session.accessToken)
        val fin = work { loginFinish(start.state, password, s.getString("loginResponse")) }
        val r = call("POST", "/v2/reauth/finish", mapOf("loginId" to s.getString("loginId"), "finishLoginRequest" to fin.finalization), session.accessToken)
        return r.getString("reauthToken") to fin.exportKey
    }

    /** New password; the account key stays. Signs other devices out; returns this device's new session. Throws [AccountException.WrongPassword]. */
    suspend fun changePassword(session: AccountSession, account: VaultSpecAccount, current: String, new: String): AccountSession {
        val (token, exportKey) = reauthWithKey(session, current)
        val accountKey = openPasswordSlot(exportKey, account.passwordSlot ?: error("no password slot"), account.id)
        return sessionOf(register("/v2/password", mapOf("reauthToken" to token), account.id, accountKey, new, session.accessToken))
    }

    private suspend fun register(base: String, auth: Map<String, Any?>, accountId: String, accountKey: ByteArray, password: String, token: String?, extra: Map<String, Any?> = emptyMap()): JSONObject {
        val reg = registrationStart(password)
        val s = call("POST", "$base/start", auth + ("registrationRequest" to reg.request), token)
        val fin = work { registrationFinish(reg.state, password, s.getString("registrationResponse")) }
        val slot = JSONObject(sealPasswordSlot(fin.exportKey, accountKey, accountId))
        return call("POST", "$base/finish", auth + extra + mapOf("registrationRecord" to fin.record, "passwordSlot" to slot), token)
    }

    // ----- recovery (§4.5)

    /** Checks the recovery key. With a confirmed recovery address the first call emails a code: call again with it. Throws [AccountException.BadRecoveryKey]. */
    suspend fun startRecovery(name: String, recoveryKey: String, code: String? = null): RecoveryStart {
        val key = parseRecoveryKey(recoveryKey)
        val r = call("POST", "/v2/recover/start", mapOf("name" to name, "recoveryAuthKey" to recoveryAuthKey(key), "code" to code))
        if (r.optString("status") == "code_sent") return RecoveryStart.CodeSent
        val id = r.getString("accountId")
        return RecoveryStart.Verified(id, r.getString("recoveryToken"), openRecoverySlot(key, r.getJSONObject("recoverySlot").toString(), id))
    }

    /** A new password after [startRecovery]. Every device is signed out; this one comes back signed in. */
    suspend fun finishRecovery(verified: RecoveryStart.Verified, newPassword: String): SignedIn =
        signedIn(register("/v2/recover/password", mapOf("recoveryToken" to verified.recoveryToken), verified.accountId, verified.accountKey, newPassword, null, who), verified.accountKey)

    // ----- account and product keys

    suspend fun account(session: AccountSession): VaultSpecAccount = VaultSpecAccount(call("GET", "/v2/account", token = session.accessToken))

    /** Seals this app's root key under the account key, so the recovery key (and a password changed elsewhere) reach it. */
    suspend fun setProductKey(signedIn: SignedIn, product: String, key: ByteArray) {
        val envelope = JSONObject(sealProductKey(signedIn.accountKey, product, signedIn.account.id, key))
        call("PUT", "/v2/product-keys/$product", mapOf("envelope" to envelope), signedIn.session.accessToken)
    }

    /** This app's root key, or null if never stored. Throws [AccountException.WrongKey] if sealed under another account key. */
    fun productKey(signedIn: SignedIn, product: String): ByteArray? =
        signedIn.account.productKeys[product]?.let { openProductKey(signedIn.accountKey, product, signedIn.account.id, it) }

    // ----- sessions

    suspend fun refresh(session: AccountSession): AccountSession = sessionOf(call("POST", "/v1/auth/refresh", mapOf("refreshToken" to session.refreshToken)))

    suspend fun signOut(session: AccountSession) {
        runCatching { call("POST", "/v1/auth/logout", mapOf("refreshToken" to session.refreshToken)) }
    }

    // ----- helpers

    private fun sessionOf(json: JSONObject) = AccountSession(json.getString("accessToken"), json.getString("refreshToken"))

    private fun signedIn(json: JSONObject, accountKey: ByteArray) = SignedIn(sessionOf(json), VaultSpecAccount(json.getJSONObject("account")), accountKey)

    private fun unlock(json: JSONObject, exportKey: ByteArray): SignedIn {
        val account = VaultSpecAccount(json.getJSONObject("account"))
        return SignedIn(sessionOf(json), account, openPasswordSlot(exportKey, account.passwordSlot ?: error("no password slot"), account.id))
    }
}

internal fun isOutsideEmail(name: String): Boolean {
    val at = name.lastIndexOf('@')
    return at > 0 && name.substring(at + 1).trim().lowercase() !in accountDomains
}

private fun JSONObject.optStringOrNull(key: String): String? = if (isNull(key)) null else optString(key)

private fun JSONObject.toMap(): Map<String, Any?> = keys().asSequence().associateWith { get(it) }
