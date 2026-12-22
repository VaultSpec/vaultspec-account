import kotlinx.coroutines.runBlocking
import me.vaultspec.account.*
import kotlin.system.exitProcess

fun check(ok: Boolean, what: String) {
    println(if (ok) "✓ $what" else "✗ $what")
    if (!ok) exitProcess(1)
}

fun main(args: Array<String>) = runBlocking {
    val client = AccountClient(args.firstOrNull() ?: "http://127.0.0.1:8095", app = "pass", device = "android")
    val name = "kt." + java.util.UUID.randomUUID().toString().take(6)

    check(client.available(), "Cloud has version 2 on")
    check(client.checkName(name) == NameStatus.Available(name), "$name is available")
    check(client.checkName("postmaster") == NameStatus.Unavailable("reserved"), "reserved names are refused")

    val made = client.signUp(name, "vaultspecmail.com", "kotlin password 1")
    check(made.signedIn.account.mainAddress == "$name@vaultspecmail.com", "sign-up: $name@vaultspecmail.com is the main address")
    check(made.recoveryKey.length == 64, "sign-up: a recovery key to save")

    check(client.signIn(name, "wrong one") == SignInResult.Failed(false), "a wrong password fails")
    val me = (client.signIn("$name@vaultspec.me", "kotlin password 1") as SignInResult.Success).signedIn
    check(me.accountKey.contentEquals(made.signedIn.accountKey), "sign-in by the other address opens the same account key")
    check(client.signIn("someone@example.com", "x") == SignInResult.Failed(true), "an outside email points to the old sign-in")

    val passKey = ByteArray(32) { it.toByte() }
    client.setProductKey(me, "pass", passKey)
    val again = (client.signIn(name, "kotlin password 1") as SignInResult.Success).signedIn
    check(client.productKey(again, "pass")!!.contentEquals(passKey), "Pass's key comes back sealed under the account key")

    val s2 = client.changePassword(again.session, again.account, "kotlin password 1", "kotlin password 2")
    check(client.refresh(s2).accessToken.isNotEmpty(), "password changed; this device stays signed in")
    val refused = runCatching { client.changePassword(s2, again.account, "not it", "x y z 123456") }.exceptionOrNull()
    check(refused is AccountException.WrongPassword, "a wrong current password is refused")

    val v = client.startRecovery(name, made.recoveryKey.lowercase()) as RecoveryStart.Verified
    val recovered = client.finishRecovery(v, "kotlin password 3")
    check(recovered.accountKey.contentEquals(made.signedIn.accountKey), "recovery with the recovery key keeps the account key")
    check(client.signIn(name, "kotlin password 3") is SignInResult.Success, "signs in with the recovered password")
    println("all good")
}
