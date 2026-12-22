// The shared client against a running Cloud with version 2 on (CLOUD_URL=http://127.0.0.1:8095 npm test).
import { describe, expect, it } from "vitest";
import { AccountClient, AccountError, aad, open } from "../src/index.js";

const url = process.env.CLOUD_URL;
const rand = () => Math.random().toString(36).slice(2, 8);

describe.skipIf(!url)("live Cloud", () => {
  const client = new AccountClient({ baseUrl: url, app: "web", device: "web" });

  it("creates an account, signs in, changes the password, recovers, adds an address and deletes it", { timeout: 120_000 }, async () => {
    const name = `t.${rand()}`;
    expect((await client.checkName(name)).status).toBe("available");
    const made = await client.signUp({ name, domain: "vaultspec.me", password: "first password 1" });
    expect(made.account.addresses.find((a) => a.main)?.address).toBe(`${name}@vaultspec.me`);
    expect(made.recoveryKey).toMatch(/^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$/);
    expect((await client.checkName(name.replace(".", ""))).status).toBe("taken");

    const wrong = await client.signIn(name, "not my password");
    expect(wrong).toEqual({ status: "failed", legacy: false });
    const s1 = await client.signIn(`${name}@vaultspecmail.com`, "first password 1");
    if (s1.status !== "signed_in") throw new Error(s1.status);
    expect(s1.accountKey).toEqual(made.accountKey);

    // A product's key, sealed under the account key, comes back at the next sign-in
    expect(await client.available()).toBe(true);
    const passKey = crypto.getRandomValues(new Uint8Array(32));
    await client.setProductKey(s1, "pass", passKey);
    const again = await client.signIn(name, "first password 1");
    if (again.status !== "signed_in") throw new Error(again.status);
    expect(client.openProductKey(again, "pass")).toEqual(passKey);
    expect(client.openProductKey(again, "mail")).toBeNull();

    // After a reload the page has only the session and the account, not the key
    const session = await client.changePassword({ session: s1.session, account: s1.account }, "first password 1", "second password 2");
    expect((await client.signIn(name, "first password 1")).status).toBe("failed");
    const s2 = await client.signIn(name, "second password 2");
    if (s2.status !== "signed_in") throw new Error(s2.status);
    expect(s2.accountKey).toEqual(made.accountKey);

    const r = await client.startRecovery(name, made.recoveryKey.toLowerCase());
    if (r.status !== "verified") throw new Error(r.status);
    const recovered = await client.finishRecovery(r, "third password 3");
    expect(recovered.accountKey).toEqual(made.accountKey);
    expect(open(made.accountKey, recovered.account.identityPrivate!, aad.identity(recovered.account.id)).length).toBeGreaterThan(0);
    await expect(client.refresh(session)).rejects.toBeInstanceOf(AccountError);

    await expect(client.addAddress(recovered.session, `${name}.x`, "vaultspecmail.com")).rejects.toMatchObject({ code: "address_limit" });
    await client.deleteAccount(recovered.session, "third password 3");
    expect((await client.checkName(name)).status).toBe("taken");
  });

  it("an outside email that fails OPAQUE points to the version 1 sign-in", async () => {
    expect(await client.signIn(`nobody-${rand()}@example.com`, "whatever")).toEqual({ status: "failed", legacy: true });
  });
});
