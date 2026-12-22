// Cross-implementation check (spec §10): the JS library Cloud uses (@serenity-kit/opaque) and the Rust reference
// (core/, opaque-ke) must agree on the suite, the Argon2id cost and the message encoding.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as opaque from "@serenity-kit/opaque";
import { beforeAll, describe, expect, it } from "vitest";

const core = fileURLToPath(new URL("../../core/", import.meta.url));
const bin = `${core}target/debug/opaque-step`;
const rust = (...args: string[]) => JSON.parse(execFileSync(bin, args, { encoding: "utf8" }));
const keyStretching = { "argon2id-custom": { memory: 65536, iterations: 3, parallelism: 4 } } as const;
const id = "1b4e28ba-2fa1-41d2-883f-0016d3cca427";
const password = "correct horse battery 2027";

beforeAll(async () => {
  execFileSync("cargo", ["build", "-q", "--bin", "opaque-step"], { cwd: core, stdio: "inherit" });
  await opaque.ready;
}, 600_000);

describe("JS server, Rust client (the Cloud set-up)", () => {
  it("registers, signs in, and both sides agree", () => {
    const serverSetup = opaque.server.createSetup();
    const reg = rust("client-reg-start", password);
    const { registrationResponse } = opaque.server.createRegistrationResponse({
      serverSetup, userIdentifier: id, registrationRequest: reg.request,
    });
    const fin = rust("client-reg-finish", reg.state, password, registrationResponse);

    const login = rust("client-login-start", password);
    const { serverLoginState, loginResponse } = opaque.server.startLogin({
      serverSetup, userIdentifier: id, registrationRecord: fin.record, startLoginRequest: login.request,
    });
    const done = rust("client-login-finish", login.state, password, loginResponse);
    expect(done.failed).toBeUndefined();
    const { sessionKey } = opaque.server.finishLogin({ serverLoginState, finishLoginRequest: done.finalization });
    expect(sessionKey).toBe(done.sessionKey);
    expect(done.exportKey).toBe(fin.exportKey);

    const wrong = rust("client-login-start", "wrong password here");
    const w = opaque.server.startLogin({
      serverSetup, userIdentifier: id, registrationRecord: fin.record, startLoginRequest: wrong.request,
    });
    expect(rust("client-login-finish", wrong.state, "wrong password here", w.loginResponse).failed).toBe(true);
  });
});

describe("Rust server, JS client (the web app against the reference)", () => {
  it("registers, signs in, and both sides agree", () => {
    const { setup } = rust("setup");
    const start = opaque.client.startRegistration({ password });
    const { response } = rust("server-reg-response", setup, id, start.registrationRequest);
    const fin = opaque.client.finishRegistration({
      clientRegistrationState: start.clientRegistrationState, registrationResponse: response, password, keyStretching,
    });
    const { stored } = rust("server-reg-finish", fin.registrationRecord);

    const login = opaque.client.startLogin({ password });
    const s = rust("server-login-start", setup, stored, id, login.startLoginRequest);
    const result = opaque.client.finishLogin({
      clientLoginState: login.clientLoginState, loginResponse: s.response, password, keyStretching,
    });
    expect(result).toBeDefined();
    const server = rust("server-login-finish", s.state, result!.finishLoginRequest);
    expect(server.sessionKey).toBe(result!.sessionKey);
    expect(result!.exportKey).toBe(fin.exportKey);
  });

  it("JS export key matches Rust's for the same account (one password, every platform)", () => {
    // Register in JS against a Rust server, then sign in from the Rust client: same export key, so the same encKey.
    const { setup } = rust("setup");
    const start = opaque.client.startRegistration({ password });
    const { response } = rust("server-reg-response", setup, id, start.registrationRequest);
    const fin = opaque.client.finishRegistration({
      clientRegistrationState: start.clientRegistrationState, registrationResponse: response, password, keyStretching,
    });
    const { stored } = rust("server-reg-finish", fin.registrationRecord);
    const c = rust("client-login-start", password);
    const s = rust("server-login-start", setup, stored, id, c.request);
    const done = rust("client-login-finish", c.state, password, s.response);
    expect(done.exportKey).toBe(fin.exportKey);
  });
});
