// The client's protocol code against the Rust reference's vectors (spec/account-vectors.json).
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  b64, encKey, identityPublic, identitySign, identityVerify, nameFormatProblem, newAccountKeys, open, openIdentity, parseRecoveryKey,
  recoveryAuthKey, recoveryKeyText, seal, signupKeys, signupMessage, unb64, aad, solveChallenge,
} from "../src/index.js";

const v = JSON.parse(readFileSync(new URL("../../spec/account-vectors.json", import.meta.url), "utf8"));

describe("vectors", () => {
  it("encKey and the recovery key", () => {
    expect(b64(encKey(v.encKey.exportKey))).toBe(v.encKey.encKey);
    const key = unb64(v.recoveryKey.key);
    expect(recoveryKeyText(key)).toBe(v.recoveryKey.text);
    expect(b64(parseRecoveryKey(v.recoveryKey.text.toLowerCase().replace(/-/g, " "))!)).toBe(v.recoveryKey.key);
    for (const bad of v.recoveryKey.invalidTexts) expect(parseRecoveryKey(bad)).toBeNull();
    expect(b64(recoveryAuthKey(key))).toBe(v.recoveryKey.recoveryAuthKey);
  });

  it("envelopes match byte for byte", () => {
    for (const name of ["password", "recovery", "passProductKey"]) {
      const s = v.slots[name];
      expect(seal(unb64(s.key), unb64(s.plaintext), s.aad, unb64(s.nonce))).toEqual(s.envelope);
      expect(b64(open(unb64(s.key), s.envelope, s.aad))).toBe(s.plaintext);
    }
    expect(() => open(unb64(v.slots.password.key), v.slots.password.envelope, aad.password("other"))).toThrow();
  });

  it("identity keys and the sign-up signature", () => {
    const seeds = { ed25519: unb64(v.identity.seeds.ed25519), mldsa65: unb64(v.identity.seeds.mldsa65) };
    expect(identityPublic(seeds)).toEqual(v.identity.public);
    const msg = signupMessage(v.accountId, v.identity.public);
    expect(b64(msg)).toBe(v.identity.signupMessage);
    expect(identitySign(seeds, msg)).toEqual(v.identity.signupSignature);
    expect(identityVerify(v.identity.public, msg, v.identity.signupSignature)).toBe(true);
    expect(identityVerify(v.identity.public, msg.slice(1), v.identity.signupSignature)).toBe(false);
  });

  it("name format rules agree with the reference (reserved names are the server's call)", () => {
    for (const n of v.names) {
      const p = nameFormatProblem(n.input);
      if (n.ok || n.error === "reserved") expect(p, n.input).toBeNull();
      else expect(p, n.input).toBe(n.error);
    }
  });
});

it("sign-up keys open with what the device keeps", () => {
  const keys = newAccountKeys();
  const exportKey = b64(new Uint8Array(64).fill(7));
  const body = signupKeys(keys, "acct", exportKey);
  expect(open(encKey(exportKey), body.passwordSlot, aad.password("acct"))).toEqual(keys.accountKey);
  expect(open(keys.recoveryKey, body.recoverySlot, aad.recovery("acct"))).toEqual(keys.accountKey);
  expect(openIdentity(body.identityPrivate, keys.accountKey, "acct")).toEqual(keys.identity);
  expect(identityVerify(body.identityPublic, signupMessage("acct", body.identityPublic), body.identitySignature)).toBe(true);
});

it("solves the proof of work", () => {
  expect(solveChallenge("abc", 8)).toMatch(/^\d+$/);
});
