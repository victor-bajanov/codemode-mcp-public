// PP-S17 — Without both bindings nothing is released
// (browser provider plan §2.2 Suite S, Card C client; Cards D and G cover the
// handler and the transport; integration design §2.2, §5.2, §9.2 S17).
//
// Attacker: a misconfigured deployment. `VAULT` is bound but `APPROVALS` is
//   not (or the reverse), so no grant can be obtained or verified; a consumer
//   that still called `release` would depend entirely on the vault Worker's
//   own check, and one bug there would hand out credentials with no approval.
// Precondition: the stub vault would release to anyone (every grant allowed,
//   every caller accepted).
// Payloads: `env` without `VAULT`; `VAULT` without `APPROVALS` (undefined,
//   null); a caller without a principal or session reference.
// Control: no `VAULT` → `vaultClient` is `undefined` (the capability is
//   absent). `VAULT` without `APPROVALS` → every method throws
//   `SecretUnavailable` with the fixed `NO_RELEASE` text, and the stub
//   records zero calls (not even `hello`).
//
// Pre-fix reasoning: a client that checked `APPROVALS` only inside
// `release` still calls `hello` and `listEntries` (the zero-calls
// assertion fails); one that let the vault decide releases the dummy value.
//
// Dummy values only. No network.
import { describe, it, expect } from "vitest";
import { vaultClient } from "../../secrets/vault-client";
import { SecretUnavailable } from "../../secrets/errors";
import { NO_RELEASE } from "../../secrets/texts";
import { createStubConsumerApi } from "../../secrets/testing/stub-consumer-api";

const HOST = "app.example.com";
const VALUE = "s17-dummy-session-cookie-0017";
const CALLER = { principal: "p", sessionRef: "0123456789abcdef" };

function permissive() {
  return createStubConsumerApi({
    entries: [{ ref: "e1", label: "L", locators: [{ host: HOST, match: "exact" }] }],
    secrets: { e1: { fields: [{ name: "sid", value: VALUE, kind: "cookie" }] } },
  }).allowGrant("g1");
}

const REQ = { grantId: "g1", capability: "browser:credentials.release", target: { kind: "host" as const, value: HOST }, ref: "e1" };

describe("PP-S17: no binding refuses", () => {
  it("REFUTED: with VAULT absent, or APPROVALS absent, a secret-consuming tool refuses with fixed text and makes no release call", async () => {
    expect(vaultClient({}, { caller: CALLER })).toBeUndefined();
    expect(vaultClient({ APPROVALS: {} }, { caller: CALLER })).toBeUndefined();
    expect(vaultClient({ VAULT: undefined, APPROVALS: {} }, { caller: CALLER })).toBeUndefined();

    for (const approvals of [undefined, null]) {
      const v = permissive();
      const c = vaultClient({ VAULT: v, APPROVALS: approvals }, { caller: CALLER });
      expect(c).toBeDefined();
      for (const call of [() => c!.listEntries(HOST), () => c!.release(REQ)]) {
        const e = await call().then(
          () => undefined,
          (x: unknown) => x,
        );
        expect(e).toBeInstanceOf(SecretUnavailable);
        expect((e as Error).message).toBe(NO_RELEASE);
      }
      expect(v.calls).toEqual([]);
    }
  });

  it("REFUTED: a caller without a principal or session reference reaches the vault", async () => {
    for (const caller of [null, { principal: "", sessionRef: "0123456789abcdef" }, { principal: "p", sessionRef: null }]) {
      const v = permissive();
      const c = vaultClient({ VAULT: v, APPROVALS: {} }, { caller: caller as never })!;
      await expect(c.release(REQ)).rejects.toThrow(NO_RELEASE);
      expect(v.calls).toEqual([]);
    }
  });
});
