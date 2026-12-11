// S1 (G-adj fix 2) — A release on a connection that was not armed at
// connect time is refused (browser provider plan §2.6, §2.7; G adjudication).
//
// Attacker: sandbox code that opens a page on the granted host (or a worker
//   or popup) before asking for the release. Chromium attaches the `Fetch`
//   interceptor when a loader factory is created, so a document that existed
//   before `Fetch.enable` keeps loading without pausing: after the release,
//   its requests would carry the jar cookie (or a site session cookie) past
//   the method limits, the budget and the lease check.
// Precondition: a connection whose `interceptionArmed` is false (arming
//   failed, or never ran), while `Fetch.enable` itself would succeed.
// Payloads: an approved release with a cookie field.
// Control: the flow refuses with INTERCEPT_UNAVAILABLE unless the connection
//   is armed (a fresh page, every older target closed, at connect), before
//   `Fetch.enable` and before the vault is asked.
//
// Pre-fix reasoning: a flow that only sent `Fetch.enable` at release would
//   succeed here (it answers `{}`), hold the value, and the pre-existing
//   document would later get the cookie unpaused.
//
// Dummy values only. No network.
import { describe, expect, it } from "vitest";
import { SecretHolder, vaultClient } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { createCredentialService } from "../../credentials/flow";

const HOST = "app.example.com";
const VALUE = "s1-dummy-cookie-value-0001";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };

describe("S1 (pre-release target)", () => {
  it("REFUTED: a release on an unarmed connection holds the value even though Fetch.enable would succeed", async () => {
    const stub = createStubConsumerApi({
      entries: [{ ref: "entry-1", label: "App", locators: [{ host: HOST, match: "exact" }] }],
      secrets: { "entry-1": { fields: [{ name: "session", value: VALUE, kind: "cookie" }], leaseSeconds: 15 } },
    }).allowGrant("grant-1");
    const channel = new FakeCdpChannel();
    channel.interceptionArmed = false;
    const holder = new SecretHolder({
      now: () => 1_800_000_000_000,
      checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
      onPurge: () => {},
      setTimer: () => ({}),
      clearTimer: () => {},
    });
    const vault = vaultClient({ VAULT: stub, APPROVALS: {} }, { caller: CALLER });
    const svc = createCredentialService({ vault, holder, channel: async () => channel, now: () => 1_800_000_000_000, audit: () => {} });
    const res = await svc.release(HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" });
    const text = await res.text();
    expect(res.status).toBe(502);
    expect(JSON.parse(text).error.code).toBe("INTERCEPT_UNAVAILABLE");
    expect(text).not.toContain(VALUE);
    expect(holder.live()).toEqual([]);
    expect(stub.callsOf("release")).toEqual([]);
  });
});
