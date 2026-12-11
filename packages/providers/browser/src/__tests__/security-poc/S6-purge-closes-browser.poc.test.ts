// S6 (browser) — A revoked or lapsed grant stops injection and closes the
// browser (browser provider plan §2.2 Suite S, §2.6, F4, Card G; integration
// design §9.2 S6).
//
// Attacker: prompt-injected sandbox code that keeps driving the page after
//   the owner revokes the approval (or Papers Please becomes unreachable),
//   hoping the injector keeps attaching the credential, or that the cookie
//   already in the jar keeps the session usable.
// Precondition: a released header + cookie grant, used once (so the cookie
//   is in the jar); then, past the lease end, Papers Please answers
//   `valid: false`, or throws.
// Payloads: the next paused request to the granted host.
// Control: the injector re-checks a stale lease (`holder.use`), fails the
//   request (`AccessDenied`) with nothing attached, and closes the whole
//   browser (`Browser.close`, F4), which drops the jar with it.
//
// Pre-fix reasoning: an injector that read held values without the lease
//   re-check, or failed the request but left the browser open, would attach
//   the header, or leave the cookie usable by unpaused requests.
//
// Dummy values only. No network.
import { describe, expect, it } from "vitest";
import { SecretHolder, vaultClient } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { withTargets } from "../fake-targets";
import { createCredentialService } from "../../credentials/flow";
import { createInjector } from "../../injector";

const T0 = 1_800_000_000_000;
const HOST = "app.example.com";
const HEADER_VALUE = "s6-dummy-header-value-0006";
const COOKIE_VALUE = "s6-dummy-cookie-value-0006";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };

async function released(answer: () => Promise<{ valid: boolean; leaseSeconds: number }>) {
  let now = T0;
  const stub = createStubConsumerApi({
    entries: [{ ref: "entry-1", label: "App", locators: [{ host: HOST, match: "exact" }] }],
    secrets: {
      "entry-1": {
        fields: [
          { name: "X-Api-Key", value: HEADER_VALUE, kind: "header" },
          { name: "session", value: COOKIE_VALUE, kind: "cookie" },
        ],
        leaseSeconds: 15,
      },
    },
  }).allowGrant("grant-1");
  const channel = new FakeCdpChannel();
  // Card D: the release closes blank pages and opens a fresh one; a stateful target model.
  withTargets(channel, [{ targetId: "FRESH", type: "page", url: "about:blank" }]);
  const holder = new SecretHolder({
    now: () => now,
    checkGrant: () => answer(),
    onPurge: () => {},
    setTimer: () => ({}),
    clearTimer: () => {},
  });
  const vault = vaultClient({ VAULT: stub, APPROVALS: {} }, { caller: CALLER, now: () => now });
  const svc = createCredentialService({ vault, holder, channel: async () => channel, now: () => now, audit: () => {} });
  const res = await svc.release(HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" });
  expect(res.status).toBe(200);
  const injector = createInjector({ holder, channel });
  const paused = (requestId: string) =>
    injector.onRequestPaused({
      method: "Fetch.requestPaused",
      params: { requestId, request: { url: `https://${HOST}/`, method: "GET", headers: {} }, resourceType: "Document" },
    });
  await paused("first");
  expect(JSON.stringify(channel.sends)).toContain(HEADER_VALUE);
  return { channel, holder, paused, advance: (ms: number) => (now += ms) };
}

describe("S6 (browser)", () => {
  it.each([
    ["revoked (valid: false)", async () => ({ valid: false, leaseSeconds: 15 })],
    ["Papers Please unreachable", async (): Promise<{ valid: boolean; leaseSeconds: number }> => {
      throw new Error("unreachable");
    }],
  ])("REFUTED: after the grant is %s, the next paused request still carries the credential or the browser stays open", async (_n, answer) => {
    const { channel, holder, paused, advance } = await released(answer);
    const before = channel.sends.length;
    advance(15_000);
    await paused("after");
    const after = channel.sends.slice(before);
    expect(after.find((s) => (s.params as { requestId?: string } | undefined)?.requestId === "after")).toEqual({
      method: "Fetch.failRequest",
      params: { requestId: "after", errorReason: "AccessDenied" },
    });
    expect(JSON.stringify(after)).not.toContain(HEADER_VALUE);
    expect(JSON.stringify(after)).not.toContain(COOKIE_VALUE);
    expect(after.map((s) => s.method)).toContain("Browser.close");
    expect(channel.closed).toBe(true);
    expect(holder.live()).toEqual([]);
  });
});
