// S17 (transport) — Without the bindings, the browser provider releases
// nothing and starts nothing (browser provider plan §2.2 Suite S, §2.7,
// Card G; integration design §2.2, §9.2 S17).
//
// Attacker: sandbox code on a deployment configured without Papers Please
//   (no VAULT), or with VAULT but no APPROVALS (a misconfiguration), or a
//   send that reaches the transport without a grant (a handler bug). It
//   calls the credential operations directly, hoping one path skips the
//   approval and releases a value.
// Precondition: `vault` is undefined (no VAULT), or the refusing client
//   (VAULT without APPROVALS); or `meta.grantId` is absent.
// Payloads: lookup and release for a valid host and body; the surface
//   review's `inspect` with the same env.
// Control: every path answers NO_RELEASE before any vault RPC, nothing is
//   held and no value exists anywhere; `inspect` denies, which also blocks
//   the in-band form. Without a vault client (no VAULT) or without a grant
//   id, the browser is not even connected. With the refusing client (VAULT
//   without APPROVALS) and a grant id, which the request handler never lets
//   through (no gate → the release entry is denied before any send), the
//   flow connects and enables interception before asking the vault (M-adj
//   G2: no value is ever fetched without interception), so only the
//   connection may happen there. Card H passes `vault: undefined` when the
//   session has no approval gate, which closes that too.
//
// Pre-fix reasoning: a release that skipped the `meta.grantId` check, or
//   that tried the vault "to see", would make an RPC (visible in the stub's
//   call log) or connect the browser.
//
// Dummy values only. No network.
import { describe, expect, it, vi } from "vitest";
import { SECRET_TEXTS, SecretHolder, vaultClient } from "@local/scaffold/secrets";
import { createStubConsumerApi } from "@local/scaffold/secrets/testing";
import { FakeCdpChannel } from "../../cdp/channel";
import { withTargets } from "../fake-targets";
import { createCredentialService } from "../../credentials/flow";
import { credentialSurfaceReview } from "../../credentials/surface";

const HOST = "app.example.com";
const VALUE = "s17-dummy-header-value-0017";
const CALLER = { principal: "user-1", sessionRef: "0123456789abcdef" };

function world(kind: "no-vault" | "no-approvals" | "no-grant") {
  const stub = createStubConsumerApi({
    entries: [{ ref: "entry-1", label: "App", locators: [{ host: HOST, match: "exact" }] }],
    secrets: { "entry-1": { fields: [{ name: "X-Api-Key", value: VALUE, kind: "header" }] } },
  }).allowGrant("grant-1");
  const env: Record<string, unknown> =
    kind === "no-vault" ? { APPROVALS: {} } : kind === "no-approvals" ? { VAULT: stub } : { VAULT: stub, APPROVALS: {} };
  const vault = vaultClient(env, { caller: CALLER });
  const channel = new FakeCdpChannel();
  // Card D: the release closes blank pages and opens a fresh one; a stateful target model.
  withTargets(channel, [{ targetId: "FRESH", type: "page", url: "about:blank" }]);
  const connect = vi.fn(async () => channel);
  const holder = new SecretHolder({
    now: () => 1_800_000_000_000,
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    onPurge: () => {},
    setTimer: () => ({}),
    clearTimer: () => {},
  });
  const svc = createCredentialService({ vault, holder, channel: connect, now: () => 1_800_000_000_000, audit: () => {} });
  return { stub, env, connect, channel, holder, svc };
}

describe("S17 (transport)", () => {
  it.each(["no-vault", "no-approvals"] as const)(
    "REFUTED: with %s a credential operation reaches the vault, holds a value or passes the inspector",
    async (kind) => {
      const { stub, env, connect, channel, holder, svc } = world(kind);
      const lookup = await svc.lookup(HOST, { operationId: "credentials.lookup", lookup: false });
      const release = await svc.release(HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false, grantId: "grant-1" });
      for (const res of [lookup, release]) {
        expect(res.status).toBe(403);
        expect(await res.json()).toEqual({ error: { code: "NO_RELEASE", message: SECRET_TEXTS.NO_RELEASE } });
      }
      expect(stub.calls).toEqual([]);
      if (kind === "no-vault") expect(connect).not.toHaveBeenCalled();
      // Only interception and card D's target housekeeping (list, close, create); nothing else.
      expect(channel.sends.filter((s) => s.method !== "Fetch.enable" && !s.method.startsWith("Target."))).toEqual([]);
      expect(JSON.stringify(channel.sends)).not.toContain(VALUE);
      expect(holder.live()).toEqual([]);
      const r = credentialSurfaceReview["credentials.release"]!.inspect!({ body: { ref: "entry-1" }, pathParams: { host: HOST } }, env);
      expect(r.decision).toBe("deny");
      expect(r.message).toBe(SECRET_TEXTS.NO_RELEASE);
    },
  );

  it("REFUTED: a release without a grant id reaches the vault or the browser", async () => {
    const { stub, connect, holder, svc } = world("no-grant");
    const res = await svc.release(HOST, { ref: "entry-1" }, { operationId: "credentials.release", lookup: false });
    expect(res.status).toBe(403);
    expect((await res.json()).error.code).toBe("NO_RELEASE");
    expect(stub.callsOf("release")).toEqual([]);
    expect(connect).not.toHaveBeenCalled();
    expect(holder.live()).toEqual([]);
  });
});
