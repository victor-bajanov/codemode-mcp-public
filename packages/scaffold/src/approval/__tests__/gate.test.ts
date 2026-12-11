// The approval gate (Card 2): redeem before request, one-per-run slot,
// requestApproval shape, fail closed.

import { describe, it, expect, vi, afterEach } from "vitest";
import { displayDigestHex, type ApprovalRequest, type Caller, type Display } from "@papers-please/contract";
import { approvalGate, unavailableMessage, type CallerClaim, type GateRequest } from "../gate";
import { ApprovalUnavailable, APPROVAL_RPC_TIMEOUT_MS } from "../client";
import { createStubProviderApi, type StubProviderApi } from "../testing/stub-provider-api";

const caller: Caller = { principal: "user@example.com", sessionRef: "0123456789abcdef", clientLabel: "claude-ai" };
const display: Display = { headline: "Delete 2 messages", requestLine: "POST /x", facts: { count: 2 } };
const input = (over: Partial<GateRequest> = {}): GateRequest => ({
  capability: "gmail:gmail.users.messages.batchDelete",
  category: "bulk_destructive",
  target: { kind: "path", value: "/gmail/v1/users/me/messages/batchDelete" },
  display,
  action: "Permanently delete Gmail messages",
  requestDigest: "a".repeat(64),
  takeSlot: () => true,
  ...over,
});

function gateOf(stub: StubProviderApi, c: CallerClaim | null | (() => CallerClaim | null) = caller) {
  const g = approvalGate(stub, { caller: c });
  if (!g) throw new Error("expected a gate");
  return g;
}

afterEach(() => vi.useRealTimers());

describe("approvalGate", () => {
  it("is undefined without a binding", () => {
    expect(approvalGate(undefined, { caller })).toBeUndefined();
  });

  it("redeems first, then takes the slot, then requests with channel push", async () => {
    const stub = createStubProviderApi();
    const order: string[] = [];
    const takeSlot = vi.fn(() => { order.push("slot"); return true; });
    const out = await gateOf(stub).require(input({ takeSlot }));
    expect(stub.calls.map((c) => c.method)).toEqual(["hello", "redeemGrant", "requestApproval"]);
    expect(takeSlot).toHaveBeenCalledTimes(1);
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.result.status).toBe("pending");
    const displayDigest = await displayDigestHex(display, input().action);
    expect(out.displayDigest).toBe(displayDigest);
    expect(out.requestDigest).toBe("a".repeat(64));
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(req).toEqual({
      caller,
      capability: "gmail:gmail.users.messages.batchDelete",
      category: "bulk_destructive",
      target: input().target,
      display,
      requestDigest: "a".repeat(64),
      displayDigest,
      tier: 2,
      minTier: 2,
      grant: "once",
      channel: "push",
      action: "Permanently delete Gmail messages",
      idempotencyKey: "a".repeat(64) + displayDigest + caller.sessionRef,
    });
    expect("reason" in req).toBe(false);
    const redeem = stub.callsOf("redeemGrant")[0];
    expect(redeem).toEqual({
      caller, capability: req.capability, target: req.target, requestDigest: req.requestDigest, displayDigest,
    });
  });

  it("no RPC argument carries tenant, provider or deployment (C13, unit)", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.require(input());
    await g.getApproval({ approvalId: stub.lastApprovalId()!, waitMs: 1 });
    await g.reportOutcome({ grantId: "g", outcome: "executed" });
    const keys = (v: unknown): string[] =>
      typeof v === "object" && v !== null ? Object.entries(v).flatMap(([k, x]) => [k, ...keys(x)]) : [];
    for (const c of stub.calls) {
      for (const k of keys(c.args)) expect(["tenant", "provider", "deployment"]).not.toContain(k);
    }
  });

  it("an approved once-grant is redeemed once: granted, then a new approval", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    const first = await g.require(input());
    expect(first.kind).toBe("result");
    stub.approve(stub.lastApprovalId()!);
    const takeSlot = vi.fn(() => true);
    const second = await g.require(input({ takeSlot }));
    expect(second.kind).toBe("granted");
    if (second.kind === "granted") expect(second.grantId).toBe(stub.grants[0]!.grantId);
    expect(takeSlot).not.toHaveBeenCalled();
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    const third = await g.require(input());
    expect(third.kind).toBe("result");
    expect(stub.callsOf("requestApproval")).toHaveLength(2);
  });

  it("a grant does not redeem for a changed request or display digest (C14, unit)", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.require(input());
    stub.approve(stub.lastApprovalId()!);
    expect((await g.require(input({ requestDigest: "c".repeat(64) }))).kind).toBe("result");
    expect((await g.require(input({ display: { ...display, facts: { count: 3 } } }))).kind).toBe("result");
    expect((await g.require(input({ action: "Something else" }))).kind).toBe("result");
    expect(stub.grants[0]!.consumed).toBe(false);
    expect((await g.require(input())).kind).toBe("granted");
  });

  it("a grant does not redeem in another session", async () => {
    const stub = createStubProviderApi();
    await gateOf(stub).require(input());
    stub.approve(stub.lastApprovalId()!);
    const other = gateOf(stub, { ...caller, sessionRef: "fedcba9876543210" });
    expect((await other.require(input())).kind).toBe("result");
  });

  // secrev-c6 #1: the per-run cap fails closed in the gate itself.
  it.each([undefined, null, true, 1, "yes", {}])(
    "a takeSlot that is not a function (%j) denies after a failed redeem: no requestApproval",
    async (bad) => {
      const stub = createStubProviderApi();
      const e = await gateOf(stub).require(input({ takeSlot: bad as never })).catch((x: unknown) => x);
      expect(e).toBeInstanceOf(ApprovalUnavailable);
      expect((e as ApprovalUnavailable).reason).toBe("approval-config-invalid");
      expect(stub.callsOf("redeemGrant")).toHaveLength(1);
      expect(stub.callsOf("requestApproval")).toHaveLength(0);
    },
  );

  it("a missing takeSlot still lets a matching grant be redeemed (the slot is consulted only to create)", async () => {
    const stub = createStubProviderApi();
    await gateOf(stub).require(input());
    stub.approve(stub.lastApprovalId()!);
    const out = await gateOf(stub).require(input({ takeSlot: undefined }));
    expect(out.kind).toBe("granted");
  });

  it("takeSlot false: one-per-run, no requestApproval", async () => {
    const stub = createStubProviderApi();
    const out = await gateOf(stub).require(input({ takeSlot: () => false }));
    expect(out.kind).toBe("one-per-run");
    expect(stub.callsOf("redeemGrant")).toHaveLength(1);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
  });

  it("effective tier, minTier and grant from the entry", async () => {
    const cases: Array<[GateRequest["approval"], number, number, unknown]> = [
      [undefined, 2, 2, "once"],
      [{ tier: 1 }, 1, 1, "once"],
      [{ tier: 2, minTier: 1 }, 2, 1, "once"],
      [{ tier: 3 }, 3, 2, "once"],
      [{ grant: "once" }, 2, 2, "once"],
    ];
    for (const [approval, tier, minTier, grant] of cases) {
      const stub = createStubProviderApi();
      // Tier 3 is sent as declared; Papers Please (and the stub) refuse it with unsupported_tier.
      await gateOf(stub).require(input({ ...(approval ? { approval } : {}) })).catch(() => undefined);
      const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
      expect([req.tier, req.minTier, req.grant]).toEqual([tier, minTier, grant]);
    }
  });

  it.each([
    [{ tier: 4 }],
    [{ tier: 1, minTier: 2 }],
    [{ minTier: 3 }],
    [{ grant: { maxReuseSeconds: 0 } }],
    [{ grant: { maxReuseSeconds: 900 } }],
    [{ grant: "always" }],
  ])("an invalid approval config %j denies before any RPC", async (approval) => {
    const stub = createStubProviderApi();
    const e = await gateOf(stub).require(input({ approval: approval as never })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect((e as ApprovalUnavailable).reason).toBe("approval-config-invalid");
    expect(stub.calls).toHaveLength(0);
  });

  it("no principal: throws no-principal, no RPC", async () => {
    for (const c of [null, () => null, { ...caller, principal: "" }]) {
      const stub = createStubProviderApi();
      const e = await gateOf(stub, c as never).require(input()).catch((x: unknown) => x);
      expect(e).toBeInstanceOf(ApprovalUnavailable);
      expect((e as ApprovalUnavailable).reason).toBe("no-principal");
      expect(stub.calls).toHaveLength(0);
    }
  });

  it("reads a caller function per call (client label known only after initialize)", async () => {
    const stub = createStubProviderApi();
    let label: string | undefined;
    const g = gateOf(stub, () => ({ principal: "p", sessionRef: caller.sessionRef, ...(label ? { clientLabel: label } : {}) }));
    await g.require(input());
    label = "claude-code";
    await g.require(input({ requestDigest: "d".repeat(64) }));
    const reqs = stub.callsOf("requestApproval") as ApprovalRequest[];
    expect(reqs[0]!.caller).toEqual({ principal: "p", sessionRef: caller.sessionRef });
    expect(reqs[1]!.caller.clientLabel).toBe("claude-code");
  });

  it("refuses a malformed requestDigest or sessionRef before any RPC", async () => {
    const stub = createStubProviderApi();
    await expect(gateOf(stub).require(input({ requestDigest: "A".repeat(64) }))).rejects.toBeInstanceOf(ApprovalUnavailable);
    await expect(gateOf(stub, { ...caller, sessionRef: "x" }).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toHaveLength(0);
  });

  it("an invalid display (contract encoder refuses) is unavailable, no RPC", async () => {
    const stub = createStubProviderApi();
    const e = await gateOf(stub).require(input({ display: { headline: "x", facts: { n: NaN } } })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toHaveLength(0);
  });

  it("the stub's Papers Please check accepts what the gate sends", async () => {
    const stub = createStubProviderApi();
    const out = await gateOf(stub).require(input());
    expect(out.kind).toBe("result");
  });

  it.each(["hello", "redeemGrant", "requestApproval"] as const)("%s throwing denies, never grants", async (m) => {
    const stub = createStubProviderApi().script(m, { throws: new Error("papers-please: registry_mismatch") });
    const e = await gateOf(stub).require(input()).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect((e as ApprovalUnavailable).reason).toBe("provider-registry-mismatch");
  });

  it.each(["hello", "redeemGrant", "requestApproval"] as const)("%s timing out at 3 s denies", async (m) => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script(m, { hang: true });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    // displayDigestHex (WebCrypto) runs outside the fake clock: wait for the hanging call.
    while (stub.callsOf(m).length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
  });

  it("an unknown requestApproval status denies", async () => {
    const stub = createStubProviderApi().script("requestApproval", { returns: { status: "auto_approved" } });
    await expect(gateOf(stub).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
  });

  it("a redeem answering ok: true without a valid grant is not a grant", async () => {
    const stub = createStubProviderApi().script("redeemGrant", { returns: { ok: true } });
    await expect(gateOf(stub).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
  });

  it("the slot is taken synchronously after redeem: concurrent calls create one approval", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    let left = 1;
    const takeSlot = () => (left > 0 ? (left--, true) : false);
    const outs = await Promise.all(
      Array.from({ length: 20 }, (_, i) => g.require(input({ takeSlot, requestDigest: i.toString(16).padStart(64, "0") }))),
    );
    expect(outs.filter((o) => o.kind === "result")).toHaveLength(1);
    expect(outs.filter((o) => o.kind === "one-per-run")).toHaveLength(19);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
  });

  it("getApproval passes the caller; reportOutcome swallows errors", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.require(input());
    const id = stub.lastApprovalId()!;
    await expect(g.getApproval({ approvalId: id, waitMs: 10 })).resolves.toMatchObject({ status: "pending" });
    expect(stub.callsOf("getApproval")[0]).toEqual({ caller, approvalId: id, waitMs: 10 });
    stub.script("reportOutcome", { throws: new Error("x") });
    await expect(g.reportOutcome({ grantId: "g", outcome: "failed", upstreamStatus: 500 })).resolves.toBeUndefined();
    expect(stub.callsOf("reportOutcome")[0]).toEqual({ caller, grantId: "g", outcome: "failed", upstreamStatus: 500 });
  });

  it("getApproval without a principal is unavailable; reportOutcome without one is a no-op", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub, null);
    await expect(g.getApproval({ approvalId: "x" })).rejects.toBeInstanceOf(ApprovalUnavailable);
    await expect(g.reportOutcome({ grantId: "g", outcome: "executed" })).resolves.toBeUndefined();
    expect(stub.calls).toHaveLength(0);
  });

  it("unavailableMessage is the fixed text", () => {
    expect(unavailableMessage("gmail.users.messages.batchDelete")).toBe(
      "Operation gmail.users.messages.batchDelete requires approval; the approval service is unavailable",
    );
  });
});

describe("StubProviderApi (test support for Cards 4, 6, 10)", () => {
  it("clones arguments and results across the boundary and records every call", async () => {
    const stub = createStubProviderApi();
    const args = { caller: { ...caller }, approvalId: "A".repeat(22) };
    await stub.getApproval(args);
    args.caller.principal = "mutated";
    expect((stub.callsOf("getApproval")[0] as { caller: Caller }).caller.principal).toBe(caller.principal);
    const fixed = { status: "pending" as const };
    stub.script("getApproval", { returns: fixed });
    const r = await stub.getApproval(args);
    expect(r).toEqual(fixed);
    expect(r).not.toBe(fixed);
  });

  it("a once script applies to the next call only", async () => {
    const stub = createStubProviderApi().script("hello", { throws: new Error("x"), once: true });
    await expect(stub.hello()).rejects.toThrow("x");
    await expect(stub.hello()).resolves.toMatchObject({ contract: 1 });
  });

  it("refuses channel url and a wrong idempotency key like Papers Please", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.require(input());
    const sent = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    await expect(stub.requestApproval({ ...sent, channel: "url" })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.requestApproval({ ...sent, idempotencyKey: "x" })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.requestApproval({ ...sent, action: "changed" })).rejects.toThrow("papers-please: invalid_request");
  });

  it("is idempotent while pending; notified is configurable; other sessions get not_found", async () => {
    const stub = createStubProviderApi({ notified: 0 });
    const g = gateOf(stub);
    const a = await g.require(input());
    const b = await g.require(input());
    expect(a.kind === "result" && b.kind === "result" && a.result).toEqual(b.kind === "result" && b.result);
    expect(stub.approvals.size).toBe(1);
    expect(a.kind === "result" && a.result.status === "pending" && a.result.notified).toBe(0);
    const other = gateOf(stub, { ...caller, sessionRef: "fedcba9876543210" });
    await expect(other.getApproval({ approvalId: stub.lastApprovalId()! })).resolves.toEqual({ status: "not_found" });
    stub.decline(stub.lastApprovalId()!);
    await expect(g.getApproval({ approvalId: stub.lastApprovalId()! })).resolves.toMatchObject({ status: "denied" });
  });
});

describe("fix list (secrev-c2)", () => {
  const approved = async (over: Partial<GateRequest> = {}) => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.require(input(over));
    stub.approve(stub.lastApprovalId()!);
    return { stub, g };
  };

  it("F1: a redeem answering mode reusable is not a grant", async () => {
    const stub = createStubProviderApi().script("redeemGrant", {
      returns: { ok: true, grantId: "g".repeat(22), mode: "reusable", expiresAt: "t", leaseSeconds: 15 },
    });
    await expect(gateOf(stub).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
  });

  it("T2: a grant does not redeem for another principal, capability or target", async () => {
    const { stub } = await approved();
    expect((await gateOf(stub, { ...caller, principal: "other@example.com" }).require(input())).kind).toBe("result");
    const { stub: s2, g: g2 } = await approved();
    expect((await g2.require(input({ capability: "gmail:other" }))).kind).toBe("result");
    expect((await g2.require(input({ target: { kind: "path", value: "/other" } }))).kind).toBe("result");
    expect((await g2.require(input({ target: { kind: "message", value: input().target.value } }))).kind).toBe("result");
    expect(s2.grants[0]!.consumed).toBe(false);
    expect(stub.grants[0]!.consumed).toBe(false);
  });

  it("T2/F3: a once-grant expires 5 minutes after approval", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const { g } = await approved();
    vi.setSystemTime(Date.now() + 5 * 60_000 + 1);
    expect((await g.require(input())).kind).toBe("result");
  });

  it("F3: the stub refuses tier 3 with unsupported_tier and reusable grants loudly", async () => {
    const stub = createStubProviderApi();
    await gateOf(stub).require(input());
    const sent = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    await expect(stub.requestApproval({ ...sent, tier: 3 })).rejects.toThrow("papers-please: unsupported_tier");
    await expect(stub.requestApproval({ ...sent, grant: { maxReuseSeconds: 60 } })).rejects.toThrow(/reusable/);
  });

  it("F2: upstreamStatus is sent only when an integer 100..599", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    for (const s of [0, 99, 600, 200.5, NaN, 404, 599, 100]) {
      await g.reportOutcome({ grantId: "g".repeat(22), outcome: "failed", upstreamStatus: s });
    }
    const sent = stub.callsOf("reportOutcome") as Array<{ upstreamStatus?: number }>;
    expect(sent.map((a) => a.upstreamStatus)).toEqual([undefined, undefined, undefined, undefined, undefined, 404, 599, 100]);
    expect(sent.slice(0, 5).every((a) => !("upstreamStatus" in a))).toBe(true);
  });

  it("F2: an id that cannot be one is not_found locally; any clean id of up to 128 units is asked about; waitMs only when finite and >= 0", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    for (const id of ["", "a".repeat(129), "pp\u0007id", 7 as unknown as string, null as unknown as string]) {
      await expect(g.getApproval({ approvalId: id })).resolves.toEqual({ status: "not_found" });
    }
    expect(stub.callsOf("getApproval")).toHaveLength(0);
    // CR finding 6: one id rule everywhere. The contract does not fix the
    // format, so a ULID or a prefixed id reaches the Worker instead of being
    // answered `not_found` for an approval that exists.
    stub.script("getApproval", { returns: { status: "pending" } });
    for (const id of ["01JBQ8Z5Q2K3M4N5P6R7S8T9VW", "appr_01JBQ8Z5Q2K3M4N5P6R7S8T9VW", "a".repeat(128)]) {
      await expect(g.getApproval({ approvalId: id })).resolves.toEqual({ status: "pending" });
    }
    expect(stub.callsOf("getApproval")).toHaveLength(3);
    stub.script("getApproval", undefined);
    const id = "A".repeat(22);
    for (const waitMs of [NaN, -1, Infinity]) await g.getApproval({ approvalId: id, waitMs });
    for (const a of stub.callsOf("getApproval")) expect("waitMs" in (a as object)).toBe(false);
  });

  it("F2: the stub refuses what the real Worker refuses in getApproval and reportOutcome", async () => {
    const stub = createStubProviderApi();
    await expect(stub.getApproval({ caller, approvalId: "abc" })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.getApproval({ caller, approvalId: "A".repeat(22), waitMs: -1 })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.reportOutcome({ caller, grantId: "g".repeat(22), outcome: "failed", upstreamStatus: 0 }))
      .rejects.toThrow("papers-please: invalid_request");
    await expect(stub.reportOutcome({ caller, grantId: "x", outcome: "executed" })).rejects.toThrow("papers-please: invalid_request");
  });

  it("F5: a throwing takeSlot or caller function is ApprovalUnavailable with fixed text", async () => {
    const stub = createStubProviderApi();
    const e1 = await gateOf(stub).require(input({ takeSlot: () => { throw new Error("slot-secret"); } })).catch((x: unknown) => x);
    expect(e1).toBeInstanceOf(ApprovalUnavailable);
    expect((e1 as Error).message).toBe("approval service unavailable");
    const e2 = await gateOf(stub, () => { throw new Error("caller-secret"); }).require(input()).catch((x: unknown) => x);
    expect(e2).toBeInstanceOf(ApprovalUnavailable);
    expect((e2 as Error).message).toBe("approval service unavailable");
    await expect(gateOf(stub, () => { throw new Error("x"); }).getApproval({ approvalId: "A".repeat(22) }))
      .rejects.toBeInstanceOf(ApprovalUnavailable);
  });

  it("F7: only the seven contract Display fields are sent, as a copy", async () => {
    const stub = createStubProviderApi();
    const d = { ...display, secretBody: "BODY" } as Display;
    await gateOf(stub).require(input({ display: d }));
    const sent = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(JSON.stringify(sent)).not.toContain("BODY");
    expect(sent.display).toEqual(display);
  });

  it("F7: an unclean or over-long client label is cleaned, not fatal", async () => {
    const stub = createStubProviderApi();
    await gateOf(stub, { ...caller, clientLabel: "evil‮label" + "x".repeat(100) }).require(input());
    const sent = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(sent.caller.clientLabel!.startsWith("evil label")).toBe(true);
    expect(sent.caller.clientLabel!.length).toBeLessThanOrEqual(64);
    const stub2 = createStubProviderApi();
    await gateOf(stub2, { ...caller, clientLabel: " ​ " }).require(input());
    expect("clientLabel" in (stub2.callsOf("requestApproval")[0] as ApprovalRequest).caller).toBe(false);
  });

  it("F8: a pending whose action differs from the one sent, or whose tier is below minTier, is unavailable", async () => {
    const pending = { status: "pending", approvalId: "A".repeat(22), action: "Other", expiresAt: "t", tier: 2, url: "https://a/r", notified: 1 };
    const s1 = createStubProviderApi().script("requestApproval", { returns: pending });
    await expect(gateOf(s1).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    const s2 = createStubProviderApi().script("requestApproval", { returns: { ...pending, action: input().action, tier: 1 } });
    await expect(gateOf(s2).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    const s3 = createStubProviderApi().script("requestApproval", { returns: { ...pending, action: input().action, tier: 3 } });
    await expect(gateOf(s3).require(input())).resolves.toMatchObject({ kind: "result" });
  });

  it("F9: hello, redeem and request share one 3 s deadline", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi()
      .script("hello", { delayMs: 1_500 })
      .script("redeemGrant", { delayMs: 1_500 })
      .script("requestApproval", { delayMs: 1_000 });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("hello").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
  });
});

describe("F9: nothing new starts after the deadline", () => {
  afterEach(() => vi.useRealTimers());
  it("a redeem answering after 3 s takes no slot and creates no approval", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    // Each RPC is within its own 3 s, but together they pass the shared deadline.
    const stub = createStubProviderApi().script("hello", { delayMs: 2_000 }).script("redeemGrant", { delayMs: 2_000 });
    const takeSlot = vi.fn(() => true);
    const p = gateOf(stub).require(input({ takeSlot })).catch((x: unknown) => x);
    while (stub.callsOf("hello").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(takeSlot).not.toHaveBeenCalled();
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
  });
});

describe("secrev-c4 F5: a grant redeemed after the deadline is released as failed", () => {
  afterEach(() => vi.useRealTimers());
  it("hello + redeem pass the shared deadline, the redeem consumes a grant: denied, reportOutcome failed for it", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    // A fresh binding (hello not cached); each RPC is within its own 3 s,
    // together they pass the gate's shared 3 s deadline.
    const stub = createStubProviderApi().script("hello", { delayMs: 2_000 }).script("redeemGrant", { delayMs: 2_000 });
    const grantId = "grantlatexxxxxxxxxxxxx";
    stub.grants.push({
      grantId,
      approvalId: "approvallatexxxxxxxxxx",
      consumed: false,
      capability: input().capability,
      targetKind: input().target.kind,
      targetValue: input().target.value,
      sessionRef: caller.sessionRef,
      principal: caller.principal,
      requestDigest: input().requestDigest,
      displayDigest: await displayDigestHex(display, input().action),
      expiresAt: Date.now() + 60_000,
    });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("hello").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(3_100);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1_000);
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(stub.grants[0]!.consumed).toBe(true);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    expect(stub.callsOf("reportOutcome")).toEqual([{ caller, grantId, outcome: "failed" }]);
  });

  it("a redeem answering not ok after 3 s sends no reportOutcome", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("redeemGrant", { delayMs: 3_500 });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("redeemGrant").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(4_000);
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
  });

  it("FX (PP-C1-1): one redeem slower than its own 3 s guard that then grants is released as failed, once", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const grantId = "grantslowxxxxxxxxxxxxx";
    const stub = createStubProviderApi().script("redeemGrant", {
      delayMs: 3_500,
      returns: { ok: true, grantId, mode: "once", expiresAt: "2026-11-23T00:00:00Z", leaseSeconds: 15 },
    });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("redeemGrant").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(3_100);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1_000);
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    expect(stub.callsOf("reportOutcome")).toEqual([{ caller, grantId, outcome: "failed" }]);
  });
});

describe("CR finding 3: requestApproval has its own guard, and a late one is cancelled", () => {
  afterEach(() => vi.useRealTimers());

  it("a requestApproval started before the shared deadline is waited for, not denied", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    // Cold isolate: hello 2 s + redeem 0.9 s pass the shared 3 s deadline
    // just after requestApproval went out. Denying here would leave the push
    // sent, the slot used and the approval unknown to the model.
    const stub = createStubProviderApi()
      .script("hello", { delayMs: 2_000 })
      .script("redeemGrant", { delayMs: 900 })
      .script("requestApproval", { delayMs: 400 });
    const p = gateOf(stub).require(input());
    while (stub.callsOf("hello").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(4_000);
    const out = await p;
    expect(out.kind).toBe("result");
    if (out.kind !== "result") return;
    expect(out.result.status).toBe("pending");
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
  });

  it("a requestApproval that answers after its own guard is cancelled, and the call still denies", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("requestApproval", { delayMs: 3_500 });
    // Settles once the stub has handled a cancelApproval. The stub's arrival
    // check recomputes the display digest with WebCrypto, outside the fake
    // clock, so the test waits on the cancel itself rather than counting
    // ticks; without a cancel it hits the test timeout and fails.
    let cancelDone!: () => void;
    const cancelSeen = new Promise<void>((r) => (cancelDone = r));
    const cancel = stub.cancelApproval.bind(stub);
    stub.cancelApproval = (a) => {
      const out = cancel(a);
      void out.then(() => cancelDone(), () => cancelDone());
      return out;
    };
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("requestApproval").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(3_100);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(1_000);
    await cancelSeen;
    const approvalId = stub.lastApprovalId()!;
    expect(approvalId).toBeDefined();
    expect(stub.callsOf("cancelApproval")).toEqual([{ caller, approvalId }]);
    expect(stub.approvals.get(approvalId)!.state).toBe("cancelled");
  }, 10_000);

  it("a requestApproval that never answers denies and cancels nothing (no id to cancel)", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("requestApproval", { hang: true });
    const p = gateOf(stub).require(input()).catch((x: unknown) => x);
    while (stub.callsOf("requestApproval").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(10_000);
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
  });
});

describe("CR finding 7: a principal without a sessionRef has its own reason", () => {
  it("denies with no-session-ref, not no-principal, and makes no RPC", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub, { principal: "user@example.com", sessionRef: null });
    const e = await g.require(input()).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect((e as ApprovalUnavailable).reason).toBe("no-session-ref");
    expect(stub.calls).toEqual([]);
    await expect(g.getApproval({ approvalId: "a".repeat(22) })).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toEqual([]);
  });

  it("a malformed sessionRef is no-session-ref too; no principal stays no-principal", async () => {
    const stub = createStubProviderApi();
    const bad = await gateOf(stub, { ...caller, sessionRef: "nothex" }).require(input()).catch((x: unknown) => x);
    expect((bad as ApprovalUnavailable).reason).toBe("no-session-ref");
    const none = await gateOf(stub, null).require(input()).catch((x: unknown) => x);
    expect((none as ApprovalUnavailable).reason).toBe("no-principal");
  });
});

describe("secrev-cr F1/F3: never cancel an approval the session already surfaced", () => {
  afterEach(() => vi.useRealTimers());

  async function drainUntil(cond: () => boolean): Promise<void> {
    for (let i = 0; i < 500 && !cond(); i++) await new Promise((r) => setImmediate(r));
  }

  it("F1 (reviewer's reproduction): an identical re-send while pending, answered after 3 s, leaves the known approval alive", async () => {
    const stub = createStubProviderApi();
    const known = new Set<string>();
    const g = approvalGate(stub, { caller, isKnownApproval: (id) => known.has(id) })!;
    const first = await g.require(input());
    expect(first.kind === "result" && first.result.status).toBe("pending");
    const approvalId = first.kind === "result" && first.result.status === "pending" ? first.result.approvalId : "";
    known.add(approvalId); // the handler's onApprovalCreated
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    stub.script("requestApproval", { delayMs: 3_500, once: true });
    const p = g.require(input()).catch((x: unknown) => x);
    while (stub.callsOf("requestApproval").length < 2) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(3_100);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    await vi.advanceTimersByTimeAsync(1_000);
    // Wait for the late answer (same id: Papers Please is idempotent while pending).
    await drainUntil(() => false);
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
    expect(stub.approvals.get(approvalId)!.state).toBe("pending");
  });

  it("F1: a predicate that throws counts as known (the approval is not cancelled)", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("requestApproval", { delayMs: 3_500 });
    const g = approvalGate(stub, { caller, isKnownApproval: () => { throw new Error("memory gone"); } })!;
    const p = g.require(input()).catch((x: unknown) => x);
    while (stub.callsOf("requestApproval").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(4_100);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    await drainUntil(() => stub.approvals.size > 0);
    await drainUntil(() => false);
    expect(stub.approvals.size).toBe(1);
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
  });

  const mismatched = (over: Record<string, unknown>) => ({
    status: "pending",
    approvalId: "mismatchxxxxxxxxxxxxxx",
    action: input().action,
    expiresAt: "2026-11-23T00:10:00Z",
    tier: 2,
    url: "https://approve.example.test/r/x",
    notified: 1,
    ...over,
  });

  it.each([
    ["an action other than the one sent", { action: "Something else entirely" }],
    ["a tier below minTier", { tier: 1 }],
  ])("F3: an in-time pending with %s is denied and cancelled", async (_l, over) => {
    const stub = createStubProviderApi().script("requestApproval", { returns: mismatched(over) });
    const e = await gateOf(stub).require(input()).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    await drainUntil(() => stub.callsOf("cancelApproval").length > 0);
    expect(stub.callsOf("cancelApproval")).toEqual([{ caller, approvalId: "mismatchxxxxxxxxxxxxxx" }]);
  });

  it("F3 + F1: a mismatched pending the session already knows is denied but not cancelled", async () => {
    const stub = createStubProviderApi().script("requestApproval", { returns: mismatched({ tier: 1 }) });
    const g = approvalGate(stub, { caller, isKnownApproval: (id) => id === "mismatchxxxxxxxxxxxxxx" })!;
    await expect(g.require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    await drainUntil(() => false);
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
  });
});
