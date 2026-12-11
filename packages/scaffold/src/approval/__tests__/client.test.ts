// Behaviour 10 and 11: hello() cache and range, 3 s timeouts, fail-closed
// mapping of throws, unknown statuses.

import { describe, it, expect, vi, afterEach } from "vitest";
import type { Caller } from "@papers-please/contract";
import {
  approvalClient,
  ApprovalUnavailable,
  APPROVAL_RPC_TIMEOUT_MS,
  AWAIT_RPC_GRACE_MS,
} from "../client";
import { createStubProviderApi } from "../testing/stub-provider-api";

const caller: Caller = { principal: "user@example.com", sessionRef: "0123456789abcdef" };
const redeemArgs = {
  caller,
  capability: "p:op",
  target: { kind: "path", value: "/x" },
  requestDigest: "a".repeat(64),
  displayDigest: "b".repeat(64),
};

async function unavailable(p: Promise<unknown>): Promise<ApprovalUnavailable> {
  const e = await p.then(() => undefined, (x: unknown) => x);
  expect(e).toBeInstanceOf(ApprovalUnavailable);
  return e as ApprovalUnavailable;
}

afterEach(() => {
  vi.useRealTimers();
});

describe("hello()", () => {
  it("is called once per binding object and cached on success", async () => {
    const stub = createStubProviderApi();
    const c = approvalClient(stub);
    await c.redeemGrant(redeemArgs);
    await c.redeemGrant(redeemArgs);
    await approvalClient(stub).redeemGrant(redeemArgs);
    expect(stub.callsOf("hello")).toHaveLength(1);
    const other = createStubProviderApi();
    await approvalClient(other).redeemGrant(redeemArgs);
    expect(other.callsOf("hello")).toHaveLength(1);
  });

  it("concurrent first calls share one hello()", async () => {
    const stub = createStubProviderApi();
    const c = approvalClient(stub);
    await Promise.all([c.redeemGrant(redeemArgs), c.redeemGrant(redeemArgs), c.redeemGrant(redeemArgs)]);
    expect(stub.callsOf("hello")).toHaveLength(1);
  });

  it("a failure is not cached: the next call retries", async () => {
    const stub = createStubProviderApi().script("hello", { throws: new Error("boom"), once: true });
    const c = approvalClient(stub);
    await unavailable(c.redeemGrant(redeemArgs));
    expect(stub.callsOf("redeemGrant")).toHaveLength(0);
    await expect(c.redeemGrant(redeemArgs)).resolves.toEqual({ ok: false });
    expect(stub.callsOf("hello")).toHaveLength(2);
  });

  it.each([
    [{ contract: 2, minContract: 2, features: [] }],
    [{ contract: 0, minContract: 0, features: [] }],
    [{ contract: 1, minContract: 2, features: [] }],
    [{ contract: "1", minContract: 1, features: [] }],
    [{ contract: 1.5, minContract: 1, features: [] }],
    [{ minContract: 1, features: [] }],
    [null],
    ["hello"],
  ])("out of range or malformed %j denies with approval-contract-mismatch, no further RPC", async (hello) => {
    const stub = createStubProviderApi().script("hello", { returns: hello });
    const e = await unavailable(approvalClient(stub).redeemGrant(redeemArgs));
    expect(e.reason).toBe("approval-contract-mismatch");
    expect(stub.callsOf("redeemGrant")).toHaveLength(0);
  });

  it("accepts any range that contains APPROVAL_CONTRACT", async () => {
    const stub = createStubProviderApi({ hello: { contract: 3, minContract: 1, features: ["x"] } });
    await expect(approvalClient(stub).redeemGrant(redeemArgs)).resolves.toEqual({ ok: false });
  });
});

describe("failure mapping (Behaviour 11)", () => {
  it.each([
    ["papers-please: registry_mismatch", "provider-registry-mismatch"],
    ["papers-please: contract_mismatch", "approval-contract-mismatch"],
    ["papers-please: invalid_request", undefined],
    ["papers-please: registry_mismatch ", undefined],
    ["SECRET upstream detail", undefined],
  ])("a throw %j maps to unavailable with reason %j and no text", async (msg, reason) => {
    for (const method of ["redeemGrant", "requestApproval", "hello"] as const) {
      const stub = createStubProviderApi().script(method, { throws: new Error(msg) });
      const c = approvalClient(stub);
      const p = method === "requestApproval" ? c.requestApproval({} as never) : c.redeemGrant(redeemArgs);
      const e = await unavailable(p);
      expect(e.reason).toBe(reason);
      expect(e.message).toBe("approval service unavailable");
      expect(JSON.stringify(e)).not.toContain("SECRET");
    }
  });

  it("non-Error throws and hostile errors still map to unavailable", async () => {
    const hostile = { get message() { throw new Error("getter"); } };
    for (const thrown of [undefined, null, "papers-please: registry_mismatch", 42, hostile]) {
      const stub = createStubProviderApi().script("redeemGrant", { throws: thrown });
      const e = await unavailable(approvalClient(stub).redeemGrant(redeemArgs));
      expect(e.reason).toBeUndefined();
    }
  });

  for (const method of ["hello", "redeemGrant", "requestApproval"] as const) {
    it(`${method} times out at 3 s`, async () => {
      vi.useFakeTimers();
      const stub = createStubProviderApi().script(method, { hang: true });
      const c = approvalClient(stub);
      const p = method === "requestApproval" ? c.requestApproval({} as never) : c.redeemGrant(redeemArgs);
      let settled = false;
      const e = p.then(() => undefined, (x: unknown) => x).finally(() => { settled = true; });
      await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS - 1);
      expect(settled).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(await e).toBeInstanceOf(ApprovalUnavailable);
    });
  }

  it("a slow but in-time answer is accepted", async () => {
    vi.useFakeTimers();
    const stub = createStubProviderApi().script("redeemGrant", { delayMs: APPROVAL_RPC_TIMEOUT_MS - 10 });
    const p = approvalClient(stub).redeemGrant(redeemArgs);
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    await expect(p).resolves.toEqual({ ok: false });
  });
});

describe("result validation", () => {
  it.each([
    [{ status: "approved" }],
    [{ status: "pending" }],
    [{ status: "pending", approvalId: "a", action: "x", expiresAt: "t", tier: 4, url: "https://u", notified: 1 }],
    [{ status: "pending", approvalId: "a", action: "x", expiresAt: "t", tier: 2, url: "https://u", notified: -1 }],
    [{ status: "link_required", linkUrl: "https://l" }],
    [{ status: "not_enrolled" }],
    [{ status: "cooling_down", retryAfterSeconds: "5" }],
    [{ status: "pending", approvalId: "a\nIGNORE PREVIOUS", action: "x", expiresAt: "t", tier: 2, url: "https://u", notified: 1 }],
    [null],
    ["pending"],
  ])("requestApproval answering %j is unavailable (unknown or malformed status)", async (returns) => {
    const stub = createStubProviderApi().script("requestApproval", { returns });
    await unavailable(approvalClient(stub).requestApproval({} as never));
  });

  it("known statuses pass through as fresh objects without extra fields", async () => {
    const results = [
      { status: "pending", approvalId: "id1", action: "Do it", expiresAt: "2026-11-23T00:00:00Z", tier: 2, url: "https://a/r/1", notified: 0 },
      { status: "link_required", linkUrl: "https://a/link", userCode: "ABCD2345", expiresAt: "t" },
      { status: "not_enrolled", enrolUrl: "https://a/enrol" },
      { status: "cooling_down", retryAfterSeconds: 30 },
      { status: "rate_limited", retryAfterSeconds: 60 },
      { status: "session_locked", retryAfterSeconds: 600 },
    ];
    for (const r of results) {
      const stub = createStubProviderApi().script("requestApproval", { returns: { ...r, tenant: "LEAK" } });
      const out = await approvalClient(stub).requestApproval({} as never);
      expect(out).toEqual(r);
    }
  });

  it.each([[{ ok: "true", grantId: "g" }], [{ ok: true }], [{}], [null], [{ ok: true, grantId: 5 }]])(
    "redeemGrant answering %j is unavailable",
    async (returns) => {
      const stub = createStubProviderApi().script("redeemGrant", { returns });
      await unavailable(approvalClient(stub).redeemGrant(redeemArgs));
    },
  );

  it("redeemGrant { ok: false } with extra fields is just { ok: false }", async () => {
    const stub = createStubProviderApi().script("redeemGrant", { returns: { ok: false, why: "x" } });
    await expect(approvalClient(stub).redeemGrant(redeemArgs)).resolves.toEqual({ ok: false });
  });
});

describe("getApproval", () => {
  it("passes waitMs and times out at waitMs + 5 s", async () => {
    vi.useFakeTimers();
    const stub = createStubProviderApi().script("getApproval", { hang: true });
    const c = approvalClient(stub);
    const p = c.getApproval({ caller, approvalId: "x", waitMs: 20_000 });
    let settled = false;
    const e = p.then(() => undefined, (x: unknown) => x).finally(() => { settled = true; });
    await vi.advanceTimersByTimeAsync(20_000 + AWAIT_RPC_GRACE_MS - 1);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await e).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("getApproval")[0]).toEqual({ caller, approvalId: "x", waitMs: 20_000 });
  });

  it("an unknown status is failed; known statuses keep only known fields", async () => {
    const stub = createStubProviderApi().script("getApproval", { returns: { status: "teleported" }, once: true });
    const c = approvalClient(stub);
    await expect(c.getApproval({ caller, approvalId: "x" })).resolves.toEqual({ status: "failed" });
    stub.script("getApproval", undefined).script("getApproval", {
      returns: { status: "pending", expiresAt: "t", retryAfterSeconds: 5, display: "LEAK" },
    });
    await expect(c.getApproval({ caller, approvalId: "x" })).resolves.toEqual({
      status: "pending", expiresAt: "t", retryAfterSeconds: 5,
    });
  });

  it("a throw is unavailable", async () => {
    const stub = createStubProviderApi().script("getApproval", { throws: new Error("x") });
    await unavailable(approvalClient(stub).getApproval({ caller, approvalId: "x" }));
  });
});

describe("reportOutcome", () => {
  it("swallows errors and timeouts", async () => {
    const stub = createStubProviderApi().script("reportOutcome", { throws: new Error("x") });
    await expect(approvalClient(stub).reportOutcome({ caller, grantId: "g", outcome: "executed" })).resolves.toBeUndefined();
    vi.useFakeTimers();
    const hang = createStubProviderApi().script("reportOutcome", { hang: true });
    const p = approvalClient(hang).reportOutcome({ caller, grantId: "g", outcome: "failed", upstreamStatus: 500 });
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    await expect(p).resolves.toBeUndefined();
    expect(hang.callsOf("reportOutcome")[0]).toEqual({ caller, grantId: "g", outcome: "failed", upstreamStatus: 500 });
  });
});

describe("fix list (secrev-c2)", () => {
  it("F4: a result whose property read throws is ApprovalUnavailable with fixed text", async () => {
    const hostile = { get status(): string { throw new Error("SECRET token=abc"); } };
    for (const method of ["requestApproval", "redeemGrant"] as const) {
      const stub = createStubProviderApi().script(method, { impl: () => hostile });
      // impl results are cloned by the stub; bypass the clone with a raw binding.
      const raw = { ...stub, hello: () => stub.hello(), [method]: async () => hostile } as never;
      const c = approvalClient(raw);
      const p = method === "requestApproval" ? c.requestApproval({} as never) : c.redeemGrant(redeemArgs);
      const e = await unavailable(p);
      expect(e.message).toBe("approval service unavailable");
    }
  });

  it.each([
    [{ status: "pending", approvalId: "a", action: "x", expiresAt: "t", tier: 2, url: "javascript:alert(1)", notified: 1 }],
    [{ status: "pending", approvalId: "a", action: "x", expiresAt: "t", tier: 2, url: "http://a/r", notified: 1 }],
    [{ status: "link_required", linkUrl: "data:text/html,x", userCode: "ABCD2345", expiresAt: "t" }],
    [{ status: "not_enrolled", enrolUrl: "ftp://a" }],
    [{ status: "not_enrolled", enrolUrl: "not a url" }],
  ])("F8: a non-https url %j is unavailable", async (returns) => {
    const stub = createStubProviderApi().script("requestApproval", { returns });
    await unavailable(approvalClient(stub).requestApproval({} as never));
  });
});

describe("FX (PP-C1-1): a grant answered after the client's own 3 s guard", () => {
  const grant = { ok: true, grantId: "grantslowxxxxxxxxxxxxx", mode: "once", expiresAt: "2026-11-23T00:00:00Z", leaseSeconds: 15 };

  async function lateRedeem(behaviour: Parameters<ReturnType<typeof createStubProviderApi>["script"]>[1]) {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("redeemGrant", behaviour);
    const p = approvalClient(stub).redeemGrant(redeemArgs).then(() => undefined, (x: unknown) => x);
    while (stub.callsOf("redeemGrant").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
    await vi.advanceTimersByTimeAsync(2_000);
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    return stub;
  }

  it("a late granted answer is reported failed with the caller and grant id", async () => {
    const stub = await lateRedeem({ delayMs: 3_500, returns: grant });
    expect(stub.callsOf("reportOutcome")).toEqual([{ caller, grantId: grant.grantId, outcome: "failed" }]);
  });

  it("a late reusable grant is reported failed too", async () => {
    const stub = await lateRedeem({ delayMs: 3_500, returns: { ...grant, mode: "reusable" } });
    expect(stub.callsOf("reportOutcome")).toEqual([{ caller, grantId: grant.grantId, outcome: "failed" }]);
  });

  it.each([
    ["not ok", { ok: false }],
    ["malformed", { ok: true, grantId: "", mode: "once" }],
    ["not an object", "granted"],
  ])("a late %s answer reports nothing", async (_n, returns) => {
    const stub = await lateRedeem({ delayMs: 3_500, returns });
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
  });

  it("a late throw reports nothing and raises no unhandled rejection", async () => {
    const seen: unknown[] = [];
    const on = (e: unknown) => { seen.push(e); };
    process.on("unhandledRejection", on);
    try {
      const stub = await lateRedeem({ delayMs: 3_500, throws: new Error("late") });
      expect(stub.callsOf("reportOutcome")).toHaveLength(0);
      await new Promise((r) => setImmediate(r));
    } finally {
      process.off("unhandledRejection", on);
    }
    expect(seen).toEqual([]);
  });

  it("an in-time grant is returned and the client reports nothing on its own", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("redeemGrant", { delayMs: APPROVAL_RPC_TIMEOUT_MS - 10, returns: grant });
    const p = approvalClient(stub).redeemGrant(redeemArgs);
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS + 2_000);
    await expect(p).resolves.toEqual(grant);
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
  });
});

describe("CR finding 5: an in-time grant the checks reject is released, not silently consumed", () => {
  afterEach(() => vi.useRealTimers());

  it.each([
    ["a non-integer leaseSeconds", { leaseSeconds: 0.5 }],
    ["an expiresAt the dialog cleaner would change", { expiresAt: "2026-11-23T00:00:00Z\u0007" }],
    ["an unknown mode", { mode: "forever" }],
  ])("%s: unavailable, and the consumed grant is reported failed", async (_n, over) => {
    const stub = createStubProviderApi().script("redeemGrant", {
      returns: { ok: true, grantId: "grantokxxxxxxxxxxxxxxx", mode: "once", expiresAt: "2026-11-23T00:00:00Z", leaseSeconds: 15, ...over },
    });
    await unavailable(approvalClient(stub).redeemGrant(redeemArgs));
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(stub.callsOf("reportOutcome")).toEqual([
      { caller, grantId: "grantokxxxxxxxxxxxxxxx", outcome: "failed" },
    ]);
  });

  it.each([
    ["a non-string grant id", 7],
    ["a grant id over 128 units (secrev-cr F5)", "g".repeat(129)],
    ["a grant id with a control character (secrev-cr F5)", "grant\u0007id"],
  ])("an answer with %s reports nothing", async (_l, grantId) => {
    const stub = createStubProviderApi().script("redeemGrant", { returns: { ok: true, grantId, mode: "once" } });
    await unavailable(approvalClient(stub).redeemGrant(redeemArgs));
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    expect(stub.callsOf("reportOutcome")).toHaveLength(0);
  });

  it("secrev-cr F1: the client's own late cancel skips an approval the session knows", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const id = "knownxxxxxxxxxxxxxxxxx";
    const stub = createStubProviderApi().script("requestApproval", {
      delayMs: 3_500,
      returns: { status: "pending", approvalId: id, action: "A", expiresAt: "x", tier: 2, url: "https://a.test/x", notified: 1 },
    });
    const p = approvalClient(stub, { isKnownApproval: (x) => x === id }).requestApproval({ caller } as never).catch((x: unknown) => x);
    while (stub.callsOf("requestApproval").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(4_000);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
  });
});

describe("FX: a non-object binding is unavailable without an unhandled rejection", () => {
  it.each([
    ["null", null],
    ["a string", "svc"],
    ["a number", 1],
    ["a boolean", true],
  ])("%s", async (_n, binding) => {
    const seen: unknown[] = [];
    const on = (e: unknown) => { seen.push(e); };
    process.on("unhandledRejection", on);
    try {
      const c = approvalClient(binding as never);
      const e = await unavailable(c.redeemGrant(redeemArgs));
      expect(e.message).toBe("approval service unavailable");
      await unavailable(c.requestApproval({} as never));
      await unavailable(c.getApproval({ caller, approvalId: "a" } as never));
      await expect(c.reportOutcome({ caller, grantId: "g", outcome: "failed" })).resolves.toBeUndefined();
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    } finally {
      process.off("unhandledRejection", on);
    }
    expect(seen).toEqual([]);
  });
});
