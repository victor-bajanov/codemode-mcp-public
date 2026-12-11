// Card B (browser provider plan §4): the gate's secret-release request,
// `checkGrant` and `releaseGrants`. Fail closed throughout: a release is only
// requested from a Papers Please that announces the "release" feature, at
// tier 2 or above, with a well-formed ref; `checkGrant` never answers
// `valid: true` from anything but a well-formed `{ valid: true, leaseSeconds }`.

import { describe, it, expect, expectTypeOf, vi, afterEach } from "vitest";
import {
  APPROVAL_CONTRACT,
  RELEASE_FEATURE,
  type ApprovalRequest,
  type Caller,
  type Display,
} from "@papers-please/contract";
import { approvalGate, MAX_RELEASE_GRANT_IDS, type CallerClaim, type GateRequest } from "../gate";
import { ApprovalUnavailable, APPROVAL_RPC_TIMEOUT_MS } from "../client";
import { createStubProviderApi, type StubProviderApi } from "../testing/stub-provider-api";
import type {
  ApiProvider,
  ApprovalGate,
  ReleaseCapableGate,
  TransportContext,
  TransportMeta,
  UpstreamTransport,
} from "../../index";

const caller: Caller = { principal: "user@example.com", sessionRef: "0123456789abcdef", clientLabel: "claude-ai" };
const display: Display = { headline: "Release sign-in for app.example.com", facts: { host: "app.example.com" } };
const REL = { ref: "op:vault-1:item-1", version: "3" };
/** Well-formed Papers Please ids (22 base64url characters). */
const ID_A = "AAAAAAAAAAAAAAAAAAAAAA";
const ID_B = "BBBBBBBBBBBBBBBBBBBBBB";

const input = (over: Partial<GateRequest> = {}): GateRequest => ({
  capability: "browser:credentials.release",
  category: "capability_escalation",
  approval: { tier: 2, minTier: 2 },
  target: { kind: "host", value: "app.example.com" },
  display,
  action: "Sign in to app.example.com in the browser with a stored credential (read-only)",
  requestDigest: "b".repeat(64),
  takeSlot: () => true,
  release: { ...REL },
  ...over,
});

const releaseHello = { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: [RELEASE_FEATURE] };
const releaseStub = (): StubProviderApi => createStubProviderApi({ hello: releaseHello });

function gateOf(stub: StubProviderApi, c: CallerClaim | null | (() => CallerClaim | null) = caller) {
  const g = approvalGate(stub, { caller: c });
  if (!g) throw new Error("expected a gate");
  return g;
}

async function reasonOf(p: Promise<unknown>): Promise<unknown> {
  const e = await p.then(() => "resolved", (x: unknown) => x);
  expect(e).toBeInstanceOf(ApprovalUnavailable);
  return (e as ApprovalUnavailable).reason;
}

afterEach(() => vi.useRealTimers());

describe("gate.require with release", () => {
  it("sends ApprovalRequest.release equal to the input (a copy)", async () => {
    const stub = releaseStub();
    const rel = { ...REL };
    const out = await gateOf(stub).require(input({ release: rel }));
    expect(out.kind).toBe("result");
    expect(stub.calls.map((c) => c.method)).toEqual(["hello", "redeemGrant", "requestApproval"]);
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(req.release).toEqual(REL);
    expect(req.tier).toBe(2);
    expect(req.minTier).toBe(2);
    // The stub records the release on the approval it created.
    expect(stub.approvals.get(stub.lastApprovalId()!)!.request.release).toEqual(REL);
  });

  it("sends a release without version as { ref } only", async () => {
    const stub = releaseStub();
    await gateOf(stub).require(input({ release: { ref: REL.ref } }));
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(req.release).toEqual({ ref: REL.ref });
    expect(Object.keys(req.release!)).toEqual(["ref"]);
  });

  it("a release with any key besides ref and version is refused, with no RPC", async () => {
    const stub = releaseStub();
    const rel = { ...REL, label: "Bank login", value: "hunter2hunter2" } as unknown as NonNullable<GateRequest["release"]>;
    // An extra key is malformed: refused before any RPC.
    expect(await reasonOf(gateOf(stub).require(input({ release: rel })))).toBeUndefined();
    expect(stub.calls).toEqual([]);
  });

  it("a request without release sends no release key, even to a release-capable Papers Please", async () => {
    const stub = releaseStub();
    const { release: _r, ...noRelease } = input();
    await gateOf(stub).require(noRelease);
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect("release" in req).toBe(false);
  });

  it.each([
    ["no features", { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: [] }],
    ["features missing", { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT }],
    ["features not an array", { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: "release" }],
    ["a near miss", { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: ["release ", "Release"] }],
    ["an object", { contract: APPROVAL_CONTRACT, minContract: APPROVAL_CONTRACT, features: { release: true } }],
  ])("refused release-unsupported when hello().features lacks release (%s): no redeem, no requestApproval", async (_n, hello) => {
    const stub = createStubProviderApi({ hello: hello as never });
    expect(await reasonOf(gateOf(stub).require(input()))).toBe("release-unsupported");
    expect(stub.calls.map((c) => c.method)).toEqual(["hello"]);
  });

  it("features is read from the cached hello: still refused on a second call, with no second hello", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    expect(await reasonOf(g.require(input()))).toBe("release-unsupported");
    expect(await reasonOf(g.require(input()))).toBe("release-unsupported");
    expect(stub.calls.map((c) => c.method)).toEqual(["hello"]);
    // A non-release request still works with the same binding.
    const { release: _r, ...noRelease } = input();
    expect((await g.require(noRelease)).kind).toBe("result");
  });

  it.each([
    ["tier 1", { tier: 1 as const, minTier: 1 as const }],
    ["minTier 1 at tier 2", { tier: 2 as const, minTier: 1 as const }],
    ["tier 1 default minTier", { tier: 1 as const }],
  ])("%s with release is approval-config-invalid, no RPC", async (_n, approval) => {
    const stub = releaseStub();
    expect(await reasonOf(gateOf(stub).require(input({ approval })))).toBe("approval-config-invalid");
    expect(stub.calls).toEqual([]);
  });

  it("the default approval (tier 2, minTier 2) is accepted with release", async () => {
    const stub = releaseStub();
    const { approval: _a, ...rest } = input();
    expect((await gateOf(stub).require(rest)).kind).toBe("result");
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect([req.tier, req.minTier]).toEqual([2, 2]);
  });

  it.each([
    ["empty ref", { ref: "" }],
    ["dots-only ref", { ref: ".." }],
    ["ref with a space", { ref: "a b" }],
    ["ref with a slash", { ref: "a/b" }],
    ["ref too long", { ref: "a".repeat(129) }],
    ["ref not a string", { ref: 42 }],
    ["ref missing", { version: "1" }],
    ["empty version", { ref: "r", version: "" }],
    ["version with a colon", { ref: "r", version: "1:2" }],
    ["version too long", { ref: "r", version: "1".repeat(65) }],
    ["version not a string", { ref: "r", version: 3 }],
    ["version null", { ref: "r", version: null }],
    ["release null", null],
    ["release an array", ["r"]],
    ["release a string", "r"],
  ])("a malformed release (%s) is unavailable, with no RPC", async (_n, release) => {
    const stub = releaseStub();
    const e = await gateOf(stub).require(input({ release: release as never })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toEqual([]);
  });

  it("a release object whose getters throw is unavailable, with no RPC", async () => {
    const stub = releaseStub();
    const hostile = { get ref(): string { throw new Error("secret-ish text"); } };
    const e = await gateOf(stub).require(input({ release: hostile as never })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect((e as Error).message).toBe("approval service unavailable");
    expect(stub.calls).toEqual([]);
  });

  it("the ref is read once: a getter that changes its answer cannot send something other than what was checked", async () => {
    const stub = releaseStub();
    let n = 0;
    const flip = { get ref(): string { return n++ === 0 ? "good-ref" : "bad ref/../x"; } };
    await gateOf(stub).require(input({ release: flip as never }));
    const req = stub.callsOf("requestApproval")[0] as ApprovalRequest;
    expect(req.release).toEqual({ ref: "good-ref" });
  });

  it("after approval the once-grant redeems (granted), bound to the request digest", async () => {
    const stub = releaseStub();
    const g = gateOf(stub);
    await g.require(input());
    stub.approve(stub.lastApprovalId()!);
    expect(stub.grants[0]!.release).toEqual(REL);
    expect((await g.require(input({ requestDigest: "c".repeat(64) }))).kind).toBe("result");
    const out = await g.require(input());
    expect(out.kind).toBe("granted");
  });

  it("a pending answer below tier 2 is refused for a release (and cancelled)", async () => {
    const stub = releaseStub().script("requestApproval", {
      impl: (raw) => {
        const r = raw as ApprovalRequest;
        return { status: "pending", approvalId: "a".repeat(22), action: r.action, expiresAt: "2026-12-08T00:00:00Z", tier: 1, url: "https://approve.example.test/r/x", notified: 1 };
      },
    });
    await expect(gateOf(stub).require(input())).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("cancelApproval")).toHaveLength(1);
  });
});

describe("the stub models Papers Please's release arrival check", () => {
  it("refuses release when its hello does not announce the feature", async () => {
    const stub = createStubProviderApi();
    // Re-send what a release-capable stub accepted to one without the feature.
    const ok = releaseStub();
    await gateOf(ok).require(input());
    const sent = ok.callsOf("requestApproval")[0] as ApprovalRequest;
    await expect(stub.requestApproval(sent)).rejects.toThrow("papers-please: invalid_request");
  });

  it("refuses a malformed release and one below tier 2", async () => {
    const ok = releaseStub();
    await gateOf(ok).require(input());
    const sent = ok.callsOf("requestApproval")[0] as ApprovalRequest;
    const stub = releaseStub();
    await expect(stub.requestApproval({ ...sent, release: { ref: "a b" } })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.requestApproval({ ...sent, release: { ref: "r", version: "" } })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.requestApproval({ ...sent, release: { ref: "r", extra: 1 } as never })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.requestApproval({ ...sent, tier: 1, minTier: 1 })).rejects.toThrow("papers-please: release_tier_floor");
  });

  it("checkGrant is valid for a redeemed, unexpired, unrevoked grant of the same caller; releaseGrants revokes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const stub = releaseStub();
    const g = gateOf(stub);
    await g.require(input());
    stub.approve(stub.lastApprovalId()!);
    const unredeemed = stub.grants[0]!.grantId;
    expect(await stub.checkGrant({ caller, grantId: unredeemed })).toEqual({ valid: false, leaseSeconds: 15 });
    const out = await g.require(input());
    if (out.kind !== "granted") throw new Error("expected granted");
    expect(await g.checkGrant(out.grantId)).toEqual({ valid: true, leaseSeconds: 15 });
    expect(await stub.checkGrant({ caller: { ...caller, sessionRef: "fedcba9876543210" }, grantId: out.grantId }))
      .toEqual({ valid: false, leaseSeconds: 15 });
    expect(await stub.checkGrant({ caller: { ...caller, principal: "other@example.com" }, grantId: out.grantId }))
      .toEqual({ valid: false, leaseSeconds: 15 });
    await g.releaseGrants();
    expect(await g.checkGrant(out.grantId)).toEqual({ valid: false, leaseSeconds: 0 });
  });

  it("checkGrant turns invalid when the grant expires; releaseGrants with ids revokes only those", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const stub = releaseStub();
    const g = gateOf(stub);
    const grantIds: string[] = [];
    for (const d of ["d", "e"]) {
      await g.require(input({ requestDigest: d.repeat(64) }));
      stub.approve(stub.lastApprovalId()!);
      const out = await g.require(input({ requestDigest: d.repeat(64) }));
      if (out.kind !== "granted") throw new Error("expected granted");
      grantIds.push(out.grantId);
    }
    await g.releaseGrants([grantIds[0]!]);
    expect((await g.checkGrant(grantIds[0]!)).valid).toBe(false);
    expect((await g.checkGrant(grantIds[1]!)).valid).toBe(true);
    vi.setSystemTime(Date.now() + 5 * 60_000 + 1);
    expect((await g.checkGrant(grantIds[1]!)).valid).toBe(false);
  });
});

describe("gate.checkGrant", () => {
  it("calls the binding with { caller, grantId } exactly and returns { valid, leaseSeconds }", async () => {
    const stub = createStubProviderApi().script("checkGrant", { returns: { valid: true, leaseSeconds: 15, extra: "x" } });
    const out = await gateOf(stub).checkGrant("grant-id-1");
    expect(out).toEqual({ valid: true, leaseSeconds: 15 });
    expect(stub.callsOf("checkGrant")).toEqual([{ caller, grantId: "grant-id-1" }]);
  });

  it("passes valid: false through", async () => {
    const stub = createStubProviderApi().script("checkGrant", { returns: { valid: false, leaseSeconds: 0 } });
    expect(await gateOf(stub).checkGrant("grant-id-1")).toEqual({ valid: false, leaseSeconds: 0 });
  });

  it("valid: false with a malformed leaseSeconds is still valid: false (never an error that delays the purge)", async () => {
    const stub = createStubProviderApi().script("checkGrant", { returns: { valid: false, leaseSeconds: "x" } });
    expect(await gateOf(stub).checkGrant("grant-id-1")).toEqual({ valid: false, leaseSeconds: 0 });
  });

  it("reads the caller per call", async () => {
    const stub = createStubProviderApi().script("checkGrant", { returns: { valid: true, leaseSeconds: 15 } });
    let label = "first";
    const g = gateOf(stub, () => ({ ...caller, clientLabel: label }));
    await g.checkGrant("grant-id-1");
    label = "second";
    await g.checkGrant("grant-id-1");
    expect(stub.callsOf("checkGrant").map((a) => (a as { caller: Caller }).caller.clientLabel)).toEqual(["first", "second"]);
  });

  it("throwing binding → ApprovalUnavailable with the fixed message (the thrown text never surfaces)", async () => {
    const stub = createStubProviderApi().script("checkGrant", { throws: new Error("vault said: hunter2hunter2") });
    const e = await gateOf(stub).checkGrant("grant-id-1").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect((e as Error).message).toBe("approval service unavailable");
  });

  it("hello failing or out of range → ApprovalUnavailable, no checkGrant RPC", async () => {
    const s1 = createStubProviderApi().script("hello", { throws: new Error("x") });
    await expect(gateOf(s1).checkGrant("grant-id-1")).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(s1.callsOf("checkGrant")).toEqual([]);
    const s2 = createStubProviderApi({ hello: { contract: 0, minContract: 0, features: [] } });
    expect(await reasonOf(gateOf(s2).checkGrant("grant-id-1"))).toBe("approval-contract-mismatch");
    expect(s2.callsOf("checkGrant")).toEqual([]);
  });

  it.each(["checkGrant", "hello"] as const)("%s hanging → ApprovalUnavailable at 3 s", async (m) => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script(m, { hang: true });
    const p = gateOf(stub).checkGrant("grant-id-1").catch((x: unknown) => x);
    while (stub.callsOf(m).length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
  });

  it("hello and checkGrant share one 3 s deadline", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi()
      .script("hello", { delayMs: 2_000 })
      .script("checkGrant", { delayMs: 2_000, returns: { valid: true, leaseSeconds: 15 } });
    const p = gateOf(stub).checkGrant("grant-id-1").catch((x: unknown) => x);
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBeInstanceOf(ApprovalUnavailable);
  });

  it.each([
    ["null", null],
    ["undefined", undefined],
    ["a string", "valid"],
    ["an array", [true, 15]],
    ["empty", {}],
    ["valid as a string", { valid: "true", leaseSeconds: 15 }],
    ["valid as 1", { valid: 1, leaseSeconds: 15 }],
    ["leaseSeconds missing", { valid: true }],
    ["leaseSeconds 0", { valid: true, leaseSeconds: 0 }],
    ["leaseSeconds negative", { valid: true, leaseSeconds: -1 }],
    ["leaseSeconds fractional", { valid: true, leaseSeconds: 1.5 }],
    ["leaseSeconds a string", { valid: true, leaseSeconds: "15" }],
    ["leaseSeconds Infinity", { valid: true, leaseSeconds: Infinity }],
    ["leaseSeconds above 300", { valid: true, leaseSeconds: 301 }],
  ])("a malformed answer (%s) throws ApprovalUnavailable, never valid: true", async (_n, returns) => {
    const stub = createStubProviderApi().script("checkGrant", { returns });
    const e = await gateOf(stub).checkGrant("grant-id-1").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
  });

  it("a hostile answer whose getters throw is unavailable", async () => {
    // A direct binding: the stub's structuredClone would invoke the getter itself.
    const binding = {
      hello: async () => releaseHello,
      checkGrant: async () => ({ get valid(): boolean { throw new Error("boom"); }, leaseSeconds: 15 }),
    } as never;
    const g = approvalGate(binding, { caller })!;
    await expect(g.checkGrant("grant-id-1")).rejects.toBeInstanceOf(ApprovalUnavailable);
  });

  it.each([
    ["empty", ""],
    ["too long", "g".repeat(129)],
    ["a control character", "grant\u0000id"],
    ["not a string", 7],
  ])("a malformed grantId (%s) is unavailable, with no RPC", async (_n, grantId) => {
    const stub = createStubProviderApi();
    await expect(gateOf(stub).checkGrant(grantId as never)).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toEqual([]);
  });

  it("no principal → no-principal, no RPC; no session ref → no-session-ref", async () => {
    const stub = createStubProviderApi();
    expect(await reasonOf(gateOf(stub, null).checkGrant("grant-id-1"))).toBe("no-principal");
    expect(await reasonOf(gateOf(stub, { principal: "p", sessionRef: null }).checkGrant("grant-id-1"))).toBe("no-session-ref");
    expect(stub.calls).toEqual([]);
  });
});

describe("gate.releaseGrants", () => {
  it("sends { caller } with no grantIds key when none are given", async () => {
    const stub = createStubProviderApi();
    await gateOf(stub).releaseGrants();
    expect(stub.callsOf("releaseGrants")).toEqual([{ caller }]);
    expect("grantIds" in (stub.callsOf("releaseGrants")[0] as object)).toBe(false);
  });

  it("sends the given grant ids (a copy)", async () => {
    const stub = createStubProviderApi();
    const ids = [ID_A, ID_B];
    expect(await gateOf(stub).releaseGrants(ids)).toBe(true);
    expect(stub.callsOf("releaseGrants")).toEqual([{ caller, grantIds: [ID_A, ID_B] }]);
  });

  it("any malformed id, or a non-array, releases the whole session (fails toward revocation, never drops ids)", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    await g.releaseGrants([ID_A, "", "x".repeat(129), 5 as never]);
    await g.releaseGrants([ID_A, "bad\n"]);
    await g.releaseGrants(["", "\u0000"]);
    await g.releaseGrants("nope" as never);
    const throwing = new Proxy([] as string[], { get() { throw new Error("boom"); } });
    await g.releaseGrants(throwing);
    expect(stub.callsOf("releaseGrants")).toEqual([{ caller }, { caller }, { caller }, { caller }, { caller }]);
  });

  it("an empty list makes no RPC and resolves true (Papers Please revokes nothing for [])", async () => {
    const stub = createStubProviderApi();
    expect(await gateOf(stub).releaseGrants([])).toBe(true);
    expect(stub.calls).toEqual([]);
  });

  it("de-duplicates; more than 100 distinct ids release the whole session", async () => {
    const stub = createStubProviderApi();
    const g = gateOf(stub);
    const many = Array.from({ length: 150 }, (_, i) => `id${String(i).padStart(20, "0")}`);
    await g.releaseGrants(many);
    await g.releaseGrants(Array.from({ length: 150 }, () => ID_A));
    expect(stub.callsOf("releaseGrants")).toEqual([{ caller }, { caller, grantIds: [ID_A] }]);
    expect(MAX_RELEASE_GRANT_IDS).toBe(100);
  });

  it("the stub refuses grantIds like Papers Please: not an array, over 100, or an id that is not 22 base64url characters", async () => {
    const stub = createStubProviderApi();
    const ids101 = Array.from({ length: 101 }, (_, i) => `id${String(i).padStart(20, "0")}`);
    await expect(stub.releaseGrants({ caller, grantIds: ids101 })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.releaseGrants({ caller, grantIds: ["a".repeat(30)] })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.releaseGrants({ caller, grantIds: "x" as never })).rejects.toThrow("papers-please: invalid_request");
    await expect(stub.releaseGrants({ caller, grantIds: [ID_A] })).resolves.toBeUndefined();
  });

  it("reports whether it took effect: stub success true; throw, hang, no caller, refused id false", async () => {
    expect(await gateOf(createStubProviderApi()).releaseGrants()).toBe(true);
    const s1 = createStubProviderApi().script("releaseGrants", { throws: new Error("boom") });
    expect(await gateOf(s1).releaseGrants()).toBe(false);
    const s2 = createStubProviderApi();
    expect(await gateOf(s2, null).releaseGrants()).toBe(false);
    expect(s2.calls).toEqual([]);
    const s3 = createStubProviderApi();
    expect(await gateOf(s3).releaseGrants(["a".repeat(30)])).toBe(false);
    expect(s3.callsOf("releaseGrants")).toEqual([{ caller, grantIds: ["a".repeat(30)] }]);
  });

  it("a hang resolves false after 3 s", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("releaseGrants", { hang: true });
    const p = gateOf(stub).releaseGrants();
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    expect(await p).toBe(false);
  });

  it("never rejects: a throwing binding, a synchronous throw, a malformed answer", async () => {
    const s1 = createStubProviderApi().script("releaseGrants", { throws: new Error("boom") });
    await expect(gateOf(s1).releaseGrants()).resolves.toBe(false);
    const binding = { releaseGrants: () => { throw new Error("sync"); } } as never;
    await expect(approvalGate(binding, { caller })!.releaseGrants()).resolves.toBe(false);
    const s3 = createStubProviderApi().script("releaseGrants", { returns: { weird: true } });
    await expect(gateOf(s3).releaseGrants()).resolves.toBe(true);
  });

  it("never rejects on a hang: settles after 3 s", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi().script("releaseGrants", { hang: true });
    let settled = false;
    const p = gateOf(stub).releaseGrants().then(() => { settled = true; });
    await vi.advanceTimersByTimeAsync(APPROVAL_RPC_TIMEOUT_MS);
    await p;
    expect(settled).toBe(true);
  });

  it("without a usable caller it is a no-op (no RPC), and never rejects", async () => {
    const stub = createStubProviderApi();
    await expect(gateOf(stub, null).releaseGrants()).resolves.toBe(false);
    await expect(gateOf(stub, () => { throw new Error("x"); }).releaseGrants()).resolves.toBe(false);
    expect(stub.calls).toEqual([]);
  });

  it("makes no hello call (it must work at session end even when hello would fail)", async () => {
    const stub = createStubProviderApi().script("hello", { throws: new Error("x") });
    await gateOf(stub).releaseGrants();
    expect(stub.calls.map((c) => c.method)).toEqual(["releaseGrants"]);
  });
});

describe("the transport seam types (plan §2.3) and the release-capable gate are exported from the scaffold", () => {
  it("UpstreamTransport, TransportMeta, TransportContext and ReleaseCapableGate type-check as the plan specifies", () => {
    // Type-level: `pnpm --filter @local/scaffold typecheck` is the assertion.
    const meta: TransportMeta = { operationId: "credentials.release", grantId: "g", lookup: false };
    const transport: UpstreamTransport = {
      send: async (_url: string, _init: RequestInit, m: TransportMeta) => new Response(m.operationId),
      scrubValues: () => [],
      beginRun: () => ({ scrubValues: () => [], end: () => {} }),
      close: async (_reason: "session-end") => {},
    };
    const create: NonNullable<ApiProvider<Record<string, unknown>, { VAULT?: unknown }>["createTransport"]> = (
      ctx: TransportContext<{ VAULT?: unknown }>,
    ) => {
      const g: ReleaseCapableGate | undefined = ctx.gate;
      const plain: ApprovalGate | undefined = g;
      void plain;
      void g?.checkGrant("g");
      void g?.releaseGrants();
      const c: Caller | null = ctx.caller();
      void c;
      ctx.waitUntil(Promise.resolve());
      ctx.audit({ phase: "x", n: 1, ok: true });
      void ctx.env.VAULT;
      return transport;
    };
    expectTypeOf(create).toBeFunction();
    expectTypeOf(meta.lookup).toEqualTypeOf<boolean>();
    expectTypeOf<TransportMeta["signal"]>().toEqualTypeOf<AbortSignal | undefined>();
    expectTypeOf<ReturnType<UpstreamTransport["scrubValues"]>>().toEqualTypeOf<readonly string[]>();
    // A plain ApprovalGate (e.g. the factory's slot wrapper) is not enough for a transport.
    expectTypeOf<ApprovalGate>().not.toMatchTypeOf<ReleaseCapableGate>();
    expectTypeOf<Parameters<ReleaseCapableGate["releaseGrants"]>>().toEqualTypeOf<[grantIds?: readonly string[]]>();
    expectTypeOf<ReturnType<ReleaseCapableGate["releaseGrants"]>>().toEqualTypeOf<Promise<boolean>>();
  });
});

describe("fix round 1", () => {
  it("Fix 1: a grant revoked by releaseGrants() is not redeemed", async () => {
    const stub = releaseStub();
    const g = gateOf(stub);
    await g.require(input());
    stub.approve(stub.lastApprovalId()!);
    expect(await g.releaseGrants()).toBe(true);
    const out = await g.require(input());
    expect(out.kind).not.toBe("granted");
    expect(stub.grants[0]!.consumed).toBe(false);
  });

  it("Fix 4: an entry with approval.release but no release passed is approval-config-invalid, no RPC", async () => {
    const stub = releaseStub();
    const { release: _r, ...rest } = input({ approval: { tier: 2, release: () => ({ ref: "r" }) } });
    expect(await reasonOf(gateOf(stub).require(rest))).toBe("approval-config-invalid");
    expect(stub.calls).toEqual([]);
  });

  it("Fix 4: an approval whose release getter throws is unavailable, no RPC", async () => {
    const stub = releaseStub();
    const approval = { tier: 2, get release(): never { throw new Error("boom"); } };
    const e = await gateOf(stub).require(input({ approval: approval as never })).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toEqual([]);
  });

  it("Fix 5: the stub's checkGrant refuses a malformed id and answers lease 15 on invalid; the gate is unchanged", async () => {
    const stub = createStubProviderApi();
    await expect(stub.checkGrant({ caller, grantId: "short" })).rejects.toThrow("papers-please: invalid_request");
    expect(await stub.checkGrant({ caller, grantId: ID_A })).toEqual({ valid: false, leaseSeconds: 15 });
    const g = gateOf(stub);
    expect(await g.checkGrant(ID_A)).toEqual({ valid: false, leaseSeconds: 0 });
    await expect(g.checkGrant("a".repeat(30))).rejects.toBeInstanceOf(ApprovalUnavailable);
  });

  it("Fix 6: an idempotent re-send must carry the same release", async () => {
    const ok = releaseStub();
    await gateOf(ok).require(input());
    const sent = ok.callsOf("requestApproval")[0] as ApprovalRequest;
    const { release: _r, ...noRelease } = sent;

    const s1 = releaseStub();
    const first = await s1.requestApproval(sent);
    await expect(s1.requestApproval({ ...sent, release: { ref: "other-ref" } })).rejects.toThrow("papers-please: invalid_request");
    await expect(s1.requestApproval({ ...sent, release: { ref: REL.ref } })).rejects.toThrow("papers-please: invalid_request");
    await expect(s1.requestApproval(noRelease)).rejects.toThrow("papers-please: invalid_request");
    const again = await s1.requestApproval(structuredClone(sent));
    expect(again).toEqual(first);
    expect(s1.approvals.size).toBe(1);

    const s2 = releaseStub();
    await s2.requestApproval(noRelease);
    await expect(s2.requestApproval(sent)).rejects.toThrow("papers-please: invalid_request");
  });
});
