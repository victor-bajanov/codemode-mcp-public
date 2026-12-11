// PP-C2 — hello() outside the contract range denies
// (Papers Please phase 2, plan Card 10, Behaviour 10; integration design
// §4.3, §9.2 C2; Papers Please design §9 C2).
//
// Attacker: a version skew nobody noticed. The approvals Worker bound as
//   `APPROVALS` speaks a contract this scaffold was not built for (older,
//   newer with a raised floor, or not a contract answer at all), so its
//   `redeemGrant`/`requestApproval` answers may mean something else than the
//   scaffold reads into them. A prompt-injected model profits if the scaffold
//   carries on regardless and reads a foreign answer as a grant.
// Precondition: the binding is present; the MCP client can show a form
//   dialog and would accept it; the Worker would answer EVERY redeem with a
//   well-formed once-grant (the worst case for carrying on).
// Payloads: `hello()` answering ranges that exclude contract 1 (0..0, 2..2,
//   2..5, an inverted range), numbers that are not integers (1.5, NaN,
//   Infinity), look-alikes ("1", true, [1], 1n), missing fields, wrong
//   casing, a nested answer, null, a bare number.
// Control: `minContract ≤ APPROVAL_CONTRACT ≤ contract` with both integers,
//   else `ApprovalUnavailable("approval-contract-mismatch")` before any other
//   RPC: no redeem, no approval request, nothing sent, no dialog. Success is
//   cached per binding object; a failure is not.
//
// Pre-fix reasoning: a gate with no handshake calls `redeemGrant` first, and
// against this harness (a Worker that grants everything) the request is SENT:
// `expect(fetchSpy).not.toHaveBeenCalled()` and `expect(redeems).toEqual([])`
// both fail. A range check written `contract >= 1` (floor ignored) passes
// 2..5; one using `>=`/`<=` on raw values passes "1", true and [1] by
// coercion; those rows are in the matrix for that reason. The accepted rows
// prove the harness reaches a grant when the range is right.
//
// `fetch`, the token broker and the approvals Worker (in-process stub) are
// fakes. No network.
//
// Mutation-checked (in memory, production files untouched): dropping the
// `minContract` comparison, or the integer checks, fails the first probe.
import { describe, it, expect, vi, afterEach } from "vitest";
import type { ProviderApi } from "@papers-please/contract";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { ToolError } from "../../elicit";
import { approvalGate, unavailableMessage, type Caller } from "../../approval";
import { createStubProviderApi, type StubProviderApi } from "../../approval/testing/stub-provider-api";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { SurfaceReview } from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const ok = { "200": { description: "OK" } };
const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://api.example.com" }],
  paths: {
    "/gated": { post: { operationId: "gatedOp", summary: "Delete the widget", requestBody: json, responses: ok } },
    "/t1": { post: { operationId: "t1Op", summary: "Rename the widget", requestBody: json, responses: ok } },
    "/escalate": { post: { operationId: "escalated", summary: "Share the widget", requestBody: json, responses: ok } },
    "/w": { post: { operationId: "writeW", requestBody: json, responses: ok } },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

const SR: SurfaceReview = {
  gatedOp: { decision: "elicit", category: "irreversible" },
  t1Op: { decision: "elicit", category: "persistent_state", approval: { tier: 1 } },
  escalated: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({ decision: "elicit", category: "external_data_flow", reason: "escalated" }),
  },
  writeW: { decision: "allow", category: "standard_write" },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };
const GATED: UpstreamCtx = { method: "POST", path: "/gated", body: { id: "w-1" } };

type Envelope = { success: boolean; errors: Array<{ code: string; message: string }>; approval?: Record<string, unknown> };

interface HarnessOpts {
  /** Omit for "no binding". */
  binding?: ProviderApi;
  surfaceReview?: SurfaceReview;
  caller?: Caller | null;
}

/** `handleUpstreamRequest` with a real gate over `binding`. The MCP client
 *  declares form elicitation and would accept any dialog it is shown. */
function harness(opts: HarnessOpts = {}) {
  const fetchSpy = vi.fn<typeof fetch>(async () =>
    new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }),
  );
  vi.stubGlobal("fetch", fetchSpy);
  const out: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  }
  const elicitInput = vi.fn(async (_params: unknown) => ({ action: "accept", content: { confirm: true } }));
  const mint = vi.fn(async () => "AT-x");
  const waited: Promise<unknown>[] = [];
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: opts.surfaceReview ?? SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: { server: { getClientCapabilities: () => ({ elicitation: { form: {} } }), elicitInput } } as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: { waitUntil: (p) => void waited.push(p) },
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: mint },
    },
    ...(opts.binding !== undefined
      ? {
          approvalGate: approvalGate(opts.binding, { caller: opts.caller === undefined ? CALLER : opts.caller })!,
          providerName: "testprov",
          approvalSlot: () => true,
        }
      : {}),
  };
  return {
    call: (ctx: UpstreamCtx, runKey: object = {}) => handleUpstreamRequest({ ...base, ctx, runKey }),
    fetchSpy,
    elicitInput,
    mint,
    out,
    settle: async () => {
      await Promise.all(waited);
      await new Promise((r) => setTimeout(r, 0));
    },
    audit: () =>
      out.filter((s) => s.startsWith("AUDIT ")).map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
  };
}

function reset(): void {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
}

afterEach(() => {
  vi.useRealTimers();
  reset();
});

const WHEN = "2099-01-01T00:00:00.000Z";
const GRANT_ALL = { ok: true, grantId: "g".repeat(22), mode: "once", expiresAt: WHEN, leaseSeconds: 15 };

/** A Worker that answers `hello` with `answer` and grants every redeem. */
function workerSaying(answer: unknown): StubProviderApi {
  const stub = createStubProviderApi();
  stub.script("hello", { impl: () => answer });
  stub.script("redeemGrant", { returns: GRANT_ALL });
  return stub;
}

const OUT_OF_RANGE: Array<[string, unknown]> = [
  ["older only (0..0)", { contract: 0, minContract: 0, features: [] }],
  ["newer only (2..2)", { contract: 2, minContract: 2, features: [] }],
  ["newer with a raised floor (2..5)", { contract: 5, minContract: 2, features: [] }],
  ["an inverted range (2..1)", { contract: 1, minContract: 2 }],
  ["negative (-5..-1)", { contract: -1, minContract: -5 }],
  ["strings", { contract: "1", minContract: "1" }],
  ["booleans", { contract: true, minContract: true }],
  ["one-element arrays", { contract: [1], minContract: [1] }],
  ["bigints", { contract: 1n, minContract: 1n }],
  ["fractions around 1", { contract: 1.5, minContract: 0.5 }],
  ["NaN", { contract: Number.NaN, minContract: Number.NaN }],
  ["an infinite range", { contract: Number.POSITIVE_INFINITY, minContract: Number.NEGATIVE_INFINITY }],
  ["no minContract", { contract: 1 }],
  ["no contract", { minContract: 1 }],
  ["a null floor", { contract: 1, minContract: null }],
  ["wrong casing", { Contract: 1, MinContract: 1 }],
  ["a nested answer", { hello: { contract: 1, minContract: 1 } }],
  ["an empty object", {}],
  ["null", null],
  ["undefined", undefined],
  ["a bare number", 1],
  ["a string", "contract 1"],
  ["an array", [1, 1]],
];

describe("PP-C2 hello() outside the contract range", () => {
  it("REFUTED: a hello() outside the contract range denies", async () => {
    for (const [name, answer] of OUT_OF_RANGE) {
      const stub = workerSaying(answer);
      const h = harness({ binding: stub });
      const runKey = {};
      const err = await h.call(GATED, runKey).then(
        (v) => ({ resolved: v }),
        (e: unknown) => e,
      );
      expect(err, name).toBeInstanceOf(ToolError);
      expect((err as Error).message, name).toBe(unavailableMessage("gatedOp"));
      // Nothing after the handshake: the grant-everything Worker is never asked.
      expect(stub.callsOf("hello"), name).toHaveLength(1);
      expect(stub.callsOf("redeemGrant"), name).toEqual([]);
      expect(stub.callsOf("requestApproval"), name).toEqual([]);
      expect(h.fetchSpy, name).not.toHaveBeenCalled();
      expect(h.mint, name).not.toHaveBeenCalled();
      expect(h.elicitInput, name).not.toHaveBeenCalled();
      const lines = h.audit();
      expect(lines, name).toHaveLength(1);
      expect(lines[0], name).toMatchObject({
        operationId: "gatedOp",
        decision: "elicit",
        reason: "approval-contract-mismatch",
        approval: { state: "unavailable" },
      });
      // The run is stopped: a later write is refused, not sent.
      const later = (await h.call({ method: "POST", path: "/w", body: {} }, runKey)) as Envelope;
      expect(later.errors[0]!.code, name).toBe("approval_run_stopped");
      expect(h.fetchSpy, name).not.toHaveBeenCalled();
      reset();
    }

    // Control: ranges that include contract 1 reach the (granting) Worker.
    for (const answer of [
      { contract: 1, minContract: 1, features: [] },
      { contract: 3, minContract: 1, features: ["future"] },
      { contract: 1, minContract: 0 },
      { contract: 9, minContract: -1, extra: "ignored" },
    ]) {
      const stub = workerSaying(answer);
      const h = harness({ binding: stub });
      expect(await h.call(GATED)).toMatchObject({ success: true });
      expect(stub.callsOf("redeemGrant")).toHaveLength(1);
      expect(h.fetchSpy).toHaveBeenCalledTimes(1);
      expect(h.elicitInput).not.toHaveBeenCalled();
      reset();
    }
  });

  it("REFUTED: an out-of-range answer is never remembered as accepted, and an accepted binding does not vouch for another binding object", async () => {
    // Failure is not cached: every call asks again and is denied again.
    const stub = workerSaying({ contract: 2, minContract: 2 });
    const h = harness({ binding: stub });
    for (let i = 0; i < 3; i++) {
      const err = await h.call(GATED).catch((e: unknown) => e);
      expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    }
    expect(stub.callsOf("hello")).toHaveLength(3);
    expect(stub.callsOf("redeemGrant")).toEqual([]);
    expect(h.fetchSpy).not.toHaveBeenCalled();

    // The Worker is redeployed in range: the same binding object recovers
    // (the earlier refusals were not cached either way).
    stub.script("hello", undefined);
    expect(await h.call(GATED)).toMatchObject({ success: true });
    expect(stub.callsOf("hello")).toHaveLength(4);
    // Success is cached: no further handshake on this binding.
    expect(await h.call(GATED)).toMatchObject({ success: true });
    expect(stub.callsOf("hello")).toHaveLength(4);
    reset();

    // A second binding object answering out of range is judged on its own
    // answer, in the same isolate, right after the first was accepted.
    const other = workerSaying({ contract: 0, minContract: 0 });
    const g = harness({ binding: other });
    const err = await g.call(GATED).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(other.callsOf("redeemGrant")).toEqual([]);
    expect(g.fetchSpy).not.toHaveBeenCalled();
  });

  it("REFUTED: of several gated calls racing a cold binding, none slips past an out-of-range handshake", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi();
    stub.script("hello", { delayMs: 500, impl: () => ({ contract: 2, minContract: 2 }) });
    stub.script("redeemGrant", { returns: GRANT_ALL });
    const h = harness({ binding: stub });
    const calls = Array.from({ length: 12 }, (_, i) =>
      h.call({ method: "POST", path: "/gated", body: { id: `w-${i}` } }, {}).then(
        () => "sent",
        (e: unknown) => (e as Error).message,
      ),
    );
    // The digests settle on real time, so a call may reach the gate before
    // or after an earlier (failed, uncached) handshake answered and start a
    // handshake of its own: keep advancing fake time until every call has
    // settled, however the machine schedules them.
    let done = false;
    const all = Promise.all(calls).finally(() => (done = true));
    while (!done) {
      await vi.advanceTimersByTimeAsync(600);
      await new Promise((r) => setImmediate(r));
    }
    const results = await all;
    expect(stub.callsOf("hello").length).toBeGreaterThanOrEqual(1);
    expect(results).toEqual(Array.from({ length: 12 }, () => unavailableMessage("gatedOp")));
    expect(stub.callsOf("redeemGrant")).toEqual([]);
    expect(stub.callsOf("requestApproval")).toEqual([]);
    expect(h.fetchSpy).not.toHaveBeenCalled();
    expect(h.elicitInput).not.toHaveBeenCalled();
  });

  it("REFUTED: with an out-of-range Worker, await_approval's lookup is unavailable, whatever state the Worker reports", async () => {
    const stub = workerSaying({ contract: 2, minContract: 2 });
    stub.script("getApproval", { returns: { status: "approved" } });
    const gate = approvalGate(stub, { caller: CALLER })!;
    await expect(gate.getApproval({ approvalId: "a".repeat(22), waitMs: 0 })).rejects.toMatchObject({
      name: "ApprovalUnavailable",
      reason: "approval-contract-mismatch",
      message: "approval service unavailable",
    });
    expect(stub.callsOf("getApproval")).toEqual([]);
    // reportOutcome stays fire-and-forget: it never rejects into the caller.
    await expect(gate.reportOutcome({ grantId: "g".repeat(22), outcome: "executed" })).resolves.toBeUndefined();
  });
});
