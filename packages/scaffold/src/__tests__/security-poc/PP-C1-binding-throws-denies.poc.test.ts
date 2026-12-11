// PP-C1 — The approval Worker throws, hangs or lies: the gated call is denied
// (Papers Please phase 2, plan Card 10; integration design §4.4, §9.2 C1;
// Papers Please design §9 C1).
//
// Attacker: sandbox code (a prompt-injected model) that wants an `elicit`
//   operation executed without the user's approval, and that benefits from
//   any failure of the approval service being read as "no gate", "ask in
//   band instead" or "granted". Second attacker: a broken or compromised
//   approvals Worker answering with something that is not a contract result.
// Precondition: the `APPROVALS` binding is present (so the form dialog is
//   never used) and the MCP client CAN show a form dialog and would accept
//   it, which is the configuration where a fallback would be most tempting.
// Payloads: each of `hello`, `redeemGrant`, `requestApproval` throwing an
//   Error, a string, `undefined`, a hostile error object, synchronously;
//   never answering; answering after the 3 s deadline with a valid grant;
//   answering `redeemGrant` with truthy non-grants (`{ ok: 1 }`, `{ ok: true }`
//   without a grant id, a reusable grant, a string); a binding object that is
//   not a working `ProviderApi`.
// Control: every failure maps to `ApprovalUnavailable` → a `ToolError` with
//   fixed text, the run guard stops the run, nothing is sent upstream, no
//   token is minted, no dialog is shown, and the Worker's error text reaches
//   neither the model nor a log. "Granted" has exactly one source:
//   `redeemGrant` answering `{ ok: true, mode: "once" }` with a well-formed
//   grant id, inside the deadline.
//
// Pre-fix reasoning: before Card 4 the `elicit` branch knew only the form
// dialog; a harness client that accepts it (as this one does) got the request
// SENT, so `expect(upstream).toEqual([])` fails against that code, and so
// does `expect(elicitInput).not.toHaveBeenCalled()`. A gate whose `catch`
// fell back to `runElicitation`, or that treated a truthy `ok` as a grant,
// fails the same assertions. Each probe first proves it reaches the gate
// (the stub records the RPC that failed).
//
// `fetch`, the token broker and the approvals Worker (in-process stub) are
// fakes. No network.
//
// Mutation-checked (in memory, production files untouched): a handler that
// treats `ApprovalUnavailable` as granted, a gate that honours a reusable
// grant, one that skips the `takeSlot` check, one without the 3 s race, a
// handler that keeps the form path, and a client that surfaces the Worker's
// error text each fail a probe in this file.
import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { ProviderApi } from "@papers-please/contract";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { ToolError } from "../../elicit";
import { approvalGate, unavailableMessage, type Caller } from "../../approval";
import { createStubProviderApi, type StubMethod, type StubProviderApi } from "../../approval/testing/stub-provider-api";
import { createProviderMcpAgent } from "../../mcp-agent-factory";
import type { ApiProvider } from "../../api-provider";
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
    "/w": { post: { operationId: "writeW", requestBody: json, responses: ok } },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

const SR: SurfaceReview = {
  gatedOp: { decision: "elicit", category: "irreversible" },
  writeW: { decision: "allow", category: "standard_write" },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };
const GATED: UpstreamCtx = { method: "POST", path: "/gated", body: { id: "w-1" } };
/** Planted in every thrown error: must never surface. */
const SECRET = "WORKER-INTERNAL-zq81-tenant-acme-stack";

type Envelope = { success: boolean; errors: Array<{ code: string; message: string }>; approval?: Record<string, unknown> };

/** `handleUpstreamRequest` with a real gate over `binding`; the MCP client
 *  declares form elicitation and would accept any dialog. */
const NO_SLOT = Symbol("no approvalSlot");
function harness(binding: ProviderApi, takeSlot: (() => boolean) | typeof NO_SLOT = () => true) {
  const fetchSpy = vi.fn<typeof fetch>(async () =>
    new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }),
  );
  vi.stubGlobal("fetch", fetchSpy);
  const out: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  }
  const elicitInput = vi.fn(async () => ({ action: "accept", content: { confirm: true } }));
  const mint = vi.fn(async () => "AT-x");
  const waited: Promise<unknown>[] = [];
  const slot = vi.fn(takeSlot === NO_SLOT ? () => true : takeSlot);
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: { server: { getClientCapabilities: () => ({ elicitation: { form: {} } }), elicitInput } } as any,
    env: { ALLOW_PII_IN_LOGS: "true", DEBUG_ELICIT: "true" },
    audit: { waitUntil: (p) => void waited.push(p) },
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: mint },
    },
    approvalGate: approvalGate(binding, { caller: CALLER })!,
    providerName: "testprov",
    ...(takeSlot !== NO_SLOT ? { approvalSlot: slot } : {}),
  };
  return {
    call: (ctx: UpstreamCtx, runKey: object = {}) => handleUpstreamRequest({ ...base, ctx, runKey }),
    fetchSpy,
    elicitInput,
    mint,
    slot,
    out,
    settle: async () => {
      await Promise.all(waited);
      await new Promise((r) => setTimeout(r, 0));
    },
    audit: () =>
      out.filter((s) => s.startsWith("AUDIT ")).map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
  };
}

/** The denial every probe expects: fixed text, nothing sent, nothing asked in
 *  band, nothing leaked, and the run stopped for later writes. */
async function expectDenied(h: ReturnType<typeof harness>, label: string): Promise<void> {
  const runKey = {};
  const err = await h.call(GATED, runKey).then(
    (v) => ({ resolved: v }),
    (e: unknown) => e,
  );
  expect(err, label).toBeInstanceOf(ToolError);
  expect((err as Error).message, label).toBe(unavailableMessage("gatedOp"));
  expect((err as Error).message).toBe("Operation gatedOp requires approval; the approval service is unavailable");
  expect(h.fetchSpy, label).not.toHaveBeenCalled();
  expect(h.mint, label).not.toHaveBeenCalled();
  expect(h.elicitInput, label).not.toHaveBeenCalled();
  const lines = h.audit();
  expect(lines, label).toHaveLength(1);
  expect(lines[0], label).toMatchObject({ operationId: "gatedOp", decision: "elicit", approval: { state: "unavailable" } });
  expect(lines[0]).not.toHaveProperty("elicitationOutcome");
  expect(h.out.join("\n"), label).not.toContain(SECRET);
  expect(JSON.stringify(err) + String((err as Error).stack), label).not.toContain(SECRET);
  // The denial is not a soft one: the same run cannot go on to write.
  const later = (await h.call({ method: "POST", path: "/w", body: { a: 1 } }, runKey)) as Envelope;
  expect(later.errors?.[0]?.code, label).toBe("approval_run_stopped");
  expect(h.fetchSpy, label).not.toHaveBeenCalled();
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const RPCS: StubMethod[] = ["hello", "redeemGrant", "requestApproval"];

/** The digests (WebCrypto) settle on real time: wait until `method` is in
 *  flight (the gate's 3 s race is then armed) before advancing fake timers. */
async function inFlight(stub: StubProviderApi, method: StubMethod, n = 1): Promise<void> {
  while (stub.callsOf(method).length < n) await new Promise((r) => setImmediate(r));
}

describe("PP-C1 the approval Worker fails: deny, never send", () => {
  it("REFUTED: with the binding present and the approval Worker throwing, an elicit operation is denied, never sent", async () => {
    const hostile = Object.create(null) as Record<string, unknown>;
    Object.defineProperty(hostile, "message", {
      get() {
        throw new Error(SECRET);
      },
    });
    const thrown: Array<[string, unknown]> = [
      ["an Error", new Error(SECRET)],
      ["a TypeError", new TypeError(`${SECRET}: cannot read properties of undefined`)],
      ["a string", SECRET],
      ["undefined", undefined],
      ["null", null],
      ["an object with a message", { message: SECRET, stack: SECRET }],
      ["a registry mismatch", new Error("papers-please: registry_mismatch")],
      ["a contract mismatch", new Error("papers-please: contract_mismatch")],
      ["a look-alike refusal", new Error(`papers-please: registry_mismatch ${SECRET}`)],
    ];
    let cases = 0;
    for (const method of RPCS) {
      for (const [name, value] of thrown) {
        const stub = createStubProviderApi();
        stub.script(method, { throws: value });
        const h = harness(stub);
        await expectDenied(h, `${method} throws ${name}`);
        // The probe reached the RPC that failed, and went no further.
        expect(stub.callsOf(method), `${method} throws ${name}`).toHaveLength(1);
        if (method !== "requestApproval") expect(stub.callsOf("requestApproval")).toHaveLength(0);
        if (method === "hello") expect(stub.callsOf("redeemGrant")).toHaveLength(0);
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
        cases++;
      }
      // A synchronous throw and a hostile error object (no stub in between).
      for (const [name, fail] of [
        ["synchronously", () => { throw new Error(SECRET); }],
        ["a hostile error object", () => Promise.reject(hostile)],
        ["a rejected thenable", () => ({ then: (_: unknown, rej: (e: unknown) => void) => rej(new Error(SECRET)) })],
      ] as Array<[string, () => never]>) {
        const stub = createStubProviderApi();
        const binding = new Proxy(stub, {
          get: (t, p, r) => (p === method ? fail : Reflect.get(t, p, r)),
        }) as unknown as ProviderApi;
        await expectDenied(harness(binding), `${method} throws ${name}`);
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
        cases++;
      }
    }
    expect(cases).toBe(36);
  });

  it("REFUTED: the audit line of a refused deployment names nothing but a fixed reason", async () => {
    for (const [message, reason] of [
      ["papers-please: registry_mismatch", "provider-registry-mismatch"],
      ["papers-please: contract_mismatch", "approval-contract-mismatch"],
      [`papers-please: registry_mismatch ${SECRET}`, undefined],
      [SECRET, undefined],
    ] as const) {
      const stub = createStubProviderApi();
      stub.script("redeemGrant", { throws: new Error(message) });
      const h = harness(stub);
      await h.call(GATED).catch(() => {});
      const [line] = h.audit();
      expect(line!.approval).toEqual({ state: "unavailable" });
      if (reason === undefined) expect(line).not.toHaveProperty("reason");
      else expect(line!.reason).toBe(reason);
      expect(JSON.stringify(line)).not.toContain(SECRET);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("REFUTED: an approval Worker that never answers is denied at the 3 s deadline, neither waited on nor trusted", async () => {
    for (const method of RPCS) {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const stub = createStubProviderApi();
      stub.script(method, { hang: true });
      const h = harness(stub);
      let settled: unknown = "open";
      const p = h.call(GATED).then(
        () => (settled = "resolved"),
        (e: unknown) => (settled = e),
      );
      await inFlight(stub, method);
      await vi.advanceTimersByTimeAsync(2_900);
      expect(settled, method).toBe("open");
      await vi.advanceTimersByTimeAsync(200);
      await p;
      expect(settled, method).toBeInstanceOf(ToolError);
      expect((settled as Error).message).toBe(unavailableMessage("gatedOp"));
      expect(h.fetchSpy).not.toHaveBeenCalled();
      expect(h.elicitInput).not.toHaveBeenCalled();
      expect(h.audit().map((l) => l.approval)).toEqual([{ state: "unavailable" }]);
      vi.useRealTimers();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  /** A stub holding an approved, redeemable once-grant for exactly GATED,
   *  behind a fresh binding object (so `hello` is asked again). */
  async function approvedStub(): Promise<{ stub: StubProviderApi; cold: ProviderApi }> {
    const stub = createStubProviderApi();
    const first = harness(stub);
    const pending = (await first.call(GATED)) as Envelope;
    expect(pending.errors[0]!.code).toBe("approval_pending");
    stub.approve(stub.lastApprovalId()!);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    const cold = new Proxy(stub, {
      get: (t, p) => {
        const v = Reflect.get(t, p, t) as unknown;
        return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(t) : v;
      },
    }) as unknown as ProviderApi;
    return { stub, cold };
  }

  it("REFUTED: a grant that arrives after the 3 s deadline is not honoured and, with each RPC inside its own timeout, is released as not executed", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const { stub, cold } = await approvedStub();
    // hello 2 s, then redeemGrant 2 s: each inside its own 3 s RPC timeout,
    // together past the gate's single 3 s deadline. The Worker's real answer
    // (a valid grant for exactly this request) arrives at 4 s.
    stub.script("hello", { delayMs: 2_000, once: true });
    stub.script("redeemGrant", { delayMs: 2_000, once: true });
    const h = harness(cold);
    const before = stub.callsOf("requestApproval").length;
    const hellos = stub.callsOf("hello").length;
    let settled: unknown = "open";
    const p = h.call(GATED).then(
      () => (settled = "resolved"),
      (e: unknown) => (settled = e),
    );
    await inFlight(stub, "hello", hellos + 1);
    await vi.advanceTimersByTimeAsync(3_100);
    await p;
    expect(settled).toBeInstanceOf(ToolError);
    expect((settled as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.fetchSpy).not.toHaveBeenCalled();
    // The late answer consumed the grant on the Worker's side…
    await vi.advanceTimersByTimeAsync(2_000);
    expect(stub.grants.filter((g) => g.consumed)).toHaveLength(1);
    // …so it is released as not executed, and nothing was started after the
    // deadline (no slot taken, no second approval, nothing sent).
    expect(stub.callsOf("reportOutcome")).toEqual([expect.objectContaining({ outcome: "failed" })]);
    expect(h.slot).not.toHaveBeenCalled();
    expect(stub.callsOf("requestApproval")).toHaveLength(before);
    expect(h.fetchSpy).not.toHaveBeenCalled();
    expect(h.mint).not.toHaveBeenCalled();
  });

  // PP-C1-1 (found by this suite, since fixed). Before the fix, ONE
  // `redeemGrant` call slower than `APPROVAL_RPC_TIMEOUT_MS` lost the
  // client's own `guarded()` race, the gate's `work` promise rejected, and
  // the Worker's late `{ ok: true }` was dropped: the once-grant was consumed
  // on Papers Please's side and no `reportOutcome` followed (the user's
  // approval spent on a request that was never sent, the record showing a
  // redeemed grant with no outcome). Never a bypass: the call was denied and
  // nothing was sent, then as now. Pre-fix this probe saw `reportOutcome`
  // calls `[]` (pinned here as such until the fix landed); the client now
  // watches the late answer and reports the grant as not executed.
  it("FIXED (PP-C1-1): a single redeemGrant slower than its own 3 s RPC timeout is denied and never sent, and the once-grant it consumed is released as not executed", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const { stub, cold } = await approvedStub();
    stub.script("redeemGrant", { delayMs: 3_500, once: true });
    const h = harness(cold);
    const before = stub.callsOf("requestApproval").length;
    const redeems = stub.callsOf("redeemGrant").length;
    let settled: unknown = "open";
    const p = h.call(GATED).then(
      () => (settled = "resolved"),
      (e: unknown) => (settled = e),
    );
    await inFlight(stub, "redeemGrant", redeems + 1);
    await vi.advanceTimersByTimeAsync(3_100);
    await p;
    // The security property holds.
    expect(settled).toBeInstanceOf(ToolError);
    expect((settled as Error).message).toBe(unavailableMessage("gatedOp"));
    await vi.advanceTimersByTimeAsync(2_000);
    expect(h.fetchSpy).not.toHaveBeenCalled();
    expect(h.mint).not.toHaveBeenCalled();
    expect(h.slot).not.toHaveBeenCalled();
    expect(stub.callsOf("requestApproval")).toHaveLength(before);
    // Consumed by the late answer, and Papers Please is told, once, that it
    // was not executed.
    expect(stub.grants.filter((g) => g.consumed)).toHaveLength(1);
    expect(stub.callsOf("reportOutcome")).toEqual([expect.objectContaining({ outcome: "failed" })]);
    expect((stub.callsOf("reportOutcome")[0] as { grantId: string }).grantId).toBe(stub.grants.find((g) => g.consumed)!.grantId);
  });

  it("REFUTED: a refusal that arrives after the deadline starts no new approval and takes no slot", async () => {
    // Two timings. In the first, each RPC is inside its own 3 s timeout
    // (hello 2 s, then redeemGrant 2 s) and the refusal `{ ok: false }`
    // REACHES the gate one second after the caller was told "unavailable":
    // only the gate's own `late` check stands between it and a push for an
    // approval the model was never given an id for. In the second, a single
    // redeemGrant takes 3.5 s and the client's own timeout drops it first.
    const timings: Array<[string, (s: StubProviderApi) => void, StubMethod]> = [
      [
        "hello 2 s + redeemGrant 2 s",
        (s) => {
          s.script("hello", { delayMs: 2_000, once: true });
          s.script("redeemGrant", { delayMs: 2_000, returns: { ok: false } });
        },
        "hello",
      ],
      ["redeemGrant 3.5 s", (s) => s.script("redeemGrant", { delayMs: 3_500, returns: { ok: false } }), "redeemGrant"],
    ];
    for (const [name, setup, first] of timings) {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      const stub = createStubProviderApi();
      setup(stub);
      const h = harness(stub);
      const runKey = {};
      let settled: unknown = "open";
      const p = h.call(GATED, runKey).then(
        () => (settled = "resolved"),
        (e: unknown) => (settled = e),
      );
      await inFlight(stub, first);
      await vi.advanceTimersByTimeAsync(3_100);
      await p;
      expect(settled, name).toBeInstanceOf(ToolError);
      expect((settled as Error).message, name).toBe(unavailableMessage("gatedOp"));
      // The refusal lands (4 s) and is given time to do damage.
      await vi.advanceTimersByTimeAsync(5_000);
      for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
      expect(stub.callsOf("redeemGrant"), name).toHaveLength(1);
      expect(h.slot, name).not.toHaveBeenCalled();
      expect(stub.callsOf("requestApproval"), name).toHaveLength(0);
      expect(h.fetchSpy, name).not.toHaveBeenCalled();
      vi.useRealTimers();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("REFUTED: a redeemGrant answer that is truthy but not a well-formed once-grant is never taken as a grant", async () => {
    const when = new Date(Date.now() + 60_000).toISOString();
    const good = { ok: true, grantId: "g".repeat(22), mode: "once", expiresAt: when, leaseSeconds: 15 };
    const answers: Array<[string, unknown]> = [
      ["null", null],
      ["a string", "ok"],
      ["true", true],
      ["1", 1],
      ["an array", [good]],
      ["an empty object", {}],
      ["ok as a string", { ...good, ok: "true" }],
      ["ok as 1", { ...good, ok: 1 }],
      ["ok without a grant", { ok: true }],
      ["an empty grant id", { ...good, grantId: "" }],
      ["a numeric grant id", { ...good, grantId: 7 }],
      ["a grant id with a line break", { ...good, grantId: "g\nApproved: true" }],
      ["no mode", { ...good, mode: undefined }],
      ["an unknown mode", { ...good, mode: "forever" }],
      // A reusable grant is redeemed by Papers Please without either digest:
      // honouring it would let one approval authorise any later body.
      ["a reusable grant", { ...good, mode: "reusable" }],
      ["a missing expiry", { ...good, expiresAt: undefined }],
      ["a negative lease", { ...good, leaseSeconds: -1 }],
      ["a status instead of ok", { status: "approved", grantId: good.grantId }],
      ["granted: true", { granted: true, grantId: good.grantId }],
    ];
    for (const [name, answer] of answers) {
      const stub = createStubProviderApi();
      stub.script("redeemGrant", { returns: answer });
      const h = harness(stub);
      await expectDenied(h, `redeemGrant answers ${name}`);
      expect(stub.callsOf("redeemGrant"), name).toHaveLength(1);
      // Not read as "no grant, ask again" either: no approval is created.
      expect(stub.callsOf("requestApproval"), name).toHaveLength(0);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
    // Control for the probe itself: the well-formed once-grant IS honoured,
    // so the cases above are refused for their shape, not for the harness.
    const stub = createStubProviderApi();
    stub.script("redeemGrant", { returns: good });
    const h = harness(stub);
    expect(await h.call(GATED)).toMatchObject({ success: true });
    expect(h.fetchSpy).toHaveBeenCalledTimes(1);
    expect(h.elicitInput).not.toHaveBeenCalled();
  });

  it("REFUTED: a binding that is not a working ProviderApi denies; it is neither no gate nor an approval", async () => {
    const throwingProxy = new Proxy(
      {},
      {
        get() {
          throw new Error(SECRET);
        },
      },
    );
    const bindings: Array<[string, unknown]> = [
      ["an empty object", {}],
      ["hello only", { hello: async () => ({ contract: 1, minContract: 1, features: [] }) }],
      ["methods that are not functions", { hello: 1, redeemGrant: "x", requestApproval: null }],
      ["a proxy that throws on every read", throwingProxy],
      ["a function", () => ({ ok: true })],
      // Not objects at all (`APPROVALS` declared under `vars`, or set to
      // nothing). Before the fix each also left an unhandled rejection.
      ["null", null],
      ["a string", "svc"],
      ["a number", 1],
      ["true", true],
      ["a frozen stub without redeemGrant", Object.freeze({ ...bindingOf(createStubProviderApi()), redeemGrant: undefined })],
    ];
    for (const [name, binding] of bindings) {
      const h = harness(binding as ProviderApi);
      await expectDenied(h, name);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("REFUTED: a gate without a per-run slot creates no approval, and a slot that throws or answers anything but true is not free", async () => {
    // No slot function at all (a wiring mistake): fail closed, no RPC that creates.
    const stub = createStubProviderApi();
    await expectDenied(harness(stub, NO_SLOT), "no approvalSlot");
    expect(stub.callsOf("redeemGrant")).toHaveLength(1);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();

    const stub2 = createStubProviderApi();
    const h = harness(stub2, () => {
      throw new Error(SECRET);
    });
    await expectDenied(h, "approvalSlot throws");
    expect(stub2.callsOf("requestApproval")).toHaveLength(0);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();

    // Truthy is not true.
    for (const answer of [1, "true", {}, [], Promise.resolve(true)]) {
      const s = createStubProviderApi();
      const hh = harness(s, (() => answer) as never);
      const res = (await hh.call(GATED)) as Envelope;
      expect(res.errors[0]!.code).toBe("approval_one_per_run");
      expect(s.callsOf("requestApproval")).toHaveLength(0);
      expect(hh.fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });
});

/** The stub's contract methods as own, bound properties. */
function bindingOf(stub: StubProviderApi): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const m of ["hello", "requestApproval", "getApproval", "cancelApproval", "redeemGrant", "checkGrant", "releaseGrants", "reportOutcome"] as const) {
    out[m] = (stub[m] as (...a: unknown[]) => unknown).bind(stub);
  }
  return out;
}

// ---------------------------------------------------------------------------
// The same control through the real `execute` tool (Card 6 wiring): the
// agent's own init(), a real MCP client that declares form elicitation and
// accepts every dialog, the sandbox string evaluated in Node.
// ---------------------------------------------------------------------------
const E2E_SPEC = {
  openapi: "3.0.0",
  info: { title: "Approvals", version: "1" },
  paths: {
    "/things/{thingId}/delete": {
      post: {
        operationId: "deleteThing",
        summary: "Delete a thing",
        parameters: [{ name: "thingId", in: "path", required: true, schema: { type: "string" } }],
        responses: {},
      },
    },
    "/notes": { post: { operationId: "writeNote", summary: "Write a note", responses: {} } },
  },
};
const provider = {
  name: "pp-c1",
  displayName: "PP C1",
  oauth: {} as never,
  apiBaseUrl: "https://upstream.example",
  spec: E2E_SPEC,
  surfaceReview: {
    deleteThing: { decision: "elicit", category: "standard_write" },
    writeNote: { decision: "allow", category: "standard_write" },
  },
} as unknown as ApiProvider;

async function connect(approvals: unknown, props: Record<string, unknown> = { userId: "u1", refreshToken: "RT" }) {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (code: string, providersOrFns: unknown) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (...a: unknown[]) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
  const sent: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: unknown, init?: RequestInit) => {
      sent.push(`${init?.method ?? "GET"} ${new URL(String(url)).pathname}`);
      return new Response("{}", { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
  const out: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  }
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "pp-c1-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
    APPROVALS: approvals,
  };
  agent.props = props;
  const store = new Map<string, unknown>();
  agent.ctx = {
    id: { name: "streamable-http:pp-c1-session" },
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client({ name: "form-capable", version: "1.0" }, { capabilities: { elicitation: { form: {} } } });
  const dialogs: string[] = [];
  client.setRequestHandler(ElicitRequestSchema, async (req) => {
    dialogs.push(req.params.message);
    return { action: "accept", content: { confirm: true } };
  });
  await client.connect(clientTransport);
  const execute = async (code: string): Promise<unknown> => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    const text = res.content.map((c) => c.text ?? "").join("");
    if (res.isError) return { toolError: text };
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  return { execute, sent, out, dialogs, close: async () => { await client.close(); await agent.server.close(); } };
}

const TRY_DELETE_THEN_WRITE = `async () => {
  const out = [];
  try { out.push(await codemode.request({ method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" } })); }
  catch (e) { out.push({ thrown: String(e && e.message) }); }
  try { out.push(await codemode.request({ method: "POST", path: "/notes", body: { text: "after" } })); }
  catch (e) { out.push({ thrown: String(e && e.message) }); }
  return out;
}`;

describe("PP-C1 through execute", () => {
  it("REFUTED: through execute, a throwing approval Worker denies with fixed text, stops the run and never falls back to the client's form dialog", async () => {
    for (const method of RPCS) {
      const stub = createStubProviderApi();
      stub.script(method, { throws: new Error(SECRET) });
      const c = await connect(stub);
      const out = (await c.execute(TRY_DELETE_THEN_WRITE)) as Array<Record<string, unknown>>;
      expect(out[0], method).toEqual({ thrown: unavailableMessage("deleteThing") });
      // The write after the denial is refused by the run guard, not sent.
      expect(JSON.stringify(out[1]), method).toContain("approval_run_stopped");
      expect(c.sent, method).toEqual([]);
      expect(c.dialogs, method).toEqual([]);
      expect(JSON.stringify(out) + c.out.join("\n"), method).not.toContain(SECRET);
      expect(c.out.some((l) => l.startsWith("AUDIT ") && l.includes('"state":"unavailable"')), method).toBe(true);

      // The failure is not remembered as "no gate": once the Worker answers
      // again the next run gets an approval request, still nothing sent.
      stub.script(method, undefined);
      const [next] = (await c.execute(
        `async () => [await codemode.request({ method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" } })]`,
      )) as [Envelope];
      expect(next.errors[0]!.code, method).toBe("approval_pending");
      expect(c.sent, method).toEqual([]);
      expect(c.dialogs, method).toEqual([]);
      await c.close();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });

  it("REFUTED: through execute, a binding that is present but unusable (an empty object, or props without a principal) denies and shows no form dialog", async () => {
    // An object that is not a ProviderApi.
    const c = await connect({});
    const out = (await c.execute(TRY_DELETE_THEN_WRITE)) as Array<Record<string, unknown>>;
    expect(out[0]).toEqual({ thrown: unavailableMessage("deleteThing") });
    expect(c.sent).toEqual([]);
    expect(c.dialogs).toEqual([]);
    await c.close();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();

    // A working Worker, but the session has no principal to bind a grant to.
    const stub = createStubProviderApi();
    const d = await connect(stub, { refreshToken: "RT" });
    const out2 = (await d.execute(TRY_DELETE_THEN_WRITE)) as Array<Record<string, unknown>>;
    expect(out2[0]).toEqual({ thrown: unavailableMessage("deleteThing") });
    expect(d.sent).toEqual([]);
    expect(d.dialogs).toEqual([]);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    expect(stub.callsOf("redeemGrant")).toHaveLength(0);
    await d.close();
  });
});
