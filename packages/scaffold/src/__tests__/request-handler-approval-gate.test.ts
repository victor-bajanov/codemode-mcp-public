// packages/scaffold/src/__tests__/request-handler-approval-gate.test.ts
//
// The approval gate in `handleUpstreamRequest` (Papers Please phase 2, plan
// Card 4, Behaviour 1-5, 11, 13-15).
//
// Attacker: sandbox code (a prompt-injected model) that wants a gated
//   operation executed without the user's out-of-band approval, or executed
//   with different bytes from the ones the user approved.
// Control: with an approval gate every `elicit` decision goes to Papers
//   Please (never the form dialog); without a redeemed once-grant bound to
//   both digests nothing is sent; a pending/refused outcome resolves to a
//   fixed envelope and stops the run; every gate failure denies with fixed
//   text. Without a gate, today's path runs unchanged (the other suites).

import { describe, it, expect, vi, afterEach } from "vitest";
import { approvalRef, LIMITS } from "@papers-please/contract";
import { approvalDigestFields, handleUpstreamRequest, type UpstreamCtx, type HandleArgs } from "../request-handler";
import { ToolError, MAX_DIALOG_QUERY_PAIRS } from "../elicit";
import { APPROVAL_RUN_STOPPED_CODE } from "../run-guard";
import {
  approvalGate,
  displayDigestHex,
  requestDigestHex,
  unavailableMessage,
  type ApprovalGate,
  type Caller,
} from "../approval";
import { createStubProviderApi, type StubProviderApi } from "../approval/testing/stub-provider-api";
import {
  APPROVAL_PENDING_MESSAGE,
  APPROVAL_NOT_NOTIFIED_SENTENCE,
  APPROVAL_REFUSAL_MESSAGES,
  APPROVAL_ONE_PER_RUN_MESSAGE,
} from "../request-handler";
import { mintFileHandle, mintToken } from "../staging/tokens";
import type { OpenStagedResult, StagedRef } from "../staging/staged-file";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { InspectRequest, SurfaceReview, UpstreamLookup } from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const ok = { "200": { description: "OK" } };
const idParam = [{ name: "id", in: "path", required: true, schema: { type: "string" } }];
const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://api.example.com" }],
  paths: {
    "/gated": {
      post: {
        operationId: "gatedOp",
        parameters: [{ name: "mode", in: "query", schema: { type: "string" } }],
        requestBody: json,
        responses: ok,
      },
    },
    "/t1": { post: { operationId: "t1Op", summary: "Do the T1 thing", requestBody: json, responses: ok } },
    "/nosum": { post: { operationId: "noSummary", requestBody: json, responses: ok } },
    "/things/{id}": { delete: { operationId: "hookOp", parameters: idParam, responses: ok } },
    "/state/{id}": { get: { operationId: "readState", parameters: idParam, responses: ok } },
    "/w": { post: { operationId: "writeW", requestBody: json, responses: ok } },
    "/r": { get: { operationId: "readR", responses: ok } },
    "/escalate": { post: { operationId: "escalated", requestBody: json, responses: ok } },
    "/raw": {
      post: {
        operationId: "rawOp",
        requestBody: { content: { "application/octet-stream": { schema: { type: "string" } } } },
        responses: ok,
      },
    },
    "/upload": {
      post: {
        operationId: "uploadOp",
        requestBody: { content: { "application/octet-stream": { schema: { type: "string" } } } },
        responses: ok,
      },
    },
    "/many-query": {
      post: {
        operationId: "manyQuery",
        parameters: Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => ({
          name: `q${i}`,
          in: "query",
          schema: { type: "string" },
        })),
        requestBody: json,
        responses: ok,
      },
    },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

/** What `GET /state/{id}` answers (the upstream state the hook reads). */
let upstreamState = "ACTIVE";

const SR: SurfaceReview = {
  gatedOp: {
    decision: "elicit",
    category: "irreversible",
    approval: { describe: "Delete the widget" },
  },
  t1Op: { decision: "elicit", category: "persistent_state", approval: { tier: 1 } },
  noSummary: { decision: "elicit", category: "persistent_state" },
  hookOp: {
    decision: "elicit",
    category: "irreversible",
    approval: { describe: "Delete thing {target}", target: (req) => ({ kind: "thing", value: req.pathParams?.["id"] ?? "" }) },
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async (req: InspectRequest, lookup: UpstreamLookup) => {
      const r = await lookup.get(`/state/${encodeURIComponent(req.pathParams?.["id"] ?? "")}`);
      return { decision: "allow", summary: { State: String((r.body as { state?: unknown }).state) } };
    },
  },
  readState: { decision: "allow", category: "standard_read" },
  writeW: { decision: "allow", category: "standard_write" },
  readR: { decision: "allow", category: "standard_read" },
  escalated: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({ decision: "elicit", category: "external_data_flow", reason: "escalated" }),
  },
  rawOp: { decision: "elicit", category: "persistent_state", inspect: () => ({ decision: "allow" }) },
  manyQuery: { decision: "elicit", category: "persistent_state" },
  uploadOp: { decision: "elicit", category: "external_data_flow", acceptsStaged: true },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

interface HarnessOpts {
  canAsk?: boolean;
  stub?: StubProviderApi;
  caller?: Caller | null;
  extra?: Partial<HandleArgs<Record<string, unknown>>>;
  /** Set false to omit the gate entirely (today's path). */
  withGate?: boolean;
  fetchStatus?: number;
  fetchThrows?: boolean;
}

function harness(opts: HarnessOpts = {}) {
  const streamed: string[] = [];
  const fetchSpy = vi.fn<typeof fetch>(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(typeof url === "string" ? url : url.toString());
    if (u.pathname.startsWith("/state/")) {
      return new Response(JSON.stringify({ state: upstreamState }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (opts.fetchThrows) throw new TypeError("network down");
    const b = init?.body;
    if (b instanceof ReadableStream) {
      const chunks: number[] = [];
      const reader = (b as ReadableStream<Uint8Array>).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(...value);
      }
      streamed.push(new TextDecoder().decode(new Uint8Array(chunks)));
    }
    return new Response(JSON.stringify({ ok: u.pathname }), {
      status: opts.fetchStatus ?? 200,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const elicitInput = vi.fn(async () => ({ action: "accept", content: { confirm: true } }));
  const mint = vi.fn(async () => "AT-x");
  const server = {
    server: {
      getClientCapabilities: () => (opts.canAsk === false ? {} : { elicitation: {} }),
      elicitInput,
    },
  };
  const stub = opts.stub ?? createStubProviderApi();
  const gate: ApprovalGate | undefined =
    opts.withGate === false ? undefined : approvalGate(stub, { caller: opts.caller === undefined ? CALLER : opts.caller });
  const created: Array<[string, string, string, string]> = [];
  const memory = new Map<string, { approvalId: string; displayDigest: string }>();
  const waited: Promise<unknown>[] = [];
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: server as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: { waitUntil: (p) => void waited.push(p) },
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: mint },
    },
    ...(gate
      ? {
          approvalGate: gate,
          providerName: "testprov",
          approvalSlot: () => true,
          onApprovalCreated: (id: string, action: string, rd: string, dd: string) => {
            created.push([id, action, rd, dd]);
            memory.set(rd, { approvalId: id, displayDigest: dd });
          },
          recallApproval: (rd: string) => memory.get(rd),
        }
      : {}),
  };
  const call = (ctx: UpstreamCtx, runKey?: object, extra?: Partial<HandleArgs<Record<string, unknown>>>) =>
    handleUpstreamRequest({
      ...base,
      ...opts.extra,
      ...extra,
      ctx,
      ...(runKey !== undefined ? { runKey } : {}),
    });
  return {
    call,
    streamed,
    stub,
    gate,
    created,
    fetchSpy,
    elicitInput,
    mint,
    settle: async () => {
      await Promise.all(waited);
      await new Promise((r) => setTimeout(r, 0));
      await Promise.all(waited);
    },
    upstream: () =>
      fetchSpy.mock.calls
        .map((c) => ({ url: new URL(String(c[0])), init: c[1] }))
        .filter((c) => !c.url.pathname.startsWith("/state/")),
    audit: () =>
      logSpy.mock.calls
        .map((c) => c[0])
        .filter((s: unknown): s is string => typeof s === "string" && s.startsWith("AUDIT "))
        .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
  };
}

const GATED: UpstreamCtx = { method: "POST", path: "/gated", body: { id: "w-1", note: "hello" } };

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  upstreamState = "ACTIVE";
});

type Envelope = {
  success: boolean;
  status: number;
  result: unknown;
  errors: Array<{ code: string; message: string }>;
  approval?: Record<string, unknown>;
};

describe("approval gate: pending envelope", () => {
  it("a gated call without a grant resolves to the exact pending envelope; nothing is sent", async () => {
    const h = harness();
    const res = (await h.call(GATED, {})) as Envelope;
    const id = h.stub.lastApprovalId()!;
    expect(res).toEqual({
      success: false,
      status: 0,
      result: null,
      errors: [{ code: "approval_pending", message: APPROVAL_PENDING_MESSAGE }],
      approval: {
        status: "pending",
        approvalId: id,
        action: "Delete the widget",
        url: `https://approve.example.test/r/${id}`,
        expiresAt: h.stub.approvals.get(id)!.expiresAt,
        tier: 2,
      },
    });
    expect(APPROVAL_PENDING_MESSAGE).toBe(
      "This request needs the user's approval. Call the await_approval tool with approvalId, then send exactly the same request again.",
    );
    expect(h.upstream()).toEqual([]);
    expect(h.mint).not.toHaveBeenCalled();
    expect(h.elicitInput).not.toHaveBeenCalled();
  });

  it("the request sent to Papers Please is push, carries the capability, the digests and the display", async () => {
    const h = harness();
    await h.call(GATED, {});
    const [req] = h.stub.callsOf("requestApproval") as Array<Record<string, unknown>>;
    expect(req!.channel).toBe("push");
    expect(req!.capability).toBe("testprov:gatedOp");
    expect(req!.category).toBe("irreversible");
    expect(req!.target).toEqual({ kind: "path", value: "/gated" });
    expect(req!.tier).toBe(2);
    expect(req!.grant).toBe("once");
    expect(req!.caller).toEqual(CALLER);
    expect(req!).not.toHaveProperty("reason");
    const display = req!.display as Record<string, unknown>;
    expect(display.requestLine).toBe("POST /gated");
    expect(req!.displayDigest).toBe(await displayDigestHex(display as never, "Delete the widget"));
    // requestDigest is over JSON.stringify(body), the exact bytes sent.
    expect(req!.requestDigest).toBe(
      await requestDigestHex({
        deployment: "test-dep",
        operationId: "gatedOp",
        method: "POST",
        path: "/gated",
        query: {},
        contentType: "application/json",
        body: { kind: "json", text: JSON.stringify(GATED.body) },
      }),
    );
  });

  it("audits the pending line: decision elicit, approval state/ref/tier/channel/notified, no url, no display", async () => {
    const h = harness();
    await h.call(GATED, {});
    const id = h.stub.lastApprovalId()!;
    const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "pending")!;
    expect(line).toMatchObject({
      decision: "elicit",
      operationId: "gatedOp",
      approval: { state: "pending", ref: await approvalRef(id), tier: 2, channel: "push", notified: 1 },
    });
    expect(line).not.toHaveProperty("elicitationOutcome");
    expect(JSON.stringify(line)).not.toContain("approve.example.test");
    expect(JSON.stringify(line)).not.toContain(id);
    expect(JSON.stringify(line)).not.toContain("Delete the widget");
  });

  it("onApprovalCreated receives the id, action and both digests", async () => {
    const h = harness();
    await h.call(GATED, {});
    const [req] = h.stub.callsOf("requestApproval") as Array<Record<string, string>>;
    expect(h.created).toEqual([[h.stub.lastApprovalId()!, "Delete the widget", req!.requestDigest, req!.displayDigest]]);
  });

  it("notified: 0 appends the fixed sentence and audits notified 0", async () => {
    const h = harness({ stub: createStubProviderApi({ notified: 0 }) });
    const res = (await h.call(GATED, {})) as Envelope;
    expect(APPROVAL_NOT_NOTIFIED_SENTENCE).toBe(
      "No device was notified; ask the user to open the approval page at `url`.",
    );
    expect(res.errors[0]!.message).toBe(`${APPROVAL_PENDING_MESSAGE} ${APPROVAL_NOT_NOTIFIED_SENTENCE}`);
    const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "pending")!;
    expect((line.approval as { notified: number }).notified).toBe(0);
  });

  it("action falls back to the spec summary, then to `Requires approval: <op>`", async () => {
    const h = harness();
    const a = (await h.call({ method: "POST", path: "/t1", body: { a: 1 } }, {})) as Envelope;
    expect(a.approval!.action).toBe("Do the T1 thing");
    const b = (await h.call({ method: "POST", path: "/nosum", body: { a: 1 } }, {})) as Envelope;
    expect(b.approval!.action).toBe("Requires approval: noSummary");
  });
});

describe("approval gate: replay", () => {
  it("the same request after approval is granted: sent once, reportOutcome executed, granted audited with the same ref", async () => {
    const h = harness();
    await h.call(GATED, {});
    const id = h.stub.lastApprovalId()!;
    h.stub.approve(id);
    const res = (await h.call(GATED, {})) as { success: boolean; status: number };
    expect(res).toMatchObject({ success: true, status: 200 });
    const sent = h.upstream();
    expect(sent).toHaveLength(1);
    // The bytes sent are the bytes digested.
    expect(sent[0]!.init?.body).toBe(JSON.stringify(GATED.body));
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([
      { caller: CALLER, grantId: expect.any(String), outcome: "executed", upstreamStatus: 200 },
    ]);
    const granted = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "granted")!;
    expect(granted).toMatchObject({ decision: "elicit", approval: { state: "granted", ref: await approvalRef(id) } });
    expect(granted).not.toHaveProperty("elicitationOutcome");
    expect(h.stub.callsOf("requestApproval")).toHaveLength(1);
    // The once-grant is consumed: a third send asks again.
    const again = (await h.call(GATED, {})) as Envelope;
    expect(again.errors[0]!.code).toBe("approval_pending");
    expect(h.upstream()).toHaveLength(1);
  });

  // CR finding 4: `executed` means "the request was dispatched", mirroring
  // the run guard's `sentEarlier` (recorded at dispatch, status 0 = may have
  // changed state). Only a pre-dispatch failure is `failed`.
  it("an upstream 4xx/5xx reports executed with the status (the bytes reached upstream)", async () => {
    const h = harness({ fetchStatus: 500 });
    await h.call(GATED, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    await h.call(GATED, {});
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([
      { caller: CALLER, grantId: expect.any(String), outcome: "executed", upstreamStatus: 500 },
    ]);
  });

  it("a fetch that throws after dispatch reports executed without a status", async () => {
    const h = harness({ fetchThrows: true });
    await h.call(GATED, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    await expect(h.call(GATED, {})).rejects.toThrow();
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([
      { caller: CALLER, grantId: expect.any(String), outcome: "executed" },
    ]);
  });

  it("a call without a run key reports executed after dispatch too (no run guard)", async () => {
    // secrev-cr M3: `dispatched` is set whether or not the run has a guard.
    const h = harness({ fetchThrows: true });
    await h.call(GATED);
    h.stub.approve(h.stub.lastApprovalId()!);
    await expect(h.call(GATED)).rejects.toThrow();
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([
      { caller: CALLER, grantId: expect.any(String), outcome: "executed" },
    ]);
  });

  it("a token mint failure after the grant reports failed", async () => {
    const h = harness();
    await h.call(GATED, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    h.mint.mockRejectedValueOnce(new Error("mint down"));
    await expect(h.call(GATED, {})).rejects.toThrow("mint down");
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([{ caller: CALLER, grantId: expect.any(String), outcome: "failed" }]);
    expect(h.upstream()).toHaveLength(0);
  });

  it("one changed body byte: a new pending, nothing sent", async () => {
    const h = harness();
    await h.call(GATED, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    const res = (await h.call({ ...GATED, body: { id: "w-1", note: "hellp" } }, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.upstream()).toHaveLength(0);
    expect(h.stub.callsOf("requestApproval")).toHaveLength(2);
  });

  it("a changed query value: a new pending, nothing sent", async () => {
    const h = harness();
    await h.call({ ...GATED, query: { mode: "a" } }, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    const res = (await h.call({ ...GATED, query: { mode: "b" } }, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.upstream()).toHaveLength(0);
  });

  it("changed upstream facts (inspectUpstream): a new pending, grant-display-changed audited, nothing sent", async () => {
    const h = harness();
    const DEL: UpstreamCtx = { method: "DELETE", path: "/things/t-9" };
    const first = (await h.call(DEL, {})) as Envelope;
    expect(first.approval!.action).toBe("Delete thing t-9");
    const [req] = h.stub.callsOf("requestApproval") as Array<{ target: unknown; display: { facts: unknown } }>;
    expect(req!.target).toEqual({ kind: "thing", value: "t-9" });
    expect(req!.display.facts).toMatchObject({ State: "ACTIVE" });
    h.stub.approve(h.stub.lastApprovalId()!);
    upstreamState = "ARCHIVED";
    const res = (await h.call(DEL, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.upstream()).toHaveLength(0);
    const lines = h.audit().filter((a) => (a.approval as { state?: string } | undefined)?.state === "pending");
    expect(lines).toHaveLength(2);
    expect(lines[0]).not.toHaveProperty("reason", "grant-display-changed");
    expect(lines[1]).toMatchObject({ reason: "grant-display-changed" });
  });

  it("an inspector-escalated elicit goes through the gate too", async () => {
    const h = harness();
    const res = (await h.call({ method: "POST", path: "/escalate", body: { x: 1 } }, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.upstream()).toHaveLength(0);
  });
});

describe("approval gate: refusal outcomes", () => {
  const cases: Array<[string, Record<string, unknown>, string, Record<string, unknown>]> = [
    [
      "link_required",
      { status: "link_required", linkUrl: "https://approve.example.test/link", userCode: "ABCD-EFGH", expiresAt: "2026-11-23T10:00:00Z" },
      "approval_link_required",
      { status: "link_required", linkUrl: "https://approve.example.test/link", userCode: "ABCD-EFGH", expiresAt: "2026-11-23T10:00:00Z" },
    ],
    [
      "not_enrolled",
      { status: "not_enrolled", enrolUrl: "https://approve.example.test/enrol" },
      "approval_not_enrolled",
      { status: "not_enrolled", enrolUrl: "https://approve.example.test/enrol" },
    ],
    [
      "cooling_down",
      { status: "cooling_down", retryAfterSeconds: 60 },
      "approval_cooling_down",
      { status: "cooling_down", retryAfterSeconds: 60 },
    ],
    [
      "rate_limited",
      { status: "rate_limited", retryAfterSeconds: 30 },
      "approval_rate_limited",
      { status: "rate_limited", retryAfterSeconds: 30 },
    ],
    [
      "session_locked",
      { status: "session_locked", retryAfterSeconds: 900 },
      "approval_session_locked",
      { status: "session_locked", retryAfterSeconds: 900 },
    ],
  ];
  for (const [name, result, code, approval] of cases) {
    it(`${name} → ${code} with its approval object; nothing sent; run stopped; audited refused`, async () => {
      const h = harness();
      h.stub.script("requestApproval", { returns: { ...result, extra: "dropped" } });
      const K = {};
      const res = (await h.call(GATED, K)) as Envelope;
      expect(res).toEqual({
        success: false,
        status: 0,
        result: null,
        errors: [{ code, message: APPROVAL_REFUSAL_MESSAGES[code as keyof typeof APPROVAL_REFUSAL_MESSAGES] }],
        approval,
      });
      expect(h.upstream()).toHaveLength(0);
      const after = (await h.call({ method: "POST", path: "/w", body: {} }, K)) as Envelope;
      expect(after.errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
      const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "refused")!;
      expect(line).toMatchObject({ decision: "elicit", reason: code });
      expect(JSON.stringify(line)).not.toContain("example.test");
    });
  }

  it("the refusal messages are fixed text", () => {
    expect(APPROVAL_REFUSAL_MESSAGES).toEqual({
      approval_link_required:
        "This request needs the user's approval, but their account is not linked to an approval device yet. Give the user approval.linkUrl and approval.userCode to link it, then send the request again.",
      approval_not_enrolled:
        "This request needs the user's approval, but they have no approval device set up. Give the user approval.enrolUrl to set one up, then send the request again.",
      approval_cooling_down:
        "Not sent: the user recently declined a request like this. Tell the user; do not send it again before approval.retryAfterSeconds have passed.",
      approval_rate_limited:
        "Not sent: too many approval requests. Tell the user; do not retry before approval.retryAfterSeconds have passed.",
      approval_session_locked:
        "Not sent: approval requests from this session are locked. Tell the user; do not retry before approval.retryAfterSeconds have passed.",
    });
    expect(APPROVAL_ONE_PER_RUN_MESSAGE).toBe(
      "Not sent: this run has already asked for an approval. Put each operation that needs approval in its own execute call, and send this request again once the earlier approval is settled.",
    );
  });

  it("approvalSlot false → approval_one_per_run, no approval object, no requestApproval, run stopped", async () => {
    const h = harness();
    const K = {};
    const res = (await h.call(GATED, K, { approvalSlot: () => false })) as Envelope;
    expect(res).toEqual({
      success: false,
      status: 0,
      result: null,
      errors: [{ code: "approval_one_per_run", message: APPROVAL_ONE_PER_RUN_MESSAGE }],
    });
    expect(h.stub.callsOf("requestApproval")).toHaveLength(0);
    expect(h.stub.callsOf("redeemGrant")).toHaveLength(1);
    const after = (await h.call({ method: "POST", path: "/w", body: {} }, K)) as Envelope;
    expect(after.errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
    const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "one-per-run");
    expect(line).toMatchObject({ decision: "elicit" });
  });

  // secrev-c6 #1: a gate without a slot fails closed in the gate itself.
  it("no approvalSlot with a gate: a call that would create an approval is denied with fixed text; nothing requested or sent", async () => {
    const h = harness();
    const K = {};
    const err = await h.call(GATED, K, { approvalSlot: undefined } as never).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.stub.callsOf("requestApproval")).toHaveLength(0);
    expect(h.upstream()).toEqual([]);
    const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "unavailable");
    expect(line).toMatchObject({ reason: "approval-config-invalid" });
  });

  it("approvalSlot is not consulted when a grant is redeemed", async () => {
    const h = harness();
    await h.call(GATED, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    const slot = vi.fn(() => false);
    const res = await h.call(GATED, {}, { approvalSlot: slot });
    expect(res).toMatchObject({ success: true });
    expect(slot).not.toHaveBeenCalled();
  });

  it("pending stops the run: a later write gets approval_run_stopped; a read still goes", async () => {
    const h = harness();
    const K = {};
    expect(((await h.call(GATED, K)) as Envelope).errors[0]!.code).toBe("approval_pending");
    const w = (await h.call({ method: "POST", path: "/w", body: {} }, K)) as Envelope & { sentEarlier: unknown[] };
    expect(w.errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
    expect(await h.call({ method: "GET", path: "/r" }, K)).toMatchObject({ success: true });
    expect(h.upstream().map((c) => c.url.pathname)).toEqual(["/r"]);
  });
});

describe("approval gate: fails closed", () => {
  const failures: Array<[string, (s: StubProviderApi) => void, string | undefined]> = [
    ["redeemGrant throws", (s) => s.script("redeemGrant", { throws: new Error("boom secret text") }), undefined],
    ["requestApproval throws", (s) => s.script("requestApproval", { throws: new Error("boom secret text") }), undefined],
    [
      "registry mismatch",
      (s) => s.script("requestApproval", { throws: new Error("papers-please: registry_mismatch") }),
      "provider-registry-mismatch",
    ],
    ["unknown status", (s) => s.script("requestApproval", { returns: { status: "granted_now" } }), undefined],
    ["hello out of range", (s) => { s.helloResult = { contract: 5, minContract: 5, features: [] }; }, "approval-contract-mismatch"],
    ["pending with a different action", (s) => s.script("requestApproval", {
      impl: (r) => ({ status: "pending", approvalId: "x".repeat(22), action: "Something else", expiresAt: "2026-11-23T10:00:00Z", tier: 2, url: "https://a.test/r", notified: 1 }),
    }), undefined],
  ];
  for (const [name, setup, reason] of failures) {
    it(`${name} → ToolError with fixed text, nothing sent, run stopped, audited unavailable`, async () => {
      const stub = createStubProviderApi();
      setup(stub);
      const h = harness({ stub });
      const K = {};
      const err = await h.call(GATED, K).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ToolError);
      expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
      expect(unavailableMessage("gatedOp")).toBe("Operation gatedOp requires approval; the approval service is unavailable");
      expect(h.upstream()).toHaveLength(0);
      expect(h.mint).not.toHaveBeenCalled();
      expect(h.elicitInput).not.toHaveBeenCalled();
      const after = (await h.call({ method: "POST", path: "/w", body: {} }, K)) as Envelope;
      expect(after.errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
      const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "unavailable")!;
      expect(line).toMatchObject({ decision: "elicit", operationId: "gatedOp" });
      if (reason) expect(line.reason).toBe(reason);
      else expect(line).not.toHaveProperty("reason");
      expect(JSON.stringify(h.audit())).not.toContain("boom secret text");
    });
  }

  it("a gate that hangs past 3 s denies", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const stub = createStubProviderApi();
    stub.script("redeemGrant", { hang: true });
    const h = harness({ stub });
    let settled = false;
    const p = h.call(GATED, {}).catch((e: unknown) => e).finally(() => { settled = true; });
    // The digests (WebCrypto) settle on real time; once redeemGrant is in
    // flight the gate's 3 s race is armed.
    while (stub.callsOf("redeemGrant").length === 0) await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(2_900);
    expect(settled).toBe(false);
    await vi.advanceTimersByTimeAsync(200);
    const err = await p;
    expect(err).toBeInstanceOf(ToolError);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.upstream()).toHaveLength(0);
  });

  it("no principal → deny with reason no-principal", async () => {
    const h = harness({ caller: null });
    const err = await h.call(GATED, {}).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    const line = h.audit().find((a) => (a.approval as { state?: string } | undefined)?.state === "unavailable")!;
    expect(line.reason).toBe("no-principal");
    expect(h.stub.calls).toHaveLength(0);
  });

  it("a gate with an empty provider name denies before any RPC", async () => {
    const h = harness({ extra: { providerName: "" } });
    const err = await h.call(GATED, {}).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.stub.calls).toHaveLength(0);
  });

  it("a target extractor that throws denies with fixed text", async () => {
    const h = harness({
      extra: {
        surfaceReview: {
          ...SR,
          gatedOp: { ...SR["gatedOp"]!, approval: { target: () => { throw new Error("extractor secret"); } } },
        },
      },
    });
    const err = await h.call(GATED, {}).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.stub.callsOf("requestApproval")).toHaveLength(0);
    expect(JSON.stringify(h.audit())).not.toContain("extractor secret");
  });

  it("a renderer that throws denies with fixed text and stops the run", async () => {
    const h = harness({
      extra: {
        surfaceReview: { ...SR, gatedOp: { ...SR["gatedOp"]!, elicit: () => { throw new Error("renderer secret"); } } },
      },
    });
    const K = {};
    const err = await h.call(GATED, K).catch((e: unknown) => e);
    expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    expect(h.stub.calls).toHaveLength(0);
    expect(((await h.call({ method: "POST", path: "/w", body: {} }, K)) as Envelope).errors[0]!.code).toBe(
      APPROVAL_RUN_STOPPED_CODE,
    );
  });

  it("an onApprovalCreated that throws still returns the pending envelope", async () => {
    const h = harness();
    const res = (await h.call(GATED, {}, { onApprovalCreated: () => { throw new Error("x"); } })) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
  });
});

describe("approval gate: the form dialog is never used with a gate", () => {
  it("a client that cannot elicit still reaches the gate on an inspectUpstream op (C1 positive path)", async () => {
    const h = harness({ canAsk: false });
    const res = (await h.call({ method: "DELETE", path: "/things/t-1" }, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.audit().some((a) => a.elicitationOutcome === "unsupported")).toBe(false);
  });

  it("a client that cannot elicit reaches the gate on a static elicit op", async () => {
    const h = harness({ canAsk: false });
    const res = (await h.call(GATED, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
  });

  it("a T1 entry with a form-capable client goes to push, never elicitInput (C5)", async () => {
    const h = harness({ canAsk: true });
    const res = (await h.call({ method: "POST", path: "/t1", body: { a: 1 } }, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(res.approval!.tier).toBe(1);
    expect(h.elicitInput).not.toHaveBeenCalled();
    const [req] = h.stub.callsOf("requestApproval") as Array<{ channel: string; tier: number }>;
    expect(req).toMatchObject({ channel: "push", tier: 1 });
  });

  it("requestMeta declaring form does not change the decision (log only)", async () => {
    const h = harness({ canAsk: false });
    const res = (await h.call(GATED, {}, {
      requestMeta: { "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } } },
    })) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.elicitInput).not.toHaveBeenCalled();
  });
});

describe("approval gate: pre-dialog refusals and digests", () => {
  it("too many query pairs is refused before any gate call (unchanged)", async () => {
    const h = harness();
    const query = Object.fromEntries(Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => [`q${i}`, "v"]));
    const err = await h.call({ method: "POST", path: "/many-query", body: {}, query }, {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as Error).message).toContain("at most 16 can be shown in the approval dialog");
    expect(h.stub.calls).toHaveLength(0);
  });

  it("raw bytes on an inspected op: digest over the exact bytes sent; replay sends those bytes", async () => {
    const h = harness();
    const RAW: UpstreamCtx = { method: "POST", path: "/raw", bodyBase64: btoa("abc\u0001"), contentType: "application/octet-stream" };
    await h.call(RAW, {});
    const [req] = h.stub.callsOf("requestApproval") as Array<{ requestDigest: string }>;
    expect(req!.requestDigest).toBe(
      await requestDigestHex({
        deployment: "test-dep",
        operationId: "rawOp",
        method: "POST",
        path: "/raw",
        query: {},
        contentType: "application/octet-stream",
        body: { kind: "raw", bytes: new TextEncoder().encode("abc\u0001") },
      }),
    );
    h.stub.approve(h.stub.lastApprovalId()!);
    await h.call(RAW, {});
    const sent = h.upstream();
    expect(sent).toHaveLength(1);
    expect(Array.from(sent[0]!.init!.body as Uint8Array)).toEqual([97, 98, 99, 1]);
  });

  it("inline multipart on an inspected op: digest is boundary-free (multipart/form-data, per part)", async () => {
    const h = harness();
    const MP: UpstreamCtx = {
      method: "POST",
      path: "/raw",
      multipart: [{ name: "f", filename: "a.txt", value: "hello" }],
    };
    await h.call(MP, {});
    const [req] = h.stub.callsOf("requestApproval") as Array<{ requestDigest: string }>;
    expect(req!.requestDigest).toBe(
      await requestDigestHex({
        deployment: "test-dep",
        operationId: "rawOp",
        method: "POST",
        path: "/raw",
        query: {},
        body: { kind: "multipart", parts: [{ name: "f", filename: "a.txt", contentType: "text/plain", value: "hello" }] },
      }),
    );
    // A second identical request (new random boundary) is the same digest: replay is granted.
    h.stub.approve(h.stub.lastApprovalId()!);
    expect(await h.call(MP, {})).toMatchObject({ success: true });
  });

  it("the display's requestLine and query come from what is sent", async () => {
    const h = harness();
    await h.call({ ...GATED, query: { mode: "x&y" } }, {});
    const [req] = h.stub.callsOf("requestApproval") as Array<{ display: { requestLine: string; query: string } }>;
    expect(req!.display.requestLine).toBe("POST /gated");
    expect(req!.display.query).toBe('mode="x%26y"');
  });

  it("the action never exceeds LIMITS.action", async () => {
    const h = harness({
      extra: { surfaceReview: { ...SR, gatedOp: { ...SR["gatedOp"]!, approval: { describe: "x".repeat(400) } } } },
    });
    const res = (await h.call(GATED, {})) as Envelope;
    expect((res.approval!.action as string).length).toBeLessThanOrEqual(LIMITS.action);
  });
});

describe("no gate: today's path", () => {
  it("a form-capable client gets the form dialog; no gate field is read", async () => {
    const h = harness({ withGate: false });
    const res = await h.call(GATED, {});
    expect(res).toMatchObject({ success: true });
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
  });

  it("a client that cannot elicit is refused unsupported, as today", async () => {
    const h = harness({ withGate: false, canAsk: false });
    const err = await h.call({ method: "DELETE", path: "/things/t-1" }, {}).catch((e: unknown) => e);
    expect((err as Error).message).toBe("Operation hookOp requires user approval; outcome: unsupported");
  });
});

/** Two staged files whose audit `fileRef`, length and content type are equal
 *  (a 48-bit `fileRef` collision, finding 1) but whose handles and bytes differ. */
function stagedPair() {
  const a: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
  const b: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
  const content = new Map([[a.file_handle, "AAA"], [b.file_handle, "BBB"]]);
  const openStaged = async (ref: StagedRef): Promise<OpenStagedResult> => {
    const text = content.get(ref.file_handle);
    if (text === undefined) return { ok: false, status: 403, message: "no such file" };
    return {
      ok: true,
      file: {
        meta: { byteLength: 3, contentType: "text/plain", filename: "f.txt", fileRef: "aaaaaaaaaaaa" },
        readBlocks: async (onBlock) => {
          await onBlock(new TextEncoder().encode(text), 0);
        },
      },
    };
  };
  return { a, b, openStaged };
}

describe("approval gate: staged files are bound by handle, not by the audit fileRef", () => {
  const composedCtx = (ref: StagedRef): UpstreamCtx => ({
    method: "POST",
    path: "/upload",
    contentType: "text/plain",
    composed: { segments: [{ staged: ref, encoding: "identity" }] },
  });
  const multipartCtx = (ref: StagedRef): UpstreamCtx => ({
    method: "POST",
    path: "/upload",
    multipart: [{ name: "meta", value: "x" }, { name: "file", staged: ref }],
  });

  for (const [kind, build] of [["composed", composedCtx], ["staged multipart", multipartCtx]] as const) {
    it(`${kind}: pending, granted on replay with the same file, a new pending with another file of equal fileRef/length/type`, async () => {
      const { a, b, openStaged } = stagedPair();
      const h = harness({ extra: { openStaged } });
      expect(((await h.call(build(a), {})) as Envelope).errors[0]!.code).toBe("approval_pending");
      h.stub.approve(h.stub.lastApprovalId()!);
      expect(await h.call(build(a), {})).toMatchObject({ success: true });
      expect(h.streamed).toHaveLength(1);
      expect(h.streamed[0]).toContain("AAA");

      // Approve A again, then replay with B: the grant must not redeem.
      await h.call(build(a), {});
      h.stub.approve(h.stub.lastApprovalId()!);
      const res = (await h.call(build(b), {})) as Envelope;
      expect(res.errors[0]!.code).toBe("approval_pending");
      expect(h.streamed).toHaveLength(1);
      const reqs = h.stub.callsOf("requestApproval") as Array<{ requestDigest: string }>;
      expect(reqs.at(-1)!.requestDigest).not.toBe(reqs[0]!.requestDigest);
      // The handle (and its full hash) never reaches the audit or the envelope.
      const logged = JSON.stringify(h.audit()) + JSON.stringify(res);
      expect(logged).not.toContain(a.file_handle);
      expect(logged).not.toContain(b.file_handle);
      expect(logged).not.toContain(await sha256Hex(b.file_handle));
    });
  }

  it("composed: a send that fails after dispatch reports executed (secrev-cr M8, CR finding 4)", async () => {
    const { a, openStaged } = stagedPair();
    const h = harness({ extra: { openStaged }, fetchThrows: true });
    expect(((await h.call(composedCtx(a), {})) as Envelope).errors[0]!.code).toBe("approval_pending");
    h.stub.approve(h.stub.lastApprovalId()!);
    await expect(h.call(composedCtx(a), {})).rejects.toThrow();
    await h.settle();
    expect(h.stub.callsOf("reportOutcome")).toEqual([
      { caller: CALLER, grantId: expect.any(String), outcome: "executed" },
    ]);
  });

  it("a staged-metadata mismatch makes the digest fields throw (the gate then denies)", () => {
    const ref: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
    const meta = { byteLength: 3, contentType: "text/plain", filename: null, fileRef: "aaaaaaaaaaaa" };
    const base = { deployment: "d", operationId: "o", method: "POST", path: "/upload", query: undefined };
    const handles = new Map([[ref.file_handle, "f".repeat(64)]]);
    const extraMeta = {
      kind: "composed" as const,
      segments: [{ kind: "staged" as const, ref, encoding: "identity" as const, index: 0 }],
      files: [],
      metas: [meta, meta],
      contentType: "text/plain",
      length: 3,
    };
    expect(() =>
      approvalDigestFields({ ...base, sendEff: extraMeta, marshalled: { bodyToSend: undefined, contentType: "text/plain" }, handleDigests: handles }),
    ).toThrow();
    const missingMeta = {
      ...extraMeta,
      metas: [],
      multipartParts: [{ name: "file", staged: ref }],
    };
    expect(() =>
      approvalDigestFields({ ...base, sendEff: missingMeta, marshalled: { bodyToSend: undefined, contentType: undefined }, handleDigests: handles }),
    ).toThrow();
    const unknownHandle = { ...extraMeta, metas: [meta] };
    expect(() =>
      approvalDigestFields({ ...base, sendEff: unknownHandle, marshalled: { bodyToSend: undefined, contentType: "text/plain" }, handleDigests: new Map() }),
    ).toThrow();
  });
});

async function sha256Hex(s: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
  return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
}
