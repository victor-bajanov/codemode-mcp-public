// packages/scaffold/src/__tests__/after-approved-write.test.ts
//
// `SurfaceReviewEntry.afterApprovedWrite`: a post-write check after an
// approved write (xero-approve-and-pay plan §10, "Fingerprint and post-write
// check").
//
// Problem: an upstream with no conditional update applies a write to
// whatever is stored when it lands. An approval binds what was read before
// it; an edit landing between that read and the write is applied unseen.
// Control: after an approved (in-band accepted or gate-granted) write that
// the upstream answered 2xx, the entry's hook may read (plain-allow GETs,
// at most four) and return warnings. The scaffold adds them to the envelope
// as `warnings` and writes one audit line. It can never change the
// envelope's status, success, result or errors, never turns a success into
// a failure, and never runs on any other path (allow, deny, pending,
// declined, non-2xx). A hook that throws, returns a malformed result, or
// whose lookup failed while it reported nothing yields a fixed "could not
// verify" warning with no hook or lookup text.

import { describe, it, expect, vi, afterEach } from "vitest";
import { handleUpstreamRequest, type UpstreamCtx, type HandleArgs } from "../request-handler";
import { approvalGate, type ApprovalGate, type Caller } from "../approval";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import { createStubProviderApi } from "../approval/testing/stub-provider-api";
import {
  afterApprovedWriteProblems,
  AFTER_WRITE_UNVERIFIED_WARNING,
} from "../testing";
import { AFTER_WRITE_TIMEOUT_MS, runAfterApprovedWrite } from "../after-approved-write";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type {
  AfterApprovedWriteResult,
  ApprovedWrite,
  InspectRequest,
  InspectResult,
  SurfaceReview,
  UpstreamLookup,
} from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const ok = { "200": { description: "OK" } };
const idParam = [{ name: "id", in: "path", required: true, schema: { type: "string" } }];
const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://api.example.com" }],
  paths: {
    "/things/{id}": { get: { operationId: "getThing", parameters: idParam, responses: ok } },
    "/secret/{id}": { get: { operationId: "getSecret", parameters: idParam, responses: ok } },
    "/pay": { post: { operationId: "payOp", requestBody: json, responses: ok } },
    "/twin": { post: { operationId: "twinOp", requestBody: json, responses: ok } },
    "/checked": { post: { operationId: "checkedOp", requestBody: json, responses: ok } },
    "/raw": {
      post: {
        operationId: "rawOp",
        requestBody: { content: { "application/octet-stream": { schema: { type: "string" } } } },
        responses: ok,
      },
    },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

type Hook = (req: InspectRequest, approved: ApprovedWrite, lookup: UpstreamLookup) => Promise<AfterApprovedWriteResult | undefined>;
const hookCalls: Array<{ req: InspectRequest; approved: ApprovedWrite }> = [];
const WARN = "WARNING: the thing changed between approval and write";
const defaultHook: Hook = async (_req, _approved, lookup) => {
  const r = await lookup.get("/things/t-1");
  return r.status === 200 && (r.body as { same?: boolean }).same === true ? {} : { warnings: [WARN], reason: "thing-changed" };
};
let hook: Hook = defaultHook;
const after = (req: InspectRequest, approved: ApprovedWrite, lookup: UpstreamLookup) => {
  hookCalls.push({ req, approved });
  return hook(req, approved, lookup);
};
let syncResult: InspectResult = { decision: "elicit", category: "financial_legal", reason: "sync-elicit" };
let upstreamThing: { status: number; body: unknown } = { status: 200, body: { same: true } };
let writeStatus = 200;

const shown = async (): Promise<InspectResult> => ({
  decision: "elicit",
  category: "financial_legal",
  reason: "hook-elicit",
  summary: { payee: "Acme" },
  items: ["line one"],
});

const SR: SurfaceReview = {
  getThing: { decision: "allow", category: "standard_read" },
  getSecret: { decision: "deny", category: "credential_change", reasoning: "test" },
  payOp: {
    decision: "elicit",
    category: "financial_legal",
    approval: { describe: "Pay" },
    inspect: () => syncResult,
    inspectUpstream: shown,
    afterApprovedWrite: after,
  },
  // The same entry without the hook: the envelope baseline.
  twinOp: {
    decision: "elicit",
    category: "financial_legal",
    approval: { describe: "Pay" },
    inspect: () => syncResult,
    inspectUpstream: shown,
  },
  checkedOp: {
    decision: "allow",
    category: "standard_write",
    approval: { describe: "Checked" },
    inspect: () => syncResult,
    afterApprovedWrite: after,
  },
  rawOp: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "allow" }),
    afterApprovedWrite: after,
  },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

function harness(
  opts: { withGate?: boolean; accept?: boolean; extra?: Partial<HandleArgs<Record<string, unknown>>>; onWrite?: () => void } = {},
) {
  const fetchSpy = vi.fn<typeof fetch>(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(typeof url === "string" ? url : url.toString());
    if ((init?.method ?? "GET") === "GET") {
      if (u.pathname === "/things/boom") throw new TypeError("network down SECRET-LOOKUP-TEXT");
      return new Response(JSON.stringify(upstreamThing.body), {
        status: upstreamThing.status,
        headers: { "content-type": "application/json" },
      });
    }
    opts.onWrite?.();
    return new Response(JSON.stringify({ wrote: true }), {
      status: writeStatus,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const elicitInput = vi.fn(async () =>
    opts.accept === false ? { action: "decline" } : { action: "accept", content: { confirm: true } },
  );
  const server = { server: { getClientCapabilities: () => ({ elicitation: {} }), elicitInput } };
  const stub = createStubProviderApi();
  const gate: ApprovalGate | undefined = opts.withGate === false ? undefined : approvalGate(stub, { caller: CALLER });
  const memory = new Map<string, { approvalId: string; displayDigest: string }>();
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: server as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: {},
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: async () => "AT-x" },
    },
    ...(gate
      ? {
          approvalGate: gate,
          providerName: "testprov",
          approvalSlot: () => true,
          onApprovalCreated: (id: string, _a: string, rd: string, dd: string) => {
            memory.set(rd, { approvalId: id, displayDigest: dd });
          },
          recallApproval: (rd: string) => memory.get(rd),
        }
      : {}),
  };
  const call = (ctx: UpstreamCtx) => handleUpstreamRequest({ ...base, ...opts.extra, ctx, runKey: {} });
  const logs = () => logSpy.mock.calls.map((c) => String(c[0]));
  return {
    call,
    stub,
    elicitInput,
    logs,
    audit: () =>
      logs()
        .filter((s) => s.startsWith("AUDIT "))
        .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
    writes: () => fetchSpy.mock.calls.filter((c) => (c[1]?.method ?? "GET") !== "GET"),
    reads: () =>
      fetchSpy.mock.calls.filter((c) => (c[1]?.method ?? "GET") === "GET").map((c) => new URL(String(c[0])).pathname),
    /** Raise, approve, replay: the granted call's envelope. */
    async granted(ctx: UpstreamCtx) {
      const first = (await call(ctx)) as { errors: Array<{ code: string }> };
      expect(first.errors[0]!.code).toBe("approval_pending");
      stub.approve(stub.lastApprovalId()!);
      return (await call(ctx)) as Record<string, unknown>;
    },
  };
}

const PAY: UpstreamCtx = { method: "POST", path: "/pay", body: { id: "t-1", amount: 10 } };
const TWIN: UpstreamCtx = { method: "POST", path: "/twin", body: { id: "t-1", amount: 10 } };
const CHECKED: UpstreamCtx = { method: "POST", path: "/checked", body: { id: "t-1" } };
const HOOK_TEXT = "SECRET-HOOK-TEXT-9c1e";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  hookCalls.length = 0;
  hook = defaultHook;
  syncResult = { decision: "elicit", category: "financial_legal", reason: "sync-elicit" };
  upstreamThing = { status: 200, body: { same: true } };
  writeStatus = 200;
});

describe("afterApprovedWrite runs once after a granted write and only adds warnings", () => {
  it("granted, 2xx, no mismatch: the hook runs once after the write; the envelope is exactly the hookless one", async () => {
    const h = harness();
    const res = await h.granted(PAY);
    expect(hookCalls).toHaveLength(1);
    expect(h.writes()).toHaveLength(1);
    // The hook's read came after the write.
    expect(h.reads()).toEqual(["/things/t-1"]);
    const twin = await harness().granted(TWIN);
    expect(res).toEqual(twin);
    expect(res).not.toHaveProperty("warnings");
    expect(h.audit().some((a) => a.phase === "post-write")).toBe(false);
  });

  it("the hook gets the frozen request and what the user approved (summary and items)", async () => {
    const h = harness();
    await h.granted(PAY);
    const [{ req, approved }] = hookCalls as [{ req: InspectRequest; approved: ApprovedWrite }];
    expect(req.body).toEqual({ id: "t-1", amount: 10 });
    expect(Object.isFrozen(req)).toBe(true);
    expect(approved.summary).toEqual({ payee: "Acme" });
    expect(approved.items).toEqual(["line one"]);
    expect(Object.isFrozen(approved)).toBe(true);
  });

  it("a mismatch: the envelope gains `warnings` and nothing else changes; one post-write audit line", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const h = harness();
    const res = await h.granted(PAY);
    upstreamThing = { status: 200, body: { same: false } };
    const twin = await harness().granted(TWIN);
    expect(res).toEqual({ ...twin, warnings: [WARN] });
    expect(res.success).toBe(true);
    expect(res.status).toBe(200);
    const lines = h.audit().filter((a) => a.phase === "post-write");
    expect(lines).toEqual([
      expect.objectContaining({ operationId: "payOp", decision: "allow", reason: "thing-changed", upstreamStatus: 200 }),
    ]);
  });

  it("in band (no gate): an accepted dialog's write is checked too", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const h = harness({ withGate: false });
    const res = (await h.call(PAY)) as Record<string, unknown>;
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
    expect(hookCalls).toHaveLength(1);
    expect(res.warnings).toEqual([WARN]);
  });

  it("an allow entry escalated to elicit by its inspector is checked after the grant", async () => {
    const h = harness();
    const res = await h.granted(CHECKED);
    expect(hookCalls).toHaveLength(1);
    expect(res).not.toHaveProperty("warnings");
  });

  it("the hook cannot change status, success, result or errors (only `warnings` is read)", async () => {
    hook = async () =>
      ({ warnings: [WARN], status: 500, success: false, result: HOOK_TEXT, errors: [{ code: 1, message: HOOK_TEXT }] }) as never;
    const res = await harness().granted(PAY);
    const twin = await harness().granted(TWIN);
    expect(res).toEqual({ ...twin, warnings: [WARN] });
    expect(JSON.stringify(res)).not.toContain(HOOK_TEXT);
  });

  it("a `reason` that is not a short code is not audited (fixed fallback code)", async () => {
    hook = async () => ({ warnings: [WARN], reason: `${HOOK_TEXT} with spaces` });
    const h = harness();
    await h.granted(PAY);
    const line = h.audit().find((a) => a.phase === "post-write")!;
    expect(line.reason).toBe("post-write-warning");
    expect(h.logs().join("\n")).not.toContain(HOOK_TEXT);
  });
});

describe("afterApprovedWrite never runs on any other path", () => {
  it("raise (approval pending): not called, nothing written", async () => {
    const h = harness();
    const res = (await h.call(PAY)) as { errors: Array<{ code: string }> };
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(hookCalls).toEqual([]);
    expect(h.writes()).toEqual([]);
  });

  it("an allow entry whose inspector allows (no approval): not called", async () => {
    syncResult = { decision: "allow" };
    const h = harness();
    const res = (await h.call(CHECKED)) as { success: boolean };
    expect(res.success).toBe(true);
    expect(h.writes()).toHaveLength(1);
    expect(hookCalls).toEqual([]);
    expect(h.reads()).toEqual([]);
  });

  it("a denied request: not called", async () => {
    syncResult = { decision: "deny", reason: "no", message: "no" };
    const h = harness();
    await expect(h.call(PAY)).rejects.toThrow("no");
    expect(hookCalls).toEqual([]);
  });

  it("a declined in-band dialog: not called, nothing written", async () => {
    const h = harness({ withGate: false, accept: false });
    await expect(h.call(PAY)).rejects.toThrow();
    expect(hookCalls).toEqual([]);
    expect(h.writes()).toEqual([]);
  });

  it("an accepted write whose body is not JSON (raw bytes): not called", async () => {
    const h = harness({ withGate: false });
    const res = (await h.call({ method: "POST", path: "/raw", rawBody: true, body: "opaque-bytes", contentType: "application/octet-stream" })) as Record<string, unknown>;
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
    expect(h.writes()).toHaveLength(1);
    expect(res.success).toBe(true);
    expect(hookCalls).toEqual([]);
    expect(res).not.toHaveProperty("warnings");
  });

  it("a granted write the upstream refused (non-2xx): not called; the error envelope is unchanged", async () => {
    writeStatus = 400;
    const h = harness();
    const res = await h.granted(PAY);
    writeStatus = 400;
    const twin = await harness().granted(TWIN);
    expect(res).toEqual(twin);
    expect(res.success).toBe(false);
    expect(hookCalls).toEqual([]);
  });
});

describe("afterApprovedWrite fails loud, never closed", () => {
  const malformed: Array<[string, Hook]> = [
    [
      "a throwing hook",
      async () => {
        throw new Error(HOOK_TEXT);
      },
    ],
    ["a null result", async () => null as never],
    ["a string result", async () => HOOK_TEXT as never],
    ["warnings that are not an array", async () => ({ warnings: HOOK_TEXT }) as never],
    ["a non-string warning", async () => ({ warnings: [WARN, 1] }) as never],
    ["an empty warning", async () => ({ warnings: [""] }) as never],
    ["more than 5 warnings", async () => ({ warnings: Array.from({ length: 6 }, () => WARN) })],
    ["a warning over 1000 characters", async () => ({ warnings: ["x".repeat(1001)] })],
  ];
  for (const [what, h0] of malformed) {
    it(`${what}: success kept, one fixed "could not verify" warning, no hook text`, async () => {
      hook = h0;
      const h = harness();
      const res = await h.granted(PAY);
      expect(res.success).toBe(true);
      expect(res.status).toBe(200);
      expect(res.warnings).toEqual([AFTER_WRITE_UNVERIFIED_WARNING]);
      expect(AFTER_WRITE_UNVERIFIED_WARNING).toMatch(/could not verify/);
      expect(JSON.stringify(res)).not.toContain(HOOK_TEXT);
      expect(h.logs().join("\n")).not.toContain(HOOK_TEXT);
      expect(h.audit().filter((a) => a.phase === "post-write")).toEqual([
        expect.objectContaining({ reason: "post-write-check-failed" }),
      ]);
    });
  }

  it("a failed lookup the hook swallowed (reporting nothing) still warns \"could not verify\"", async () => {
    hook = async (_r, _a, lookup) => {
      try {
        await lookup.get("/things/boom");
      } catch {
        /* swallowed */
      }
      return {};
    };
    const res = await harness().granted(PAY);
    expect(res.warnings).toEqual([AFTER_WRITE_UNVERIFIED_WARNING]);
    expect(JSON.stringify(res)).not.toContain("SECRET-LOOKUP-TEXT");
  });

  it("a lookup failure the hook reports itself keeps the hook's own warning", async () => {
    hook = async (_r, _a, lookup) => {
      try {
        await lookup.get("/things/boom");
        return {};
      } catch {
        return { warnings: [WARN], reason: "thing-unverified" };
      }
    };
    const res = await harness().granted(PAY);
    expect(res.warnings).toEqual([WARN]);
  });

  it("lookups are plain-allow reads only: a denied path is refused before any fetch", async () => {
    hook = async (_r, _a, lookup) => {
      await lookup.get("/secret/s1");
      return {};
    };
    const h = harness();
    const res = await h.granted(PAY);
    expect(res.warnings).toEqual([AFTER_WRITE_UNVERIFIED_WARNING]);
    expect(h.reads()).toEqual([]);
  });

  it("at most four lookups", async () => {
    hook = async (_r, _a, lookup) => {
      for (let i = 0; i < 5; i++) await lookup.get(`/things/t-${i}`);
      return {};
    };
    const h = harness();
    const res = await h.granted(PAY);
    expect(h.reads()).toHaveLength(4);
    expect(res.warnings).toEqual([AFTER_WRITE_UNVERIFIED_WARNING]);
  });
});

describe("provider battery: afterApprovedWriteProblems", () => {
  const hookFn = async () => ({});
  const spec = {
    paths: {
      "/a": { post: { operationId: "denied" } },
      "/b": { post: { operationId: "bareAllow" } },
      "/c": { post: { operationId: "elicited" } },
      "/d": { post: { operationId: "inspected" } },
    },
  };
  it("a hook on a deny entry, or on an allow entry without inspect, is reported", () => {
    expect(
      afterApprovedWriteProblems({
        spec: spec as never,
        surfaceReview: {
          denied: { decision: "deny", reasoning: "x", afterApprovedWrite: hookFn },
          bareAllow: { decision: "allow", afterApprovedWrite: hookFn },
          elicited: { decision: "elicit", afterApprovedWrite: hookFn },
          inspected: { decision: "allow", inspect: () => ({ decision: "allow" }), afterApprovedWrite: hookFn },
        },
      }),
    ).toEqual([
      "denied: afterApprovedWrite on a deny entry",
      "bareAllow: afterApprovedWrite on an allow entry without inspect",
    ]);
  });
});

// Review S1/S4 (fp-review): the remaining gate branches, each pinned.
describe("afterApprovedWrite: body kinds, staged downloads, aborted reads, the staging capability path", () => {
  it("an empty body (no JSON at all) is checked", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const h = harness();
    const res = await h.granted({ method: "POST", path: "/pay" });
    expect(hookCalls).toHaveLength(1);
    expect(hookCalls[0]!.req.body).toBeUndefined();
    expect(res.success).toBe(true);
    expect(res.warnings).toEqual([WARN]);
  });

  it("a granted `returnAs: \"stage\"` write is not checked (the staged-file envelope is returned unchanged)", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const stagingStore = {
      STAGING_D1: new FakeD1() as unknown as D1Database,
      STAGING_R2: new FakeR2() as unknown as R2Bucket,
      config: { uploadTtlSeconds: 300, fetchTtlSeconds: 3600, maxBytes: 1024 * 1024 },
      uploadOrigin: "https://x.test",
      owner: "test-user",
      now: () => 1_700_000_000,
    };
    const h = harness({ extra: { stagingStore } as never });
    const res = await h.granted({ ...PAY, returnAs: "stage" });
    expect(h.writes()).toHaveLength(1);
    expect(res.success).toBe(true);
    expect((res.result as { file_handle?: unknown }).file_handle).toEqual(expect.any(String));
    expect(hookCalls).toEqual([]);
    expect(res).not.toHaveProperty("warnings");
    expect(h.reads()).toEqual([]);
  });

  it("the run's deadline passes after the write: the read is refused before any fetch, success kept, \"could not verify\"", async () => {
    const deadline = new AbortController();
    const h = harness({ extra: { signal: deadline.signal }, onWrite: () => deadline.abort() });
    const res = await h.granted(PAY);
    expect(h.writes()).toHaveLength(1);
    expect(res.success).toBe(true);
    expect(res.status).toBe(200);
    expect(res.warnings).toEqual([AFTER_WRITE_UNVERIFIED_WARNING]);
    expect(h.reads()).toEqual([]);
  });

  it("a grant redeemed with `bypassTruncate` (the stageFromUpstreamJson inner request) keeps the warnings on its envelope", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const h = harness();
    const first = (await h.call(PAY)) as { errors: Array<{ code: string }> };
    expect(first.errors[0]!.code).toBe("approval_pending");
    h.stub.approve(h.stub.lastApprovalId()!);
    const res = (await h.call({ ...PAY, bypassTruncate: true })) as Record<string, unknown>;
    expect(h.writes()).toHaveLength(1);
    expect(res.warnings).toEqual([WARN]);
  });
});

// Review nits N1 (bounded) and N2 (the tail never throws).
describe("afterApprovedWrite: bounded and never throwing", () => {
  it("N1: a hook that never settles gives \"could not verify\" once the bound passes", async () => {
    const never: Hook = () => new Promise(() => {});
    const started = Date.now();
    const out = await runAfterApprovedWrite({} as never, (async () => ({})) as never, never, {}, {}, 30);
    expect(out).toEqual({ warnings: [AFTER_WRITE_UNVERIFIED_WARNING], reason: "post-write-check-timeout" });
    expect(Date.now() - started).toBeLessThan(1000);
  });

  it("N1: the default bound is 10 seconds", () => {
    expect(AFTER_WRITE_TIMEOUT_MS).toBe(10_000);
  });

  it("N2: an audit sink that throws on the post-write line does not turn the success into a failure", async () => {
    upstreamThing = { status: 200, body: { same: false } };
    const h = harness();
    vi.spyOn(console, "log").mockImplementation((line: unknown) => {
      if (typeof line === "string" && line.includes('"phase":"post-write"')) throw new Error("sink down");
    });
    const res = await h.granted(PAY);
    expect(res.success).toBe(true);
    expect(res.warnings).toEqual([WARN]);
  });
});
