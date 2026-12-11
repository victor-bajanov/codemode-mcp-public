// packages/scaffold/src/__tests__/request-handler-run-guard.test.ts
//
// Run guard wiring (docs/plans/2026-11-23-run-guard.md, Task 2).
//
// Attacker: sandbox code (a prompt-injected or over-eager model) that catches
//   the `ToolError` of a declined approval and carries on with more writes in
//   the same execute run.
// Control: the first gated call in a run whose approval does not end in
//   "accepted" stops the run; every later non-`standard_read` call in that
//   run resolves to the fixed `approval_run_stopped` envelope, before any
//   inspection, upstream lookup, dialog or token mint, listing what sandbox
//   code already sent (operation id, method, status only).

import { describe, it, expect, vi, afterEach } from "vitest";
import { handleUpstreamRequest, type UpstreamCtx, type HandleArgs } from "../request-handler";
import { ToolError, TimeoutError, MAX_DIALOG_ITEMS, MAX_DIALOG_QUERY_PAIRS } from "../elicit";
import { mintFileHandle, mintToken } from "../staging/tokens";
import type { OpenStagedResult } from "../staging/staged-file";
import { APPROVAL_RUN_STOPPED_CODE, APPROVAL_RUN_STOPPED_MESSAGE } from "../run-guard";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { InspectRequest, SurfaceReview, UpstreamLookup } from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://api.example.com" }],
  paths: {
    "/a": { post: { operationId: "writeA", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/b": { post: { operationId: "gatedB", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/c": { post: { operationId: "writeC", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/d": { get: { operationId: "readD", responses: { "200": { description: "OK" } } } },
    "/u": { get: { operationId: "uncategorised", responses: { "200": { description: "OK" } } } },
    "/x": { post: { operationId: "deniedX", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/boom": { post: { operationId: "writeBoom", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/x1": { post: { operationId: "writeX", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/y1": { post: { operationId: "writeY", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/held-gated/{id}": {
      patch: {
        operationId: "heldGated",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
    "/held-gated-read/{id}": {
      get: {
        operationId: "heldGatedRead",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
    },
    "/g-throws": { post: { operationId: "gThrows", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/g-deny": { post: { operationId: "gDeny", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/g-hook-throws/{id}": {
      patch: {
        operationId: "gHookThrows",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
    "/held/{id}": {
      patch: {
        operationId: "heldPatch",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
    "/gated-c": { post: { operationId: "gatedC", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/crash": { post: { operationId: "rendererCrash", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/escalate": { post: { operationId: "escalated", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/many-items": { post: { operationId: "manyItems", requestBody: json, responses: { "200": { description: "OK" } } } },
    "/many-query": {
      post: {
        operationId: "manyQuery",
        parameters: Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => ({
          name: `q${i}`,
          in: "query",
          schema: { type: "string" },
        })),
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
    "/boom-raw": {
      post: {
        operationId: "boomRaw",
        requestBody: { content: { "application/octet-stream": { schema: { type: "string" } } } },
        responses: { "200": { description: "OK" } },
      },
    },
    "/things/{id}": {
      get: {
        operationId: "getThing",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { "200": { description: "OK" } },
      },
      patch: {
        operationId: "patchThing",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
    "/gated-things/{id}": {
      patch: {
        operationId: "gatedPatchThing",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: json,
        responses: { "200": { description: "OK" } },
      },
    },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

const hookSpy = vi.fn<(req: InspectRequest) => void>();
/** Reads the stored thing, then allows. */
const lookupThenAllow = async (req: InspectRequest, lookup: UpstreamLookup) => {
  hookSpy(req);
  await lookup.get(`/things/${encodeURIComponent(req.pathParams?.["id"] ?? "")}`);
  return { decision: "allow" as const };
};

/** Upstream answers a test holds open: path → resolver of the status. */
const heldFetch = new Map<string, Promise<number>>();
function holdFetch(path: string): (status: number) => void {
  let answer: (status: number) => void = () => {};
  heldFetch.set(path, new Promise<number>((r) => { answer = r; }));
  return answer;
}

/** Released by a test to let `heldPatch`'s hook finish its lookup. */
let releaseHeld: () => void = () => {};
let heldStarted: () => void = () => {};

const SR: SurfaceReview = {
  writeA: { decision: "allow", category: "standard_write" },
  gatedB: { decision: "elicit", category: "persistent_state" },
  writeC: { decision: "allow", category: "standard_write" },
  readD: { decision: "allow", category: "standard_read" },
  uncategorised: { decision: "allow" },
  deniedX: { decision: "deny", category: "credential_change", reasoning: "test" },
  writeBoom: { decision: "allow", category: "standard_write" },
  getThing: { decision: "allow", category: "standard_read" },
  patchThing: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: lookupThenAllow,
  },
  heldPatch: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async (req, lookup) => {
      heldStarted();
      await new Promise<void>((r) => { releaseHeld = r; });
      return lookupThenAllow(req, lookup);
    },
  },
  gatedC: { decision: "elicit", category: "persistent_state" },
  gThrows: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => { throw new Error("bad config"); },
  },
  gDeny: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "deny", category: "external_data_flow", reason: "nope", message: "Inspector says no." }),
  },
  gHookThrows: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async () => { throw new Error("hook broke"); },
  },
  heldGated: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async (req, lookup) => {
      heldStarted();
      await new Promise<void>((r) => { releaseHeld = r; });
      return lookupThenAllow(req, lookup);
    },
  },
  heldGatedRead: {
    decision: "elicit",
    category: "standard_read",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async (req, lookup) => {
      heldStarted();
      await new Promise<void>((r) => { releaseHeld = r; });
      return lookupThenAllow(req, lookup);
    },
  },
  rendererCrash: {
    decision: "elicit",
    category: "persistent_state",
    elicit: () => { throw new Error("renderer crashed"); },
  },
  escalated: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({ decision: "elicit", category: "external_data_flow", reason: "escalated" }),
  },
  manyItems: {
    decision: "allow",
    category: "standard_write",
    inspect: () => ({
      decision: "elicit",
      items: Array.from({ length: MAX_DIALOG_ITEMS + 1 }, (_, i) => `record ${i}`),
    }),
  },
  manyQuery: { decision: "elicit", category: "persistent_state" },
  boomRaw: { decision: "allow", category: "standard_write" },
  writeX: { decision: "allow", category: "standard_write" },
  writeY: { decision: "allow", category: "standard_write" },
  gatedPatchThing: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: lookupThenAllow,
  },
};

type ElicitResult = { action: string; content?: unknown };
type Responder = () => Promise<ElicitResult>;

function harness(
  opts: { respond?: Responder; canAsk?: boolean; extra?: Partial<HandleArgs<Record<string, unknown>>> } = {},
) {
  const fetchSpy = vi.fn<typeof fetch>(async (url: RequestInfo | URL) => {
    const u = new URL(typeof url === "string" ? url : url.toString());
    if (u.pathname === "/token") {
      return new Response(JSON.stringify({ access_token: "AT-x", expires_in: 3600 }), { status: 200 });
    }
    if (u.pathname === "/boom" || u.pathname === "/boom-raw") throw new TypeError("network down");
    const held = heldFetch.get(u.pathname);
    const status = held ? await held : u.pathname === "/c" ? 201 : 200;
    return new Response(JSON.stringify({ ok: u.pathname }), {
      status,
      headers: { "content-type": "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const respond: Responder = opts.respond ?? (async () => ({ action: "decline" }));
  const elicitInput = vi.fn(async (_params: unknown, _options?: unknown) => respond());
  const mint = vi.fn(async () => "AT-x");
  const server = {
    server: {
      getClientCapabilities: () => (opts.canAsk === false ? {} : { elicitation: {} }),
      elicitInput,
    },
  };
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: server as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: {},
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: mint },
    },
  };
  const call = (ctx: UpstreamCtx, runKey: object | undefined) =>
    handleUpstreamRequest({ ...base, ...opts.extra, ctx, ...(runKey !== undefined ? { runKey } : {}) });
  return {
    call,
    fetchSpy,
    elicitInput,
    mint,
    upstreamPaths: () =>
      fetchSpy.mock.calls
        .map((c) => new URL(String(c[0])))
        .filter((u) => u.pathname !== "/token")
        .map((u) => u.pathname),
    audit: () =>
      logSpy.mock.calls
        .map((c) => c[0])
        .filter((s: unknown): s is string => typeof s === "string" && s.startsWith("AUDIT "))
        .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
  };
}

const A: UpstreamCtx = { method: "POST", path: "/a", body: { n: 1 } };
const B: UpstreamCtx = { method: "POST", path: "/b", body: { n: 2 } };
const C: UpstreamCtx = { method: "POST", path: "/c", body: { n: 3 } };
const D: UpstreamCtx = { method: "GET", path: "/d" };
const U: UpstreamCtx = { method: "GET", path: "/u" };

const refusal = (sentEarlier: unknown[]) => ({
  success: false,
  status: 0,
  result: null,
  errors: [{ code: APPROVAL_RUN_STOPPED_CODE, message: APPROVAL_RUN_STOPPED_MESSAGE }],
  sentEarlier,
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  hookSpy.mockReset();
  heldFetch.clear();
});

describe("run guard: a gate that does not end in accept stops later writes", () => {
  it("declined stops writes: A sent, B throws as today, C resolves to the refusal and is never sent", async () => {
    const h = harness();
    const K = {};
    expect(await h.call(A, K)).toMatchObject({ success: true, status: 200 });
    const err = await h.call(B, K).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as Error).message).toBe("Operation gatedB requires user approval; outcome: declined");
    const c = await h.call(C, K);
    expect(c).toEqual(refusal([{ operationId: "writeA", method: "POST", status: 200 }]));
    expect(h.upstreamPaths()).toEqual(["/a"]);
  });

  it("reads continue after the stop; an entry with no category is refused", async () => {
    const h = harness();
    const K = {};
    await h.call(A, K);
    await h.call(B, K).catch(() => {});
    const d = await h.call(D, K);
    expect(d).toMatchObject({ success: true, status: 200, result: { ok: "/d" } });
    const u = await h.call(U, K);
    expect(u).toEqual(refusal([
      { operationId: "writeA", method: "POST", status: 200 },
      { operationId: "readD", method: "GET", status: 200 },
    ]));
    expect(h.upstreamPaths()).toEqual(["/a", "/d"]);
  });

  it("a refusal's sentEarlier lists every sandbox-sent request in order, with the upstream status", async () => {
    const h = harness();
    const K = {};
    await h.call(A, K);
    await h.call(C, K); // 201
    await h.call(B, K).catch(() => {});
    expect(await h.call(A, K)).toEqual(refusal([
      { operationId: "writeA", method: "POST", status: 200 },
      { operationId: "writeC", method: "POST", status: 201 },
    ]));
  });

  it.each([
    ["cancel", async () => ({ action: "cancel" })],
    ["timeout", async () => { throw new TimeoutError("elicit timed out after 60000ms"); }],
    ["transport error", async () => { throw new Error("ws closed"); }],
  ] as Array<[string, Responder]>)("%s stops the run", async (_name, respond) => {
    const h = harness({ respond });
    const K = {};
    await expect(h.call(B, K)).rejects.toBeInstanceOf(ToolError);
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("cannot ask (no elicitation capability) stops the run: plain elicit entry", async () => {
    const h = harness({ canAsk: false });
    const K = {};
    await expect(h.call(B, K)).rejects.toThrow("outcome: unsupported");
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("cannot ask stops the run: elicit entry with an upstream hook (refused before the hook)", async () => {
    const h = harness({ canAsk: false });
    const K = {};
    const err = await h.call({ method: "PATCH", path: "/gated-things/t1", body: { title: "x" } }, K).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as Error).message).toBe("Operation gatedPatchThing requires user approval; outcome: unsupported");
    expect(hookSpy).not.toHaveBeenCalled();
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("accept does not stop the run: a later write is sent", async () => {
    const h = harness({ respond: async () => ({ action: "accept", content: { confirm: true } }) });
    const K = {};
    expect(await h.call(B, K)).toMatchObject({ success: true });
    expect(await h.call(C, K)).toMatchObject({ success: true, status: 201 });
    expect(h.upstreamPaths()).toEqual(["/b", "/c"]);
  });

  it("a surface-review deny is not a gate: later writes are sent", async () => {
    const h = harness();
    const K = {};
    await expect(h.call({ method: "POST", path: "/x", body: {} }, K)).rejects.toThrow("denied by surface review");
    expect(await h.call(C, K)).toMatchObject({ success: true, status: 201 });
    expect(h.upstreamPaths()).toEqual(["/c"]);
  });

  it("a statically denied op after the stop keeps its own deny (it is not reported as run-stopped)", async () => {
    const h = harness();
    const K = {};
    await h.call(B, K).catch(() => {});
    await expect(h.call({ method: "POST", path: "/x", body: {} }, K)).rejects.toThrow("denied by surface review");
  });

  it("no run key: the guard is inert", async () => {
    const h = harness();
    await h.call(A, undefined);
    await expect(h.call(B, undefined)).rejects.toBeInstanceOf(ToolError);
    expect(await h.call(C, undefined)).toMatchObject({ success: true, status: 201 });
    expect(h.upstreamPaths()).toEqual(["/a", "/c"]);
  });

  it("runs are isolated: a stop under K does not affect K2", async () => {
    const h = harness();
    const K = {};
    const K2 = {};
    await h.call(A, K2);
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(await h.call(C, K2)).toMatchObject({ success: true, status: 201 });
    expect(h.upstreamPaths()).toEqual(["/a", "/c"]);
  });

  it("a refused write with an upstream hook makes no lookup, opens no dialog and mints no token", async () => {
    const h = harness();
    const K = {};
    await h.call(B, K).catch(() => {});
    const mintsBefore = h.mint.mock.calls.length;
    const dialogsBefore = h.elicitInput.mock.calls.length;
    const r = await h.call({ method: "PATCH", path: "/things/t1", body: { title: "x" } }, K);
    expect(r).toEqual(refusal([]));
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.mint.mock.calls.length).toBe(mintsBefore);
    expect(h.elicitInput.mock.calls.length).toBe(dialogsBefore);
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("a refused gated write opens no second dialog", async () => {
    const h = harness();
    const K = {};
    await h.call(B, K).catch(() => {});
    expect(await h.call(B, K)).toEqual(refusal([]));
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
  });

  it("audit: each refusal writes exactly one run-stopped deny line", async () => {
    const h = harness();
    const K = {};
    await h.call(A, K);
    await h.call(B, K).catch(() => {});
    const before = h.audit().length;
    await h.call(C, K);
    const lines = h.audit().slice(before);
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({
      operationId: "writeC",
      method: "POST",
      path: "/c",
      decision: "deny",
      reason: "run-stopped",
      approval: { state: "run-stopped" },
      category: "standard_write",
    });
    expect(h.audit().filter((l) => l.reason === "run-stopped")).toHaveLength(1);
  });

  it("a fetch that throws is recorded with status 0, and the error still reaches the caller", async () => {
    const h = harness();
    const K = {};
    await expect(h.call({ method: "POST", path: "/boom", body: {} }, K)).rejects.toThrow("network down");
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "writeBoom", method: "POST", status: 0 }]));
  });

  it("inspector lookups are not listed in sentEarlier", async () => {
    const h = harness();
    const K = {};
    expect(await h.call({ method: "PATCH", path: "/things/t1", body: { title: "x" } }, K)).toMatchObject({ success: true });
    expect(h.upstreamPaths()).toEqual(["/things/t1", "/things/t1"]); // the lookup GET, then the PATCH
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "patchThing", method: "PATCH", status: 200 }]));
  });

  it("a write already past the first check is refused at dispatch when another call's gate is declined meanwhile", async () => {
    const h = harness();
    const K = {};
    const started = new Promise<void>((r) => { heldStarted = r; });
    const c = h.call({ method: "PATCH", path: "/held/t1", body: { title: "x" } }, K);
    await started; // C is inside its hook, past the early guard check
    await expect(h.call(B, K)).rejects.toBeInstanceOf(ToolError);
    const before = h.audit().length;
    releaseHeld();
    expect(await c).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual(["/things/t1"]); // only C's lookup GET; the PATCH never went out
    const stoppedLines = h.audit().slice(before).filter((l) => l.reason === "run-stopped");
    expect(stoppedLines).toHaveLength(1);
    expect(stoppedLines[0]).toMatchObject({ operationId: "heldPatch", decision: "deny", approval: { state: "run-stopped" } });
  });

  it("a call the user accepted in its own dialog is sent even if the run stopped while its dialog was open", async () => {
    let acceptC: (r: ElicitResult) => void = () => {};
    let n = 0;
    const h = harness({
      respond: () => {
        n++;
        if (n === 1) return new Promise<ElicitResult>((r) => { acceptC = r; });
        return Promise.resolve({ action: "decline" });
      },
    });
    const K = {};
    const c = h.call({ method: "POST", path: "/gated-c", body: {} }, K);
    await vi.waitFor(() => expect(h.elicitInput).toHaveBeenCalledTimes(1));
    await expect(h.call(B, K)).rejects.toBeInstanceOf(ToolError);
    acceptC({ action: "accept", content: { confirm: true } });
    expect(await c).toMatchObject({ success: true, status: 200 });
    expect(h.upstreamPaths()).toEqual(["/gated-c"]);
  });

  it("a non-ToolError from the approval step stops the run; the gated call rethrows the same error", async () => {
    const h = harness();
    const K = {};
    const err = await h.call({ method: "POST", path: "/crash", body: {} }, K).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err).not.toBeInstanceOf(ToolError);
    expect((err as Error).message).toBe("renderer crashed");
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("an inspector that escalated to elicit is a gate: declined stops the run", async () => {
    const h = harness();
    const K = {};
    await expect(h.call({ method: "POST", path: "/escalate", body: {} }, K)).rejects.toThrow("outcome: declined");
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("too many query pairs for the dialog stops the run (pre-dialog denial in the elicit branch)", async () => {
    const h = harness();
    const K = {};
    const query = Object.fromEntries(Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => [`q${i}`, "v"]));
    await expect(h.call({ method: "POST", path: "/many-query", query, body: {} }, K)).rejects.toBeInstanceOf(ToolError);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(await h.call(C, K)).toEqual(refusal([]));
  });

  it("too many items for the dialog stops the run (pre-dialog denial in the elicit branch)", async () => {
    const h = harness();
    const K = {};
    await expect(h.call({ method: "POST", path: "/many-items", body: {} }, K)).rejects.toBeInstanceOf(ToolError);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(await h.call(C, K)).toEqual(refusal([]));
  });

  it("a composed send that throws is recorded with status 0", async () => {
    const openStaged = async (): Promise<OpenStagedResult> => ({
      ok: true,
      file: {
        meta: { byteLength: 3, contentType: "application/octet-stream", filename: null, fileRef: "000000000000" },
        readBlocks: async (onBlock) => { await onBlock(new Uint8Array([1, 2, 3]), 0); },
      },
    });
    const h = harness({ extra: { openStaged } });
    const K = {};
    const ref = { file_handle: mintFileHandle(), token: mintToken() };
    await expect(
      h.call({ method: "POST", path: "/boom-raw", composed: { segments: [{ staged: ref, encoding: "identity" }] } }, K),
    ).rejects.toThrow();
    expect(h.upstreamPaths()).toEqual(["/boom-raw"]);
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "boomRaw", method: "POST", status: 0 }]));
  });

  it("a transfer fetch (returnAs: stage) that throws is recorded with status 0", async () => {
    const h = harness();
    const K = {};
    await expect(h.call({ method: "POST", path: "/boom", body: {}, returnAs: "stage" }, K)).rejects.toThrow();
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "writeBoom", method: "POST", status: 0 }]));
  });

  it("an opaque body on an approval-only op stops the run (pre-dialog denial); its own error is unchanged", async () => {
    const h = harness();
    const K = {};
    const err = await h
      .call({ method: "POST", path: "/b", bodyBase64: "AAEC", contentType: "application/octet-stream" }, K)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ToolError);
    expect((err as Error).message).toBe(
      "Operation gatedB requires approval but its body cannot be shown; send it as JSON (object `body`) or omit it",
    );
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(await h.call(C, K)).toEqual(refusal([]));
    expect(h.upstreamPaths()).toEqual([]);
  });

  it("a write still in flight when the run stops is listed with status 0, then with its answer", async () => {
    const h = harness();
    const K = {};
    const answerX = holdFetch("/x1");
    const x = h.call({ method: "POST", path: "/x1", body: {} }, K);
    await vi.waitFor(() => expect(h.upstreamPaths()).toContain("/x1"));
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "writeX", method: "POST", status: 0 }]));
    answerX(201);
    expect(await x).toMatchObject({ success: true, status: 201 });
    expect(await h.call(C, K)).toEqual(refusal([{ operationId: "writeX", method: "POST", status: 201 }]));
  });

  it("sentEarlier is in send order, not answer order", async () => {
    const h = harness();
    const K = {};
    const answerX = holdFetch("/x1");
    const answerY = holdFetch("/y1");
    const x = h.call({ method: "POST", path: "/x1", body: {} }, K);
    await vi.waitFor(() => expect(h.upstreamPaths()).toContain("/x1"));
    const y = h.call({ method: "POST", path: "/y1", body: {} }, K);
    await vi.waitFor(() => expect(h.upstreamPaths()).toContain("/y1"));
    answerY(200);
    await y;
    answerX(202);
    await x;
    await h.call(B, K).catch(() => {});
    expect(await h.call(C, K)).toEqual(refusal([
      { operationId: "writeX", method: "POST", status: 202 },
      { operationId: "writeY", method: "POST", status: 200 },
    ]));
  });

  it("a gated call that passed the first check opens no dialog once the run has stopped; it resolves to the refusal", async () => {
    const h = harness();
    const K = {};
    const started = new Promise<void>((r) => { heldStarted = r; });
    const a = h.call({ method: "PATCH", path: "/held-gated/t1", body: { title: "x" } }, K);
    await started;
    await expect(h.call(B, K)).rejects.toBeInstanceOf(ToolError);
    const before = h.audit().length;
    releaseHeld();
    expect(await a).toEqual(refusal([]));
    expect(h.elicitInput).toHaveBeenCalledTimes(1); // B's only
    expect(h.upstreamPaths()).toEqual(["/things/t1"]); // A's lookup GET only
    const lines = h.audit().slice(before).filter((l) => l.reason === "run-stopped");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ operationId: "heldGated", approval: { state: "run-stopped" } });
  });

  it("a gated read held past the stop still reaches its own dialog (§2: reads are not refused)", async () => {
    const h = harness();
    const K = {};
    const started = new Promise<void>((r) => { heldStarted = r; });
    const a = h.call({ method: "GET", path: "/held-gated-read/t1" }, K);
    await started; // A is inside its hook, past the early guard check
    await expect(h.call(B, K)).rejects.toBeInstanceOf(ToolError); // B declined: the run stops
    const before = h.audit().length;
    releaseHeld();
    await expect(a).rejects.toBeInstanceOf(ToolError); // its own dialog, declined as usual
    expect(h.elicitInput).toHaveBeenCalledTimes(2); // B's, then A's
    expect(h.audit().slice(before).filter((l) => l.reason === "run-stopped")).toEqual([]);
  });

  describe("any refusal of a statically gated call before its dialog stops the run (fail closed)", () => {
    const stagedRef = () => ({ file_handle: mintFileHandle(), token: mintToken() });
    // [name, request, the audit reason of its refusal line]
    const cases: Array<[string, () => UpstreamCtx, string]> = [
      ["headers-on-gated-op", () => ({ method: "POST", path: "/b", body: {}, headers: { "X-Extra": "1" } }), "headers-on-gated-op"],
      ["staged-not-supported", () => ({ method: "POST", path: "/b", composed: { segments: [{ staged: stagedRef(), encoding: "identity" }] } }), "staged-not-supported"],
      ["raw-body-not-string", () => ({ method: "POST", path: "/b", rawBody: true, body: { a: 1 } } as unknown as UpstreamCtx), "raw-body-not-string"],
      ["json-body-non-json-content-type", () => ({ method: "POST", path: "/b", body: { a: 1 }, contentType: "text/plain" }), "json-body-non-json-content-type"],
      ["inspector-threw", () => ({ method: "POST", path: "/g-throws", body: {} }), "inspector-threw"],
      ["upstream-inspect-failed", () => ({ method: "PATCH", path: "/g-hook-throws/t1", body: {} }), "upstream-inspect-failed"],
      ["undeclared query name (D-2)", () => ({ method: "POST", path: "/b", body: {}, query: { nope: "1" } }), "QUERY"],
      ["inspector deny", () => ({ method: "POST", path: "/g-deny", body: {} }), "nope"],
    ];
    it.each(cases)("%s", async (_name, ctx, reason) => {
      const h = harness();
      // The same call outside any run: its error is the baseline.
      const baseline = await h.call(ctx(), undefined).then(
        () => { throw new Error("expected a refusal"); },
        (e: unknown) => e as Error,
      );
      const K = {};
      const err = await h.call(ctx(), K).then(
        () => { throw new Error("expected a refusal"); },
        (e: unknown) => e as Error,
      );
      expect(err.constructor).toBe(baseline.constructor);
      expect(err.message).toBe(baseline.message);
      const deny = h.audit().filter((l) => l.decision === "deny").at(-1)!;
      if (reason === "QUERY") expect(String(deny.reason)).toMatch(/query/);
      else expect(deny.reason).toBe(reason);
      expect(h.elicitInput).not.toHaveBeenCalled();
      expect(await h.call(C, K)).toEqual(refusal([]));
      expect(h.upstreamPaths()).not.toContain("/c");
    });

    it("control: a statically allowed, inspected entry refused before any escalation does not stop the run", async () => {
      const h = harness();
      const K = {};
      await expect(
        h.call({ method: "PATCH", path: "/things/t1", body: {}, headers: { "X-Extra": "1" } }, K),
      ).rejects.toBeInstanceOf(ToolError);
      expect(await h.call(C, K)).toMatchObject({ success: true, status: 201 });
    });

    it("control: a token-mint failure after an accepted dialog does not stop the run", async () => {
      const h = harness({ respond: async () => ({ action: "accept", content: { confirm: true } }) });
      h.mint.mockImplementationOnce(async () => { throw new Error("mint failed"); });
      const K = {};
      await expect(h.call(B, K)).rejects.toThrow("mint failed");
      expect(h.elicitInput).toHaveBeenCalledTimes(1);
      expect(await h.call(C, K)).toMatchObject({ success: true, status: 201 });
    });
  });
});
