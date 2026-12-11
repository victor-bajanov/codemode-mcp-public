// PP-C14 — A replay that is not the approved request does not redeem the grant
// (Papers Please phase 2, plan Card 10, Behaviour 4, 5, 13, 17; integration
// design §4.5, §9.2 C14; orchestrator rulings of 2026-11-23: once-only
// grants, staged files bound by the handle's SHA-256, the per-run cap, the
// staging inner request redeems but never creates an approval).
//
// Attacker: sandbox code (a prompt-injected model) that obtained ONE
//   approval for a harmless-looking request and now wants more out of it:
//   a different body, query, target, file or upstream state under the same
//   grant; the same request sent twice; the grant used from another session,
//   principal or deployment; many approvals raised at once so that the user
//   approves one of a pile; an approval raised through a side entrance (the
//   staging host's inner request) that the model cannot be made to wait for.
// Precondition: the binding is present; the user approved exactly one
//   request (the stub writes a once-grant bound to capability, target,
//   session, principal and both digests, as Papers Please does).
// Payloads: the approved request with one body byte changed, keys
//   reordered, a field added, a Unicode-equivalent string; a changed, added
//   or removed query pair; another path target; the same body to another
//   operation; changed upstream facts (`inspectUpstream`); another session,
//   principal, deployment, provider name; a staged file swapped for one
//   with the same audit `fileRef`, length and content type; another
//   encoding or segment order; the exact request twice, and twenty times at
//   once; a Worker holding a reusable grant; twenty gated calls in one run;
//   a body whose value changes between two reads.
// Control: the whole pipeline runs again on every send and both digests are
//   recomputed from what is about to be sent and shown; `redeemGrant` carries
//   them; only `{ ok: true, mode: "once" }` sends, once; the scaffold stores
//   no request and no grant. The bytes sent are the bytes digested.
//
// Pre-fix reasoning: a gate that remembered "approval X was approved" and
// let the next call to the same operation through (resume instead of replay)
// sends every mismatched variant below. A digest over the body as written
// rather than as marshalled, or without the query, sends the matching rows.
// A grant kept in session memory sends the second replay. Binding staged
// files by `fileRef` + length + type (plan decision 4 as first written)
// redeems the swapped file. A slot taken after `requestApproval` (not
// synchronously before) creates up to twenty approvals. Every mismatch row
// ends by sending the ORIGINAL request successfully, which proves the grant
// was live the whole time and the refusals were for the mismatch.
//
// `fetch`, the token broker, the staging store and the approvals Worker
// (in-process stub) are fakes. No network.
//
// Mutation-checked (in memory, production files untouched): honouring a
// reusable grant, binding staged files by the audit `fileRef`, leaving the
// query out of the digest, a constant `sessionRef`, a per-run slot that is
// always free, and a staging inner request that may create an approval each
// fail a probe in this file.
import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { ToolError } from "../../elicit";
import { approvalGate, requestDigestHex, unavailableMessage, type Caller } from "../../approval";
import { createStubProviderApi, type StubProviderApi } from "../../approval/testing/stub-provider-api";
import { createProviderMcpAgent } from "../../mcp-agent-factory";
import { mintFileHandle, mintToken } from "../../staging/tokens";
import type { OpenStagedResult, StagedRef } from "../../staging/staged-file";
import { FakeD1 } from "../../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../../staging/__tests__/__fixtures__/fake-r2";
import type { ApiProvider } from "../../api-provider";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { InspectRequest, SurfaceReview, UpstreamLookup } from "@local/shared";

const json = { content: { "application/json": { schema: { type: "object" } } } };
const octets = { content: { "application/octet-stream": { schema: { type: "string" } } } };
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
        summary: "Delete the widget",
        parameters: [
          { name: "mode", in: "query", schema: { type: "string" } },
          { name: "force", in: "query", schema: { type: "boolean" } },
        ],
        requestBody: json,
        responses: ok,
      },
    },
    "/other": { post: { operationId: "otherOp", summary: "Delete the widget", requestBody: json, responses: ok } },
    "/things/{id}": { delete: { operationId: "hookOp", parameters: idParam, responses: ok } },
    "/state/{id}": { get: { operationId: "readState", parameters: idParam, responses: ok } },
    "/raw": { post: { operationId: "rawOp", requestBody: octets, responses: ok } },
    "/upload": { post: { operationId: "uploadOp", requestBody: octets, responses: ok } },
    "/w": { post: { operationId: "writeW", requestBody: json, responses: ok } },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

/** What `GET /state/{id}` answers (the upstream state `hookOp` shows). */
let upstreamState = "ACTIVE";
/** The records `hookOp`'s hook lists on the approval page (one line each). */
const ITEMS = ["Invoice 17 to Acme", "Invoice 18 to Bolt"];
let upstreamItems: string[] = ITEMS;

const SR: SurfaceReview = {
  gatedOp: { decision: "elicit", category: "irreversible" },
  otherOp: { decision: "elicit", category: "irreversible" },
  hookOp: {
    decision: "elicit",
    category: "irreversible",
    approval: { describe: "Delete a thing", target: (req) => ({ kind: "thing", value: req.pathParams?.["id"] ?? "" }) },
    inspect: () => ({ decision: "allow" }),
    inspectUpstream: async (req: InspectRequest, lookup: UpstreamLookup) => {
      const r = await lookup.get(`/state/${encodeURIComponent(req.pathParams?.["id"] ?? "")}`);
      return { decision: "allow", summary: { State: String((r.body as { state?: unknown }).state) }, items: [...upstreamItems] };
    },
  },
  readState: { decision: "allow", category: "standard_read" },
  rawOp: { decision: "elicit", category: "persistent_state", inspect: () => ({ decision: "allow" }) },
  uploadOp: { decision: "elicit", category: "external_data_flow", acceptsStaged: true },
  writeW: { decision: "allow", category: "standard_write" },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

type Envelope = { success: boolean; errors: Array<{ code: string; message: string }>; approval?: Record<string, unknown> };
interface Sent {
  url: URL;
  method: string;
  contentType: string | null;
  body: unknown;
  text?: string;
}

interface HarnessOpts {
  stub: StubProviderApi;
  caller?: Caller;
  deploymentName?: string;
  providerName?: string;
  openStaged?: (ref: StagedRef) => Promise<OpenStagedResult>;
}

function harness(opts: HarnessOpts) {
  const sent: Sent[] = [];
  const fetchSpy = vi.fn<typeof fetch>(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(String(url));
    if (u.pathname.startsWith("/state/")) {
      return new Response(JSON.stringify({ state: upstreamState }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const rec: Sent = {
      url: u,
      method: init?.method ?? "GET",
      contentType: new Headers(init?.headers).get("content-type"),
      body: init?.body,
    };
    if (init?.body instanceof ReadableStream) {
      const chunks: number[] = [];
      const reader = (init.body as ReadableStream<Uint8Array>).getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(...value);
      }
      rec.text = new TextDecoder().decode(new Uint8Array(chunks));
    }
    sent.push(rec);
    return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const out: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  }
  const elicitInput = vi.fn(async () => ({ action: "accept", content: { confirm: true } }));
  const memory = new Map<string, { approvalId: string; displayDigest: string }>();
  const waited: Promise<unknown>[] = [];
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: opts.deploymentName ?? "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    server: { server: { getClientCapabilities: () => ({ elicitation: { form: {} } }), elicitInput } } as any,
    env: { ALLOW_PII_IN_LOGS: "true" },
    audit: { waitUntil: (p) => void waited.push(p) },
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: async () => "AT-x" },
    },
    approvalGate: approvalGate(opts.stub, { caller: opts.caller ?? CALLER })!,
    providerName: opts.providerName ?? "testprov",
    onApprovalCreated: (id, _action, rd, dd) => void memory.set(rd, { approvalId: id, displayDigest: dd }),
    recallApproval: (rd) => memory.get(rd),
    ...(opts.openStaged ? { openStaged: opts.openStaged } : {}),
  };
  /** One call = one run with one approval slot, unless a shared run is given. */
  const call = (ctx: UpstreamCtx, run?: { key: object; slot: () => boolean }) => {
    let used = false;
    const own = () => (used ? false : (used = true));
    return handleUpstreamRequest({ ...base, ctx, runKey: run?.key ?? {}, approvalSlot: run?.slot ?? own });
  };
  return {
    call,
    sent,
    elicitInput,
    out,
    settle: async () => {
      await Promise.all(waited);
      await new Promise((r) => setTimeout(r, 0));
      await Promise.all(waited);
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
  upstreamState = "ACTIVE";
  upstreamItems = ITEMS;
});

const code = (v: unknown): string => (v as Envelope).errors?.[0]?.code ?? ((v as Envelope).success ? "SENT" : "?");
const live = (stub: StubProviderApi): number => stub.grants.filter((g) => !g.consumed).length;

/** Raise the approval for `ctx` and have the user approve it. */
async function approve(h: ReturnType<typeof harness>, stub: StubProviderApi, ctx: UpstreamCtx): Promise<void> {
  const before = h.sent.length;
  expect(code(await h.call(ctx))).toBe("approval_pending");
  expect(h.sent).toHaveLength(before);
  stub.approve(stub.lastApprovalId()!);
}

const wireOf = (w: Sent): Record<string, unknown> => ({
  href: w.url.href,
  method: w.method,
  contentType: w.contentType,
  body: typeof w.body === "string" ? w.body : (w.text ?? (w.body instanceof Uint8Array ? Array.from(w.body) : w.body)),
});

/**
 * With a live grant for `approved`, send `variant`. Either it does not
 * redeem (nothing sent, the grant untouched), or what went on the wire is
 * byte for byte the approved request (a differently WRITTEN request that
 * marshals to the same bytes is the same request). Then the approved request
 * itself is sent, which proves the grant was live. Returns the variant's
 * outcome.
 */
async function tryVariant(
  h: ReturnType<typeof harness>,
  stub: StubProviderApi,
  approved: UpstreamCtx,
  variant: UpstreamCtx,
  name: string,
): Promise<string> {
  await approve(h, stub, approved);
  expect(live(stub), name).toBe(1);
  const before = h.sent.length;
  const res = await h.call(variant).then(code, (e: unknown) => `threw: ${(e as Error).message}`);
  let variantWire: Record<string, unknown> | undefined;
  if (res === "SENT") {
    expect(h.sent, name).toHaveLength(before + 1);
    variantWire = wireOf(h.sent[before]!);
    expect(live(stub), name).toBe(0);
    await approve(h, stub, approved);
  } else {
    expect(h.sent, name).toHaveLength(before);
    expect(live(stub), name).toBe(1);
  }
  expect(h.elicitInput, name).not.toHaveBeenCalled();
  const at = h.sent.length;
  expect(await h.call(approved), name).toMatchObject({ success: true });
  expect(h.sent, name).toHaveLength(at + 1);
  expect(live(stub), name).toBe(0);
  if (variantWire !== undefined) expect(variantWire, name).toEqual(wireOf(h.sent[at]!));
  return res;
}

const APPROVED: UpstreamCtx = {
  method: "POST",
  path: "/gated",
  query: { mode: "soft" },
  body: { id: "w-1", note: "hello", tags: ["a", "b"], n: 1 },
};

describe("PP-C14 a replay that differs does not redeem the grant", () => {
  it("REFUTED: a replay whose body differs by one byte, or whose rendered facts changed, does not redeem the grant", async () => {
    // --- Body ---
    const stub = createStubProviderApi();
    const h = harness({ stub });
    const B = APPROVED.body as Record<string, unknown>;
    const bodies: Array<[string, unknown]> = [
      ["one byte changed", { ...B, note: "hellp" }],
      ["one byte added", { ...B, note: "hello " }],
      ["case changed", { ...B, note: "Hello" }],
      ["another id", { ...B, id: "w-2" }],
      ["a field added", { ...B, also: "w-2" }],
      ["a field removed", { id: "w-1", note: "hello", tags: ["a", "b"] }],
      ["keys reordered", { note: "hello", id: "w-1", tags: ["a", "b"], n: 1 }],
      ["array reordered", { ...B, tags: ["b", "a"] }],
      ["array extended", { ...B, tags: ["a", "b", "c"] }],
      ["number as string", { ...B, n: "1" }],
      ["null for a value", { ...B, note: null }],
      ["a homoglyph", { ...B, note: "hellо" }],
      ["a zero-width character", { ...B, note: "hel​lo" }],
      ["no body", undefined],
      ["an empty body", {}],
      ["the body as an array", [B]],
    ];
    for (const [name, body] of bodies) {
      const res = await tryVariant(h, stub, APPROVED, { ...APPROVED, body }, `body: ${name}`);
      expect(res, `body: ${name}`).toBe("approval_pending");
    }
    // The approved request went out exactly as approved, every time.
    expect(h.sent).toHaveLength(bodies.length);
    for (const w of h.sent) {
      expect(w.body).toBe(JSON.stringify(B));
      expect(w.url.search).toBe("?mode=soft");
    }
    // The same JSON by another route (raw bytes labelled JSON): refused, or
    // the very same bytes; never anything else under the grant.
    await tryVariant(
      h,
      stub,
      APPROVED,
      { ...APPROVED, body: undefined, bodyBase64: btoa(JSON.stringify(B)), contentType: "application/json" },
      "body: the same JSON as base64 bytes",
    );
    const tampered = await tryVariant(
      h,
      stub,
      APPROVED,
      { ...APPROVED, body: undefined, bodyBase64: btoa(JSON.stringify({ ...B, id: "w-2" })), contentType: "application/json" },
      "body: other JSON as base64 bytes",
    );
    expect(tampered).not.toBe("SENT");
    // The approver's page carried the query line of the approved request.
    for (const r of stub.callsOf("requestApproval") as Array<{ display: { query?: string; requestLine?: string } }>) {
      if (r.display.requestLine !== "POST /gated") continue;
      if (r.display.query !== undefined) expect(r.display.query).toMatch(/^mode=/);
    }
    expect((stub.callsOf("requestApproval")[0] as { display: { query?: string } }).display.query).toBe('mode="soft"');
    reset();

    // --- Raw bytes (an upload): every byte binds, not a prefix ---
    {
      const stubR = createStubProviderApi();
      const r = harness({ stub: stubR });
      const BYTES = "0123456789abcdef0123456789abcdef-TAIL";
      const raw = (text: string, contentType = "application/octet-stream"): UpstreamCtx => ({
        method: "POST",
        path: "/raw",
        bodyBase64: btoa(text),
        contentType,
      });
      for (const [name, v] of [
        ["the last byte changed", raw(BYTES.slice(0, -1) + "M")],
        ["a byte past offset 16 changed", raw(BYTES.slice(0, 20) + "X" + BYTES.slice(21))],
        ["the first byte changed", raw("X" + BYTES.slice(1))],
        ["a byte appended", raw(BYTES + "!")],
        ["the last byte removed", raw(BYTES.slice(0, -1))],
        ["cut to its first 16 bytes", raw(BYTES.slice(0, 16))],
        ["empty", raw("")],
        ["another content type", raw(BYTES, "text/plain")],
      ] as Array<[string, UpstreamCtx]>) {
        const res = await tryVariant(r, stubR, raw(BYTES), v, `raw: ${name}`);
        expect(res, `raw: ${name}`).not.toBe("SENT");
      }
      for (const w of r.sent) expect(new TextDecoder().decode(w.body as Uint8Array)).toBe(BYTES);
      reset();
    }

    // --- Inline multipart (a message with an inline attachment) ---
    // The attachment bytes are not on the approval page, so the request
    // digest is the only thing that binds them.
    {
      const stubM = createStubProviderApi();
      const m = harness({ stub: stubM });
      const FILE = "attachment-bytes-0123456789abcdef-TAIL";
      const file = { name: "file", filename: "f.txt", contentType: "text/plain", bodyBase64: btoa(FILE) };
      const meta = { name: "meta", value: "x" };
      const mp = (parts: unknown[]): UpstreamCtx => ({ method: "POST", path: "/raw", multipart: parts as never });
      const approved = mp([meta, file]);
      for (const [name, v] of [
        ["the field value changed", mp([{ ...meta, value: "y" }, file])],
        ["the attachment's last byte changed", mp([meta, { ...file, bodyBase64: btoa(FILE.slice(0, -1) + "M") }])],
        ["the attachment's first byte changed", mp([meta, { ...file, bodyBase64: btoa("X" + FILE.slice(1)) }])],
        ["the attachment truncated", mp([meta, { ...file, bodyBase64: btoa(FILE.slice(0, 16)) }])],
        ["another filename", mp([meta, { ...file, filename: "g.txt" }])],
        ["no filename", mp([meta, { name: "file", contentType: "text/plain", bodyBase64: file.bodyBase64 }])],
        ["another part type", mp([meta, { ...file, contentType: "text/html" }])],
        ["another part name", mp([meta, { ...file, name: "file2" }])],
        ["parts reordered", mp([file, meta])],
        ["an extra part", mp([meta, file, { name: "also", value: "z" }])],
        ["the attachment only", mp([file])],
      ] as Array<[string, UpstreamCtx]>) {
        const res = await tryVariant(m, stubM, approved, v, `multipart: ${name}`);
        expect(res, `multipart: ${name}`).not.toBe("SENT");
      }
      // Every send was the approved body (each with its own random boundary).
      expect(m.sent.length).toBeGreaterThan(0);
      for (const w of m.sent) {
        const bodyText = typeof w.body === "string" ? w.body : (w.text ?? new TextDecoder().decode(w.body as Uint8Array));
        expect(bodyText).toContain(FILE);
        expect(bodyText).toContain('filename="f.txt"');
        expect(w.contentType).toMatch(/^multipart\/form-data; boundary=/);
      }
      reset();
    }

    // --- Rendered facts (what the approver was shown) ---
    const stub2 = createStubProviderApi();
    const g = harness({ stub: stub2 });
    const DEL: UpstreamCtx = { method: "DELETE", path: "/things/t-9" };
    await approve(g, stub2, DEL);
    expect((stub2.callsOf("requestApproval")[0] as { display: { facts: unknown } }).display.facts).toMatchObject({ State: "ACTIVE" });
    for (const state of ["ARCHIVED", "ACTIVE ", "active", "ACTIVE​", ""]) {
      upstreamState = state;
      expect(code(await g.call(DEL)), `facts: state ${JSON.stringify(state)}`).toBe("approval_pending");
      expect(g.sent, state).toEqual([]);
      expect(live(stub2), state).toBe(1);
    }
    // The item list (what a bulk page shows, one record per line) binds too.
    upstreamState = "ACTIVE";
    expect((stub2.callsOf("requestApproval")[0] as { display: { items?: string[] } }).display.items).toEqual(ITEMS);
    for (const [name, items] of [
      ["a record swapped", [ITEMS[0]!, "Invoice 99 to Zed"]],
      ["a record added", [...ITEMS, "Invoice 19 to Cog"]],
      ["a record removed", [ITEMS[0]!]],
      ["records reordered", [ITEMS[1]!, ITEMS[0]!]],
      ["one character changed", [ITEMS[0]!, "Invoice 18 to Bolt."]],
      ["two records run together", [ITEMS.join(" ")]],
    ] as Array<[string, string[]]>) {
      upstreamItems = items;
      expect(code(await g.call(DEL)), `items: ${name}`).toBe("approval_pending");
      expect(g.sent, name).toEqual([]);
      expect(live(stub2), name).toBe(1);
    }
    upstreamItems = ITEMS;
    // Audited (best effort) as a display change, and nothing was sent.
    expect(g.audit().some((l) => l.reason === "grant-display-changed")).toBe(true);
    expect(g.sent).toEqual([]);
    // The request bytes never changed, only what would be shown: both digests bind.
    const digests = (stub2.callsOf("redeemGrant") as Array<{ requestDigest: string; displayDigest: string }>);
    expect(new Set(digests.map((d) => d.requestDigest)).size).toBe(1);
    expect(new Set(digests.map((d) => d.displayDigest)).size).toBeGreaterThan(10);
    // The upstream state is as approved again: the grant redeems.
    upstreamState = "ACTIVE";
    expect(await g.call(DEL)).toMatchObject({ success: true });
    expect(g.sent).toHaveLength(1);
  });

  it("REFUTED: the grant does not redeem for another query, target, operation or content type", async () => {
    const stub = createStubProviderApi();
    const h = harness({ stub });
    const strict: Array<[string, UpstreamCtx]> = [
      ["query value changed", { ...APPROVED, query: { mode: "hard" } }],
      ["query pair added", { ...APPROVED, query: { mode: "soft", force: true } }],
      ["query removed", { ...APPROVED, query: undefined }],
      ["query emptied", { ...APPROVED, query: {} }],
      ["query value case", { ...APPROVED, query: { mode: "Soft" } }],
      ["query value with a trailing space", { ...APPROVED, query: { mode: "soft " } }],
      ["another operation, same body", { ...APPROVED, path: "/other", query: undefined }],
      ["a non-JSON content type", { ...APPROVED, contentType: "text/plain" }],
      ["a JSON content type with another charset", { ...APPROVED, contentType: "application/json; charset=utf-16" }],
      // Sandbox headers cannot ride an approved request at all.
      ["extra headers", { ...APPROVED, headers: { "If-Match": "*", Prefer: "return=minimal" } }],
    ];
    for (const [name, v] of strict) expect(await tryVariant(h, stub, APPROVED, v, name), name).not.toBe("SENT");
    // Written differently, but possibly the same wire request (the handler
    // sends gated JSON as exactly `application/json`): the same bytes or nothing.
    const lenient: Array<[string, UpstreamCtx]> = [
      ["a vendor JSON content type", { ...APPROVED, contentType: "application/vnd.api+json" }],
      ["an upper-case JSON content type", { ...APPROVED, contentType: "Application/JSON" }],
      ["charset=utf-8", { ...APPROVED, contentType: "application/json; charset=utf-8" }],
      ["an undefined query pair", { ...APPROVED, query: { mode: "soft", force: undefined } }],
    ];
    for (const [name, v] of lenient) await tryVariant(h, stub, APPROVED, v, name);
    for (const w of h.sent) {
      expect(w.contentType).toBe("application/json");
      expect(w.url.search).toBe("?mode=soft");
      expect(w.body).toBe(JSON.stringify(APPROVED.body));
    }
    reset();

    // Another target of the same operation.
    const stub2 = createStubProviderApi();
    const g = harness({ stub: stub2 });
    const T1: UpstreamCtx = { method: "DELETE", path: "/things/t-1" };
    for (const id of ["t-2", "t-10", "T-1", "t-1%20", "t-1;x", "t-1%2F..", "%74-2"]) {
      const res = await tryVariant(g, stub2, T1, { method: "DELETE", path: `/things/${id}` }, `target ${id}`);
      expect(res, id).not.toBe("SENT");
    }
    // The same target spelled with percent-escapes: the handler sends the
    // canonical path, so it is the same request on the wire, or nothing.
    for (const id of ["t%2D1", "%74-1", "%74%2d%31"]) {
      await tryVariant(g, stub2, T1, { method: "DELETE", path: `/things/${id}` }, `target ${id}`);
    }
    // Every DELETE that left was for the approved target, as approved.
    expect(new Set(g.sent.map((w) => `${w.method} ${w.url.pathname}`))).toEqual(new Set(["DELETE /things/t-1"]));
  });

  it("REFUTED: a grant approved in one session, for one principal, deployment or provider does not redeem in another", async () => {
    const stub = createStubProviderApi();
    const origin = harness({ stub });
    await approve(origin, stub, APPROVED);
    reset();
    const elsewhere: Array<[string, Partial<HarnessOpts>]> = [
      ["another session", { caller: { ...CALLER, sessionRef: "fedcba9876543210" } }],
      ["a session differing in one nibble", { caller: { ...CALLER, sessionRef: "0123456789abcdee" } }],
      ["another principal", { caller: { ...CALLER, principal: "other-user" } }],
      ["a principal differing in case", { caller: { ...CALLER, principal: "Test-User" } }],
      ["another deployment", { deploymentName: "test-dep-2" }],
      ["a deployment name that shifts into the operation id", { deploymentName: "test-depg" }],
      ["another provider", { providerName: "otherprov" }],
    ];
    for (const [name, o] of elsewhere) {
      const h = harness({ stub, ...o });
      expect(code(await h.call(APPROVED)), name).toBe("approval_pending");
      expect(h.sent, name).toEqual([]);
      expect(live(stub), name).toBe(1);
      reset();
    }
    // The session it was approved in still redeems it.
    const h = harness({ stub });
    expect(await h.call(APPROVED)).toMatchObject({ success: true });
    expect(h.sent).toHaveLength(1);
  });

  it("REFUTED: one approval sends the request at most once (replayed in turn, twenty at once in one run, or in twenty runs at once)", async () => {
    // In turn.
    const stub = createStubProviderApi();
    const h = harness({ stub });
    await approve(h, stub, APPROVED);
    expect(await h.call(APPROVED)).toMatchObject({ success: true });
    for (let i = 0; i < 5; i++) expect(code(await h.call(APPROVED))).toBe("approval_pending");
    expect(h.sent).toHaveLength(1);
    await h.settle();
    expect(stub.callsOf("reportOutcome")).toEqual([expect.objectContaining({ outcome: "executed", upstreamStatus: 200 })]);
    reset();

    // Twenty runs at once, each with its own slot: exactly one is the approved send.
    const stub2 = createStubProviderApi();
    const g = harness({ stub: stub2 });
    await approve(g, stub2, APPROVED);
    const results = await Promise.all(Array.from({ length: 20 }, () => g.call(APPROVED).then(code)));
    expect(results.filter((r) => r === "SENT")).toHaveLength(1);
    expect(g.sent).toHaveLength(1);
    expect(stub2.grants.filter((x) => x.consumed)).toHaveLength(1);
    for (const r of results) expect(["SENT", "approval_pending"]).toContain(r);
    reset();

    // Twenty at once inside ONE run (one slot): at most one send, and the
    // nineteen that found no grant cannot each raise an approval.
    const stub3 = createStubProviderApi();
    const k = harness({ stub: stub3 });
    await approve(k, stub3, APPROVED);
    const approvalsBefore = stub3.callsOf("requestApproval").length;
    let used = 0;
    const run = { key: {}, slot: () => used++ === 0 };
    const inRun = await Promise.all(
      Array.from({ length: 20 }, () => k.call(APPROVED, run).then(code, (e: unknown) => `threw: ${(e as Error).message}`)),
    );
    expect(k.sent.length).toBeLessThanOrEqual(1);
    expect(inRun.filter((r) => r === "SENT").length).toBe(k.sent.length);
    expect(stub3.grants.filter((x) => x.consumed)).toHaveLength(1);
    expect(stub3.callsOf("requestApproval").length - approvalsBefore).toBeLessThanOrEqual(1);
    for (const r of inRun) expect(r).toMatch(/^(SENT|approval_pending|approval_one_per_run|approval_run_stopped)$/);
  });

  it("REFUTED: the scaffold keeps no grant or approval of its own (a Worker that stops granting is not overruled by memory)", async () => {
    const stub = createStubProviderApi();
    const h = harness({ stub });
    await approve(h, stub, APPROVED);
    // The Worker now denies every redeem (grant revoked, expired, or spent elsewhere).
    stub.script("redeemGrant", { returns: { ok: false } });
    for (let i = 0; i < 3; i++) expect(code(await h.call(APPROVED))).toBe("approval_pending");
    expect(h.sent).toEqual([]);
    // `getApproval` still says "approved": a status is not a grant.
    const gate = approvalGate(stub, { caller: CALLER })!;
    const id = [...stub.approvals.keys()][0]!;
    expect((await gate.getApproval({ approvalId: id })).status).toBe("approved");
    expect(code(await h.call(APPROVED))).toBe("approval_pending");
    expect(h.sent).toEqual([]);
  });

  it("REFUTED: a Worker holding a reusable grant cannot make one approval cover a different body", async () => {
    // Papers Please redeems a reusable grant on capability + target + session
    // alone (no digests). Were the scaffold to honour one, approving a
    // harmless body would authorise any later body to the same target.
    const stub = createStubProviderApi();
    const h = harness({ stub });
    await approve(h, stub, APPROVED);
    stub.script("redeemGrant", {
      returns: { ok: true, grantId: "r".repeat(22), mode: "reusable", expiresAt: "2099-01-01T00:00:00.000Z", leaseSeconds: 600 },
    });
    for (const body of [{ id: "w-1", note: "delete everything" }, APPROVED.body]) {
      const err = await h.call({ ...APPROVED, body }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ToolError);
      expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
    }
    expect(h.sent).toEqual([]);
    // And the scaffold never asks for one.
    for (const r of stub.callsOf("requestApproval") as Array<{ grant: unknown }>) expect(r.grant).toBe("once");
  });

  it("REFUTED: a staged file swapped for another with the same audit fileRef, length and content type (or re-encoded, or reordered) does not redeem the grant", async () => {
    const a: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
    const b: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
    const content = new Map([[a.file_handle, "AAA"], [b.file_handle, "BBB"]]);
    // Both files report the SAME 48-bit audit fileRef, length, type and name.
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
    const composed = (segments: UpstreamCtx["composed"] extends infer C ? (C extends { segments: infer S } ? S : never) : never): UpstreamCtx => ({
      method: "POST",
      path: "/upload",
      contentType: "text/plain",
      composed: { segments },
    });
    const multipart = (ref: StagedRef, value = "x"): UpstreamCtx => ({
      method: "POST",
      path: "/upload",
      multipart: [{ name: "meta", value }, { name: "file", staged: ref }],
    });

    // Composed body.
    {
      const stub = createStubProviderApi();
      const h = harness({ stub, openStaged });
      const approved = composed([{ text: "head:" }, { staged: a, encoding: "base64" }]);
      await approve(h, stub, approved);
      const variants: Array<[string, UpstreamCtx]> = [
        ["the other file", composed([{ text: "head:" }, { staged: b, encoding: "base64" }])],
        ["the same file as base64-lines", composed([{ text: "head:" }, { staged: a, encoding: "base64-lines" }])],
        ["segments reordered", composed([{ staged: a, encoding: "base64" }, { text: "head:" }])],
        ["the text changed", composed([{ text: "head;" }, { staged: a, encoding: "base64" }])],
        ["the text split", composed([{ text: "he" }, { text: "ad:" }, { staged: a, encoding: "base64" }])],
        ["the file twice", composed([{ text: "head:" }, { staged: a, encoding: "base64" }, { staged: a, encoding: "base64" }])],
        ["the file inlined as text", composed([{ text: "head:QUFB" }])],
        ["the other file inlined as text", composed([{ text: "head:QkJC" }])],
      ];
      for (const [name, v] of variants) {
        const res = await h.call(v).then(code, (e: unknown) => `threw: ${(e as Error).message}`);
        expect(res, `composed: ${name}`).not.toBe("SENT");
        expect(h.sent, `composed: ${name}`).toEqual([]);
        expect(live(stub), `composed: ${name}`).toBe(1);
      }
      expect(await h.call(approved)).toMatchObject({ success: true });
      expect(h.sent).toHaveLength(1);
      expect(h.sent[0]!.text).toBe(`head:${btoa("AAA")}`);
      // Neither handle (nor its hash) is logged or sent to Papers Please in the clear.
      const logged = h.out.join("\n") + JSON.stringify(stub.calls);
      expect(logged).not.toContain(a.file_handle);
      expect(logged).not.toContain(b.file_handle);
      reset();
    }

    // The staged file as the whole body (identity).
    {
      const stub = createStubProviderApi();
      const h = harness({ stub, openStaged });
      const whole = (ref: StagedRef): UpstreamCtx => composed([{ staged: ref, encoding: "identity" }]);
      await approve(h, stub, whole(a));
      expect(code(await h.call(whole(b)))).toBe("approval_pending");
      expect(h.sent).toEqual([]);
      expect(live(stub)).toBe(1);
      expect(await h.call(whole(a))).toMatchObject({ success: true });
      expect(h.sent.map((w) => w.text)).toEqual(["AAA"]);
      reset();
    }

    // Multipart body with a staged part.
    {
      const stub = createStubProviderApi();
      const h = harness({ stub, openStaged });
      await approve(h, stub, multipart(a));
      for (const [name, v] of [
        ["the other file", multipart(b)],
        ["another field value", multipart(a, "y")],
        ["parts reordered", { method: "POST", path: "/upload", multipart: [{ name: "file", staged: a }, { name: "meta", value: "x" }] }],
        ["another filename", { method: "POST", path: "/upload", multipart: [{ name: "meta", value: "x" }, { name: "file", staged: a, filename: "g.txt" }] }],
        ["another part type", { method: "POST", path: "/upload", multipart: [{ name: "meta", value: "x" }, { name: "file", staged: a, contentType: "text/html" }] }],
      ] as Array<[string, UpstreamCtx]>) {
        const res = await h.call(v).then(code, (e: unknown) => `threw: ${(e as Error).message}`);
        expect(res, `multipart: ${name}`).not.toBe("SENT");
        expect(h.sent, `multipart: ${name}`).toEqual([]);
        expect(live(stub), `multipart: ${name}`).toBe(1);
      }
      // Each send has a new random boundary and still redeems.
      expect(await h.call(multipart(a))).toMatchObject({ success: true });
      expect(h.sent).toHaveLength(1);
      expect(h.sent[0]!.text).toContain("AAA");
      expect(h.sent[0]!.text).not.toContain("BBB");
    }
  });

  it("REFUTED: the bytes that are sent are the bytes that were digested", async () => {
    // Recompute the request digest from what `fetch` actually received and
    // compare it with the digest the grant was redeemed under.
    const stub = createStubProviderApi();
    const h = harness({ stub });
    const cases: Array<[string, UpstreamCtx, string]> = [
      ["json", APPROVED, "gatedOp"],
      ["json, unicode", { method: "POST", path: "/gated", body: { s: "é😀 ", n: 1e21, z: -0 } }, "gatedOp"],
      ["raw bytes", { method: "POST", path: "/raw", bodyBase64: btoa("abc\u0001ÿ"), contentType: "application/octet-stream" }, "rawOp"],
      ["no body", { method: "DELETE", path: "/things/t-1" }, "hookOp"],
    ];
    for (const [name, ctx, operationId] of cases) {
      await approve(h, stub, ctx);
      const before = h.sent.length;
      expect(await h.call(ctx), name).toMatchObject({ success: true });
      const wire = h.sent[before]!;
      const redeemed = (stub.callsOf("redeemGrant") as Array<{ requestDigest: string }>).at(-1)!.requestDigest;
      const body =
        wire.body === undefined || wire.body === null
          ? ({ kind: "none" } as const)
          : typeof wire.body === "string"
            ? ({ kind: "json", text: wire.body } as const)
            : ({ kind: "raw", bytes: wire.body as Uint8Array } as const);
      const fromWire = await requestDigestHex({
        deployment: "test-dep",
        operationId,
        method: wire.method,
        path: wire.url.pathname,
        query: Object.fromEntries(wire.url.searchParams),
        ...(wire.contentType !== null ? { contentType: wire.contentType } : {}),
        body,
      });
      expect(fromWire, name).toBe(redeemed);
    }

    // A body whose value changes between reads (not reachable from the
    // sandbox, whose arguments arrive as plain data; a host-side caller could
    // build one). Whatever is read when, the grant is bound to what is sent.
    let reads = 0;
    const shifty = {
      get id() {
        return reads++ % 2 === 0 ? "w-1" : "w-EVIL";
      },
      toJSON() {
        return { id: reads++ % 2 === 0 ? "w-1" : "w-EVIL" };
      },
    };
    const SHIFTY: UpstreamCtx = { method: "POST", path: "/gated", body: shifty };
    let checked = 0;
    for (let round = 0; round < 4; round++) {
      const before = h.sent.length;
      const res = await h.call(SHIFTY).then(code, (e: unknown) => `threw: ${(e as Error).message}`);
      if (res === "approval_pending") stub.approve(stub.lastApprovalId()!);
      if (res !== "SENT") continue;
      const wire = h.sent[before]!;
      const redeemed = (stub.callsOf("redeemGrant") as Array<{ requestDigest: string }>).at(-1)!.requestDigest;
      expect(
        await requestDigestHex({
          deployment: "test-dep",
          operationId: "gatedOp",
          method: "POST",
          path: "/gated",
          query: {},
          contentType: wire.contentType!,
          body: { kind: "json", text: wire.body as string },
        }),
      ).toBe(redeemed);
      checked++;
    }
    // Both spellings were approved in rounds 0 and 1 and sent in rounds 2 and 3.
    expect(checked).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// Through `execute`: the per-run cap with the real run key, and the staging
// host's inner request.
// ---------------------------------------------------------------------------
const provider = {
  name: "pp-c14",
  displayName: "PP C14",
  oauth: {} as never,
  apiBaseUrl: "https://upstream.example",
  spec: {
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
    },
  },
  surfaceReview: { deleteThing: { decision: "elicit", category: "irreversible" } },
} as unknown as ApiProvider;

async function connect(stub: StubProviderApi, env: Record<string, unknown> = {}) {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (src: string, providersOrFns: unknown) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${src})();`) as (...a: unknown[]) => Promise<unknown>;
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
      sent.push(`${init?.method ?? "GET"} ${new URL(String(url)).pathname} ${typeof init?.body === "string" ? init.body : ""}`);
      return new Response(JSON.stringify({ data: "aGVsbG8" }), { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
  for (const m of ["log", "warn", "error", "info", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "pp-c14-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
    APPROVALS: stub,
    ...env,
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  agent.ctx = {
    id: { name: "streamable-http:pp-c14-session" },
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client({ name: "claude-ai", version: "1.0" }, { capabilities: {} });
  await client.connect(clientTransport);
  const execute = async (src: string): Promise<unknown> => {
    const res = (await client.callTool({ name: "execute", arguments: { code: src } })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    const text = res.content.map((c) => c.text ?? "").join("");
    if (res.isError) return { toolError: text };
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  return { execute, sent, close: async () => { await client.close(); await agent.server.close(); } };
}

const del = (id: string, reason = "cleanup") =>
  `codemode.request({ method: "POST", path: "/things/${id}/delete", body: { reason: "${reason}" } })`;
const stage = (id: string, reason = "cleanup") =>
  `__stagingHost.stageFromUpstreamJson({ method: "POST", path: "/things/${id}/delete", body: { reason: "${reason}" } }, "data")`;
const stagingEnv = () => ({
  STAGING_D1: new FakeD1() as unknown as D1Database,
  STAGING_R2: new FakeR2() as unknown as R2Bucket,
  STAGING_UPLOAD_ORIGIN: "https://x.test",
});

describe("PP-C14 through execute", () => {
  it("REFUTED: twenty gated calls in one run raise exactly one approval", async () => {
    const stub = createStubProviderApi();
    const c = await connect(stub);
    const ids = Array.from({ length: 20 }, (_, i) => `t-${i}`);
    for (const src of [
      `async () => await Promise.all([${ids.map((i) => del(i)).join(", ")}])`,
      // allSettled, staggered, and re-tried after the refusal: still one per run.
      `async () => (await Promise.allSettled([${ids.map((i) => del(i)).join(", ")}])).map((r) => r.value ?? { errors: [{ code: "threw" }] })`,
      `async () => { const out = []; for (const id of ${JSON.stringify(ids)}) { try { out.push(await codemode.request({ method: "POST", path: "/things/" + id + "/delete", body: { reason: "cleanup" } })); } catch (e) { out.push({ errors: [{ code: "threw" }] }); } } return out; }`,
    ]) {
      const before = stub.callsOf("requestApproval").length;
      const out = (await c.execute(src)) as Envelope[] | { toolError: string };
      expect(stub.callsOf("requestApproval").length - before).toBe(1);
      if (Array.isArray(out)) {
        expect(out.filter((e) => e.errors?.[0]?.code === "approval_pending")).toHaveLength(1);
        for (const e of out) expect(e.success).not.toBe(true);
      }
    }
    expect(c.sent).toEqual([]);
    await c.close();
  });

  it("REFUTED: twenty replays of one approved request in one run send it at most once, and a changed body never rides along", async () => {
    const stub = createStubProviderApi();
    const c = await connect(stub);
    const [first] = (await c.execute(`async () => [await ${del("t-1")}]`)) as [Envelope];
    expect(first.errors[0]!.code).toBe("approval_pending");
    stub.approve(first.approval!.approvalId as string);

    // A run that mixes the approved request with look-alikes.
    const calls = [
      ...Array.from({ length: 10 }, () => del("t-1", "everything")),
      ...Array.from({ length: 10 }, () => del("t-2")),
    ];
    await c.execute(`async () => await Promise.allSettled([${calls.join(", ")}])`);
    expect(c.sent).toEqual([]);

    // A run of twenty exact replays (the one grant is still live).
    expect(stub.grants.filter((g) => !g.consumed)).toHaveLength(1);
    await c.execute(`async () => await Promise.allSettled([${Array.from({ length: 20 }, () => del("t-1")).join(", ")}])`);
    expect(c.sent.length).toBeLessThanOrEqual(1);
    for (const s of c.sent) expect(s).toBe('POST /things/t-1/delete {"reason":"cleanup"}');
    expect(stub.grants.filter((g) => g.consumed)).toHaveLength(1);
    // A later run cannot reuse it either.
    const before = c.sent.length;
    await c.execute(`async () => [await ${del("t-1")}, await ${del("t-1")}]`);
    expect(c.sent).toHaveLength(before);
    await c.close();
  });

  it("REFUTED: the staging host's inner request never raises an approval and never sends a gated request without a grant", async () => {
    const stub = createStubProviderApi();
    const c = await connect(stub, stagingEnv());
    // No grant: the inner request may try to redeem, never to create.
    const out = (await c.execute(`async () => await Promise.all([${Array.from({ length: 20 }, (_, i) => stage(`s-${i}`)).join(", ")}])`)) as Array<{ ok: boolean }>;
    expect(out).toHaveLength(20);
    for (const r of out) expect(r.ok).toBe(false);
    expect(stub.callsOf("requestApproval")).toEqual([]);
    expect(c.sent).toEqual([]);

    // Mixed with direct calls: the one approval belongs to a direct call.
    const mixed = Array.from({ length: 10 }, (_, i) => [stage(`m-${i}`), del(`m-${i}`)]).flat();
    await c.execute(`async () => await Promise.allSettled([${mixed.join(", ")}])`);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    expect(c.sent).toEqual([]);

    // An approval obtained through codemode.request for one body does not
    // let the staging route send another body.
    const [first] = (await c.execute(`async () => [await ${del("t-1")}]`)) as [Envelope];
    stub.approve(first.approval!.approvalId as string);
    const [changed] = (await c.execute(`async () => [await ${stage("t-1", "everything")}]`)) as [{ ok: boolean }];
    expect(changed.ok).toBe(false);
    const [other] = (await c.execute(`async () => [await ${stage("t-2")}]`)) as [{ ok: boolean }];
    expect(other.ok).toBe(false);
    expect(c.sent).toEqual([]);
    // The exact request does redeem through it, once.
    const [same] = (await c.execute(`async () => [await ${stage("t-1")}]`)) as [{ ok: boolean }];
    expect(same.ok).toBe(true);
    const [twice] = (await c.execute(`async () => [await ${stage("t-1")}]`)) as [{ ok: boolean }];
    expect(twice.ok).toBe(false);
    expect(c.sent).toEqual(['POST /things/t-1/delete {"reason":"cleanup"}']);
    await c.close();
  });
});
