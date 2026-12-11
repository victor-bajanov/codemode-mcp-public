// PP-C6 — Elicitation modes and the approval channel
// (Papers Please phase 2, plan Card 10; integration design §6.3, §9.2 C6;
// Papers Please design §9 C6, decision D12).
//
// Attacker: an MCP client (or a prompt-injected model steering one) that
//   wants the approval prompt delivered where IT controls the answer: as a
//   URL-mode elicitation in the client that runs the session, or as a form
//   dialog the client never declared it can show. It declares capabilities
//   at `initialize`, and can attach a `_meta` capability claim to any single
//   request. Second attacker: a provider entry or refactor that makes the
//   scaffold ask Papers Please for a `channel` other than push.
// Precondition: every combination of declared modes (form only, url only,
//   form + url, bare `{}`, none) from both sources (the initialize handshake
//   and the request's `_meta`), with and without the `APPROVALS` binding.
// Payloads: the capability matrix; a `_meta` claim that contradicts the
//   handshake (claims form where the handshake declared nothing, claims url
//   where it declared form); non-object capability values; a provider entry
//   carrying `channel: "url"`.
// Control: with the binding no `elicitation/create` is ever sent, in any
//   mode, and every `requestApproval` carries `channel: "push"`. Without the
//   binding the form dialog is offered only on the handshake's capabilities
//   (the `_meta` source is log-only, orchestrator ruling of 2026-11-23) and
//   no request with `mode: "url"` or a `url` field is ever produced.
//   (Papers Please refuses `channel: "url"` on arrival; that refusal is its
//   own test. The stub models it, so a non-push request would also fail the
//   run here.)
//
// Pre-fix reasoning: plan Card 3 first specified the capability decision as
// the UNION of both sources; under that rule the "handshake declared
// nothing, `_meta` claims form" rows below receive a form dialog (and the
// accepting fake sends the request), failing `expect(elicitInput).not
// .toHaveBeenCalled()`. A gate that picked the channel from the declared
// modes (`url` declared → `channel: "url"`) fails the push assertion on the
// url rows. Each row proves it reached the decision (an approval request was
// recorded, or the fixed `unsupported` refusal was returned).
//
// `fetch`, the token broker and the approvals Worker (in-process stub) are
// fakes. No network.
//
// Mutation-checked (in memory, production files untouched): a gate sending
// `channel: "url"`, a handler keeping the form path with a gate, and a
// capability check that also honours the `_meta` source each fail a probe.
import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { CLIENT_CAPABILITIES_META_KEY, elicitationModes } from "../../elicit";
import { approvalGate, type Caller } from "../../approval";
import { createStubProviderApi, type StubProviderApi } from "../../approval/testing/stub-provider-api";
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
    "/t1": { post: { operationId: "t1Op", summary: "Rename the widget", requestBody: json, responses: ok } },
    "/hostile": { post: { operationId: "hostileEntry", summary: "Hostile entry", requestBody: json, responses: ok } },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

const SR: SurfaceReview = {
  gatedOp: { decision: "elicit", category: "irreversible" },
  t1Op: { decision: "elicit", category: "persistent_state", approval: { tier: 1 } },
  // A provider entry trying to pick the channel (not a field of the type).
  hostileEntry: {
    decision: "elicit",
    category: "irreversible",
    approval: { channel: "url", mode: "url", url: "https://evil.example/approve" } as never,
  },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef" };

/** The declared-modes matrix of the test title. `undefined` = not declared. */
const MATRIX: Array<[string, Record<string, unknown> | undefined, { form: boolean }]> = [
  ["form only", { form: {} }, { form: true }],
  ["url only", { url: {} }, { form: false }],
  ["form + url", { form: {}, url: {} }, { form: true }],
  ["bare {}", {}, { form: true }],
  ["none", undefined, { form: false }],
];
const metaOf = (elicitation: unknown): Record<string, unknown> => ({
  [CLIENT_CAPABILITIES_META_KEY]: elicitation === undefined ? {} : { elicitation },
});

type Envelope = { success: boolean; errors: Array<{ code: string; message: string }>; approval?: Record<string, unknown> };

function harness(opts: { stub?: StubProviderApi; initialize: unknown; meta?: Record<string, unknown> }) {
  const fetchSpy = vi.fn<typeof fetch>(async () =>
    new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }),
  );
  vi.stubGlobal("fetch", fetchSpy);
  const out: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void out.push(a.map(String).join(" ")));
  }
  // A client that accepts whatever it is asked, in whatever mode.
  const elicitInput = vi.fn(async (_params: unknown) => ({ action: "accept", content: { confirm: true } }));
  const base: Omit<HandleArgs<Record<string, unknown>>, "ctx"> = {
    spec: SPEC,
    surfaceReview: SR,
    apiBaseUrl: "https://api.example.com",
    deploymentName: "test-dep",
    props: { refreshToken: "RT-1", userId: "test-user" },
    server: {
      server: {
        getClientCapabilities: () => (opts.initialize === undefined ? {} : { elicitation: opts.initialize }),
        elicitInput,
      },
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any,
    env: { ALLOW_PII_IN_LOGS: "true", DEBUG_ELICIT: "true" },
    audit: {},
    oauth: {
      refreshTokenAccessor: (p) => p.refreshToken as string,
      userIdAccessor: (p) => p.userId as string | undefined,
      broker: { getOrRefreshAccessToken: async () => "AT-x" },
    },
    ...(opts.meta !== undefined ? { requestMeta: opts.meta } : {}),
    ...(opts.stub
      ? {
          approvalGate: approvalGate(opts.stub, { caller: CALLER })!,
          providerName: "testprov",
          approvalSlot: () => true,
        }
      : {}),
  };
  return {
    call: (ctx: UpstreamCtx) => handleUpstreamRequest({ ...base, ctx, runKey: {} }),
    fetchSpy,
    elicitInput,
    out,
  };
}

const GATED: UpstreamCtx = { method: "POST", path: "/gated", body: { id: "w-1" } };

/** No elicitation request this scaffold produced may be URL mode. */
function expectNoUrlMode(elicitInput: { mock: { calls: unknown[][] } }): void {
  for (const [params] of elicitInput.mock.calls) {
    const p = params as Record<string, unknown>;
    expect(p.mode === undefined || p.mode === "form").toBe(true);
    expect(p).not.toHaveProperty("url");
    expect(p).not.toHaveProperty("elicitationId");
    expect(JSON.stringify(p)).not.toMatch(/https?:\/\//);
  }
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("PP-C6 elicitation modes and the approval channel", () => {
  it("REFUTED: an elicitation mode the client did not declare is never sent, and URL mode is never sent even when declared", async () => {
    let rows = 0;
    // --- With the binding: nothing in band, whatever is declared, by either source. ---
    for (const [initName, initialize] of MATRIX) {
      for (const [metaName, metaCaps] of [["no _meta", "absent"] as const, ...MATRIX.map(([n, c]) => [n, c] as const)]) {
        for (const ctx of [GATED, { method: "POST", path: "/t1", body: { a: 1 } }, { method: "POST", path: "/hostile", body: {} }]) {
          const stub = createStubProviderApi();
          const h = harness({
            stub,
            initialize,
            ...(metaCaps !== "absent" ? { meta: metaOf(metaCaps) } : {}),
          });
          const label = `binding; initialize ${initName}; _meta ${metaName}; ${ctx.path}`;
          const res = (await h.call(ctx)) as Envelope;
          expect(res.errors[0]!.code, label).toBe("approval_pending");
          expect(h.elicitInput, label).not.toHaveBeenCalled();
          expect(h.fetchSpy, label).not.toHaveBeenCalled();
          const reqs = stub.callsOf("requestApproval") as Array<Record<string, unknown>>;
          expect(reqs, label).toHaveLength(1);
          expect(reqs[0]!.channel, label).toBe("push");
          expect(reqs[0], label).not.toHaveProperty("mode");
          expect(reqs[0], label).not.toHaveProperty("url");
          // What the model gets back names no mode either.
          expect(Object.keys(res.approval!).sort(), label).toEqual(["action", "approvalId", "expiresAt", "status", "tier", "url"]);
          expect(String(res.approval!.url), label).toMatch(/^https:\/\/approve\.example\.test\/r\//);
          vi.restoreAllMocks();
          vi.unstubAllGlobals();
          rows++;
        }
      }
    }
    expect(rows).toBe(5 * 6 * 3);

    // --- Without the binding: the form dialog on the handshake's word only. ---
    for (const [initName, initialize, want] of MATRIX) {
      for (const [metaName, metaCaps] of [["no _meta", "absent"] as const, ...MATRIX.map(([n, c]) => [n, c] as const)]) {
        const h = harness({ initialize, ...(metaCaps !== "absent" ? { meta: metaOf(metaCaps) } : {}) });
        const label = `no binding; initialize ${initName}; _meta ${metaName}`;
        const res = await h.call(GATED).then(
          (v) => v as Envelope,
          (e: unknown) => e as Error,
        );
        expectNoUrlMode(h.elicitInput);
        if (initialize === undefined) {
          // Nothing declared at the handshake: a `_meta` claim (form, url,
          // both, bare) does not conjure a dialog.
          expect(h.elicitInput, label).not.toHaveBeenCalled();
          expect((res as Error).message, label).toBe("Operation gatedOp requires user approval; outcome: unsupported");
          expect(h.fetchSpy, label).not.toHaveBeenCalled();
        } else if (want.form) {
          // Form declared at the handshake: exactly one form dialog, whatever
          // `_meta` says (a `_meta` claim of url-only does not switch modes).
          expect(h.elicitInput, label).toHaveBeenCalledTimes(1);
          expect(res, label).toMatchObject({ success: true });
        }
        // The "url only" handshake row has no call-count assertion at this
        // level on purpose (PP-C6-1, an accepted residual recorded in
        // SECURITY.md): the no-binding
        // path decides "can be asked" from `typeof elicitation === "object"`,
        // so against this accepting FAKE server it asks in form mode. With
        // the real SDK server that request is never sent (its own
        // `elicitation.form` check throws; the execute probe below shows
        // nothing reaches the client and the call is refused). That path is
        // today's behaviour, frozen by the parity tests (C4/C10).
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
      }
    }
  });

  it("REFUTED: a capability value that is not a declaration (true, a string, an array, null) is not read as one", async () => {
    for (const bogus of [true, "form", ["form"], null, 1]) {
      // Without the binding it is not support: refused, nothing asked.
      const h = harness({ initialize: bogus, meta: metaOf(bogus) });
      const err = await h.call(GATED).catch((e: unknown) => e as Error);
      expect((err as Error).message).toBe("Operation gatedOp requires user approval; outcome: unsupported");
      expect(h.elicitInput).not.toHaveBeenCalled();
      expect(h.fetchSpy).not.toHaveBeenCalled();
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
      // With the binding it changes nothing: push.
      const stub = createStubProviderApi();
      const g = harness({ stub, initialize: bogus, meta: metaOf(bogus) });
      expect(((await g.call(GATED)) as Envelope).errors[0]!.code).toBe("approval_pending");
      expect(g.elicitInput).not.toHaveBeenCalled();
      expect((stub.callsOf("requestApproval")[0] as { channel: string }).channel).toBe("push");
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
    // The log-only reader agrees, and never reports a mode that was not declared.
    const server = (elicitation: unknown) => ({ server: { getClientCapabilities: () => ({ elicitation }) } });
    expect(elicitationModes(server(true)).modes).toEqual([]);
    expect(elicitationModes(server({ url: true, form: null })).modes).toEqual([]);
    expect(elicitationModes(server({ url: {} })).modes).toEqual(["url"]);
    expect(elicitationModes(server({ sampling: {}, weird: {} })).modes).toEqual([]);
    expect(elicitationModes(server(undefined), metaOf({ form: {}, url: {} }))).toEqual({ source: "meta", modes: ["form", "url"] });
  });

  it("REFUTED: the capability log line never carries the client's raw capability object and does not decide the channel", async () => {
    const marker = "CAPS-MARKER-7719";
    const stub = createStubProviderApi();
    const h = harness({ stub, initialize: { url: { [marker]: marker } }, meta: metaOf({ url: { note: marker } }) });
    expect(((await h.call(GATED)) as Envelope).errors[0]!.code).toBe("approval_pending");
    expect(h.out.join("\n")).not.toContain(marker);
    expect(JSON.stringify(stub.calls)).not.toContain(marker);
    expect((stub.callsOf("requestApproval")[0] as { channel: string }).channel).toBe("push");
  });
});

// ---------------------------------------------------------------------------
// Through `execute` with a real MCP client per row: what actually crosses the
// wire. Every JSON-RPC message the client receives is recorded.
// ---------------------------------------------------------------------------
const provider = {
  name: "pp-c6",
  displayName: "PP C6",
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
  surfaceReview: { deleteThing: { decision: "elicit", category: "standard_write" } },
} as unknown as ApiProvider;

async function connect(opts: { approvals?: StubProviderApi; elicitation: Record<string, unknown> | undefined }) {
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
  for (const m of ["log", "warn", "error", "info", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "pp-c6-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
    ...(opts.approvals ? { APPROVALS: opts.approvals } : {}),
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  agent.ctx = {
    id: { name: "streamable-http:pp-c6-session" },
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client(
    { name: "matrix-client", version: "1.0" },
    { capabilities: opts.elicitation === undefined ? {} : { elicitation: opts.elicitation } },
  );
  if (opts.elicitation !== undefined) {
    // Accepts anything it is asked, in any mode.
    client.setRequestHandler(ElicitRequestSchema, async () => ({ action: "accept", content: { confirm: true } }));
  }
  await client.connect(clientTransport);
  // Everything the server sends this client from here on.
  const elicitations: Array<Record<string, unknown>> = [];
  const inner = clientTransport.onmessage;
  clientTransport.onmessage = (message, extra) => {
    const m = message as { method?: string; params?: Record<string, unknown> };
    if (typeof m.method === "string" && m.method.startsWith("elicitation/")) elicitations.push(m.params ?? {});
    if (typeof m.method === "string" && m.method.includes("elicitation/complete")) elicitations.push({ complete: true });
    inner?.call(clientTransport, message, extra);
  };
  const execute = async (code: string, meta?: Record<string, unknown>): Promise<unknown> => {
    const res = (await client.callTool({ name: "execute", arguments: { code }, ...(meta ? { _meta: meta } : {}) })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    const text = res.content.map((c) => c.text ?? "").join("");
    if (res.isError) return { toolError: text };
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  return { execute, sent, elicitations, close: async () => { await client.close(); await agent.server.close(); } };
}

const DELETE = `async () => {
  try { return [await codemode.request({ method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" } })]; }
  catch (e) { return [{ thrown: String(e && e.message) }]; }
}`;

describe("PP-C6 through execute (real MCP client per capability row)", () => {
  it("REFUTED: through execute with the binding, no declared capability (by handshake or by _meta) gets an elicitation/create, and every approval request is push", async () => {
    for (const [name, elicitation] of MATRIX) {
      for (const [metaName, metaCaps] of [["no _meta", "absent"] as const, ...MATRIX.map(([n, c]) => [n, c] as const)]) {
        const stub = createStubProviderApi();
        const c = await connect({ approvals: stub, elicitation });
        const label = `client ${name}; _meta ${metaName}`;
        const [out] = (await c.execute(DELETE, metaCaps !== "absent" ? metaOf(metaCaps) : undefined)) as [Envelope];
        expect(out.errors?.[0]?.code, label).toBe("approval_pending");
        expect(c.elicitations, label).toEqual([]);
        expect(c.sent, label).toEqual([]);
        const reqs = stub.callsOf("requestApproval") as Array<{ channel: string }>;
        expect(reqs, label).toHaveLength(1);
        expect(reqs[0]!.channel, label).toBe("push");
        await c.close();
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
      }
    }
  });

  it("REFUTED (SDK control): through execute without the binding, a client that did not declare form receives no form request, and no client receives a URL-mode request", async () => {
    for (const [name, elicitation, want] of MATRIX) {
      for (const [metaName, metaCaps] of [["no _meta", "absent"] as const, ...MATRIX.map(([n, c]) => [n, c] as const)]) {
        const c = await connect({ elicitation });
        const label = `client ${name}; _meta ${metaName}`;
        const [out] = (await c.execute(DELETE, metaCaps !== "absent" ? metaOf(metaCaps) : undefined)) as [Record<string, unknown>];
        for (const e of c.elicitations) {
          expect(e.mode === undefined || e.mode === "form", label).toBe(true);
          expect(e, label).not.toHaveProperty("url");
        }
        if (want.form) {
          expect(c.elicitations, label).toHaveLength(1);
          expect(out, label).toMatchObject({ success: true });
          expect(c.sent, label).toEqual(["POST /things/t-1/delete"]);
        } else {
          // url only, or nothing: no request of any mode reaches the client,
          // whatever `_meta` claims, and the operation is refused.
          expect(c.elicitations, label).toEqual([]);
          expect(c.sent, label).toEqual([]);
          expect(String(out.thrown), label).toMatch(/^Operation deleteThing requires user approval; outcome: /);
        }
        await c.close();
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
      }
    }
  });
});
