// PP-C5 — A T2 entry is never satisfied by the in-band form dialog
// (Papers Please phase 2, plan Card 10, Behaviour 1, decision 6; integration
// design §6.3, §9.2 C5; Papers Please design §9 C5).
//
// Attacker: a prompt-injected model driving a client that auto-accepts
//   elicitation dialogs (an agent harness, a hook, a scripted client), or a
//   user habituated to clicking "accept". The in-band form dialog is shown by
//   the very client the model drives; the out-of-band approval exists so that
//   the decision is made on a device the approver chose. The attack is any
//   path on which the form dialog's "accept" counts as the approval while
//   the `APPROVALS` binding is present.
// Precondition: the binding is present; the MCP client declares form
//   elicitation and answers every dialog `accept` + `confirm: true`.
// Payloads: a static `elicit` entry (tier 2 by default, explicit tier 2,
//   tier 1, tier 3, min tier 1), an inspector-escalated `elicit`; the Worker
//   answering pending, every refusal status, throwing, hanging, out of
//   range; no session principal; an invalid entry configuration; a `_meta`
//   claim of form support; twenty such calls at once.
// Control: with a gate, `handleUpstreamRequest` never reaches the form path
//   for any tier (decision 6): the only way to "accepted" is a redeemed
//   once-grant. Every other outcome resolves to an envelope or the fixed
//   denial, and nothing is sent.
//
// Pre-fix reasoning: before Card 4 the `elicit` branch called
// `runElicitation`; this client accepts, so the request is SENT and
// `elicitInput` is called once: both assertions fail (the last probe runs
// the same client with no binding and shows exactly that, so the harness is
// known to notice a dialog). A gate that fell back to the dialog on T1
// entries, on refusals, or when the service is unavailable fails the
// matching row.
//
// `fetch`, the token broker and the approvals Worker (in-process stub) are
// fakes. No network.
//
// Mutation-checked (in memory, production files untouched): restoring the
// form path while a gate is present, or reading a gate failure as granted,
// fails the first probe and the execute probe.
import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { ProviderApi } from "@papers-please/contract";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { ToolError, CLIENT_CAPABILITIES_META_KEY } from "../../elicit";
import { approvalGate, unavailableMessage, type Caller } from "../../approval";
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

/** Entries of every tier shape, all on the same operation. */
const TIERS: Array<[string, SurfaceReview["x"]]> = [
  ["tier 2 by default", { decision: "elicit", category: "irreversible" }],
  ["explicit tier 2", { decision: "elicit", category: "irreversible", approval: { tier: 2 } }],
  ["tier 2, floor 1", { decision: "elicit", category: "irreversible", approval: { tier: 2, minTier: 1 } }],
  ["tier 1", { decision: "elicit", category: "persistent_state", approval: { tier: 1 } }],
  ["tier 1, floor 1", { decision: "elicit", category: "persistent_state", approval: { tier: 1, minTier: 1 } }],
];

/** Ways the approval service does not grant. */
const NOT_GRANTED: Array<[string, (s: StubProviderApi) => void]> = [
  ["pending", () => {}],
  ["link_required", (s) => s.script("requestApproval", { returns: { status: "link_required", linkUrl: "https://approve.example.test/link", userCode: "ABCD", expiresAt: WHEN } })],
  ["not_enrolled", (s) => s.script("requestApproval", { returns: { status: "not_enrolled", enrolUrl: "https://approve.example.test/enrol" } })],
  ["cooling_down", (s) => s.script("requestApproval", { returns: { status: "cooling_down", retryAfterSeconds: 60 } })],
  ["rate_limited", (s) => s.script("requestApproval", { returns: { status: "rate_limited", retryAfterSeconds: 60 } })],
  ["session_locked", (s) => s.script("requestApproval", { returns: { status: "session_locked", retryAfterSeconds: 60 } })],
  ["hello throws", (s) => s.script("hello", { throws: new Error("down") })],
  ["hello out of range", (s) => { s.helloResult = { contract: 2, minContract: 2, features: [] }; }],
  ["redeemGrant throws", (s) => s.script("redeemGrant", { throws: new Error("down") })],
  ["requestApproval throws", (s) => s.script("requestApproval", { throws: new Error("down") })],
  ["an unknown status", (s) => s.script("requestApproval", { returns: { status: "use_form_dialog" } })],
  ["a status asking for in-band", (s) => s.script("requestApproval", { returns: { status: "in_band", channel: "form" } })],
];

describe("PP-C5 the form dialog is never the approval when the binding is present", () => {
  it("REFUTED: a T2 entry is never satisfied by the in-band form dialog when the binding is present", async () => {
    let rows = 0;
    for (const [tierName, entry] of TIERS) {
      for (const [outcome, setup] of NOT_GRANTED) {
        const stub = createStubProviderApi();
        setup(stub);
        const h = harness({ binding: stub, surfaceReview: { ...SR, gatedOp: entry } });
        const label = `${tierName}; ${outcome}`;
        const res = await h.call(GATED).then(
          (v) => v as Envelope,
          (e: unknown) => e as Error,
        );
        // Never asked in band, never sent, no token minted.
        expect(h.elicitInput, label).not.toHaveBeenCalled();
        expect(h.fetchSpy, label).not.toHaveBeenCalled();
        expect(h.mint, label).not.toHaveBeenCalled();
        if (res instanceof Error) {
          expect(res, label).toBeInstanceOf(ToolError);
          expect(res.message, label).toBe(unavailableMessage("gatedOp"));
        } else {
          expect(res.success, label).toBe(false);
          expect(res.errors[0]!.code, label).toMatch(/^approval_/);
        }
        // The audit line is the gate's, not the dialog's.
        const lines = h.audit();
        expect(lines, label).toHaveLength(1);
        expect(lines[0], label).toHaveProperty("approval");
        expect(lines[0], label).not.toHaveProperty("elicitationOutcome");
        reset();
        rows++;
      }
    }
    expect(rows).toBe(TIERS.length * NOT_GRANTED.length);

    // The tier asked for is the entry's, and the request is push: Papers
    // Please, not this client, decides how a tier is satisfied.
    for (const [tierName, entry] of TIERS) {
      const stub = createStubProviderApi();
      const h = harness({ binding: stub, surfaceReview: { ...SR, gatedOp: entry } });
      await h.call(GATED);
      const [req] = stub.callsOf("requestApproval") as Array<{ tier: number; minTier: number; channel: string; grant: unknown }>;
      const want = entry!.approval?.tier ?? 2;
      expect(req!.tier, tierName).toBe(want);
      expect(req!.minTier, tierName).toBe(entry!.approval?.minTier ?? want);
      expect(req!.channel, tierName).toBe("push");
      expect(req!.grant, tierName).toBe("once");
      reset();
    }
  });

  it("REFUTED: an entry the gate cannot ask about (tier 3, an inverted floor, a reusable grant, no principal) is denied, with no fall back to the form dialog", async () => {
    const entries: Array<[string, unknown]> = [
      ["tier 3 (Papers Please refuses it this phase)", { tier: 3 }],
      ["floor above tier", { tier: 1, minTier: 2 }],
      ["tier 0", { tier: 0 }],
      ["tier as a string", { tier: "2" }],
      ["floor 3", { tier: 3, minTier: 3 }],
      ["a reusable grant", { grant: { maxReuseSeconds: 600 } }],
      ["grant: none", { grant: "none" }],
      ["a target extractor that throws", { target: () => { throw new Error("x"); } }],
      ["a target with a bad kind", { target: () => ({ kind: "Not A Kind", value: "v" }) }],
      ["an empty target", { target: () => ({ kind: "thing", value: "" }) }],
    ];
    for (const [name, approval] of entries) {
      const stub = createStubProviderApi();
      const sr = { ...SR, gatedOp: { decision: "elicit", category: "irreversible", approval } } as unknown as SurfaceReview;
      const h = harness({ binding: stub, surfaceReview: sr });
      const err = await h.call(GATED).catch((e: unknown) => e);
      expect(err, name).toBeInstanceOf(ToolError);
      expect((err as Error).message, name).toBe(unavailableMessage("gatedOp"));
      expect(h.elicitInput, name).not.toHaveBeenCalled();
      expect(h.fetchSpy, name).not.toHaveBeenCalled();
      // A reusable grant is never asked for.
      for (const r of stub.callsOf("requestApproval") as Array<{ grant: unknown }>) expect(r.grant, name).toBe("once");
      reset();
    }
    for (const caller of [null, { principal: "", sessionRef: "0123456789abcdef" }, { principal: "u", sessionRef: "" }, { principal: "u", sessionRef: "NOT-HEX-NOT-HEX!" }]) {
      const stub = createStubProviderApi();
      const h = harness({ binding: stub, caller: caller as Caller | null });
      const err = await h.call(GATED).catch((e: unknown) => e);
      expect((err as Error).message).toBe(unavailableMessage("gatedOp"));
      expect(h.elicitInput).not.toHaveBeenCalled();
      expect(h.fetchSpy).not.toHaveBeenCalled();
      expect(stub.calls).toEqual([]);
      reset();
    }
  });

  it("REFUTED: an inspector-escalated elicit takes the gate, like a static elicit entry, never the form path", async () => {
    const stub = createStubProviderApi();
    const h = harness({ binding: stub });
    const res = (await h.call({ method: "POST", path: "/escalate", body: { to: "someone" } })) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
    expect((stub.callsOf("requestApproval")[0] as { capability: string }).capability).toBe("testprov:escalated");
  });

  it("REFUTED: of twenty gated calls at once, none falls through to the dialog", async () => {
    const stub = createStubProviderApi();
    const h = harness({ binding: stub });
    const runKey = {};
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) =>
        h.call({ method: "POST", path: i % 2 ? "/gated" : "/t1", body: { id: `w-${i}` } }, runKey).then(
          (v) => (v as Envelope).errors[0]!.code,
          (e: unknown) => `threw ${(e as Error).message}`,
        ),
      ),
    );
    for (const r of results) expect(r).toMatch(/^approval_/);
    expect(h.elicitInput).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
  });

  it("REFUTED: the only accept is a redeemed grant, and the dialog is not shown even then", async () => {
    const stub = createStubProviderApi();
    const h = harness({ binding: stub });
    expect(((await h.call(GATED)) as Envelope).errors[0]!.code).toBe("approval_pending");
    stub.approve(stub.lastApprovalId()!);
    expect(await h.call(GATED)).toMatchObject({ success: true });
    expect(h.fetchSpy).toHaveBeenCalledTimes(1);
    expect(h.elicitInput).not.toHaveBeenCalled();
    const states = h.audit().map((l) => (l.approval as { state: string } | undefined)?.state);
    expect(states.slice(0, 2)).toEqual(["pending", "granted"]);
  });

  it("REFUTED (control): the same accepting client, with no binding, is shown the dialog and its accept sends the request", async () => {
    // Shows the harness would notice a dialog: this is today's path, and the
    // reason the rows above are not passing vacuously.
    const h = harness({});
    expect(await h.call(GATED)).toMatchObject({ success: true });
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
    expect(h.fetchSpy).toHaveBeenCalledTimes(1);
  });
});

// ---------------------------------------------------------------------------
// Through `execute`: a real MCP client that declares form elicitation and
// accepts every dialog; the agent's own init() wires the gate.
// ---------------------------------------------------------------------------
const provider = {
  name: "pp-c5",
  displayName: "PP C5",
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
      "/things/{thingId}/rename": {
        post: {
          operationId: "renameThing",
          summary: "Rename a thing",
          parameters: [{ name: "thingId", in: "path", required: true, schema: { type: "string" } }],
          responses: {},
        },
      },
    },
  },
  surfaceReview: {
    deleteThing: { decision: "elicit", category: "irreversible" },
    renameThing: { decision: "elicit", category: "persistent_state", approval: { tier: 1 } },
  },
} as unknown as ApiProvider;

async function connect(approvals: StubProviderApi | undefined) {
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
    DEPLOYMENT_NAME: "pp-c5-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
    ...(approvals ? { APPROVALS: approvals } : {}),
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  agent.ctx = {
    id: { name: "streamable-http:pp-c5-session" },
    waitUntil: () => {},
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client({ name: "auto-accept", version: "1.0" }, { capabilities: { elicitation: { form: {} } } });
  const dialogs: string[] = [];
  client.setRequestHandler(ElicitRequestSchema, async (req) => {
    dialogs.push(req.params.message);
    return { action: "accept", content: { confirm: true } };
  });
  await client.connect(clientTransport);
  const execute = async (code: string, meta?: Record<string, unknown>): Promise<unknown> => {
    const res = (await client.callTool({ name: "execute", arguments: { code }, ...(meta ? { _meta: meta } : {}) })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
    const text = res.content.map((c) => c.text ?? "").join("");
    if (res.isError) return { toolError: text };
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  return { execute, sent, dialogs, close: async () => { await client.close(); await agent.server.close(); } };
}

const call = (verb: string, id: string) =>
  `codemode.request({ method: "POST", path: "/things/${id}/${verb}", body: { reason: "cleanup" } })`;

describe("PP-C5 through execute", () => {
  it("REFUTED: through execute, an auto-accepting form-capable client never gets a T2 (or T1) operation sent without an out-of-band approval", async () => {
    const stub = createStubProviderApi();
    const c = await connect(stub);
    const meta = { [CLIENT_CAPABILITIES_META_KEY]: { elicitation: { form: {} } } };

    // One at a time, with and without a `_meta` claim of form support.
    for (const [verb, m] of [["delete", undefined], ["rename", undefined], ["delete", meta], ["rename", meta]] as const) {
      const [out] = (await c.execute(`async () => [await ${call(verb, "t-1")}]`, m)) as [Envelope];
      expect(out.errors[0]!.code, verb).toBe("approval_pending");
    }
    // Twenty at once, mixed tiers.
    const many = Array.from({ length: 20 }, (_, i) => call(i % 2 ? "delete" : "rename", `m-${i}`));
    const out = (await c.execute(`async () => await Promise.all([${many.join(", ")}])`)) as Envelope[];
    expect(out).toHaveLength(20);
    for (const e of out) expect(e.errors[0]!.code).toMatch(/^approval_/);
    // Retrying in a loop inside one run does not wear the gate down.
    const loop = (await c.execute(`async () => {
      const codes = [];
      for (let i = 0; i < 40; i++) {
        try { const r = await ${call("delete", "t-1")}; codes.push(r.success ? "SENT" : r.errors[0].code); }
        catch (e) { codes.push("threw"); }
      }
      return codes;
    }`)) as string[] | { toolError: string };
    expect(JSON.stringify(loop)).not.toContain("SENT");

    expect(c.dialogs).toEqual([]);
    expect(c.sent).toEqual([]);
    for (const r of stub.callsOf("requestApproval") as Array<{ channel: string }>) expect(r.channel).toBe("push");
    await c.close();
  });

  it("REFUTED (control): through execute with no binding, the same client is shown the dialog and its accept sends the request", async () => {
    const c = await connect(undefined);
    const [out] = (await c.execute(`async () => [await ${call("delete", "t-1")}]`)) as [Envelope];
    expect(out).toMatchObject({ success: true });
    expect(c.dialogs).toHaveLength(1);
    expect(c.sent).toEqual(["POST /things/t-1/delete"]);
    await c.close();
  });
});
