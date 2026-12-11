// The approval gate end to end through `execute` (Papers Please phase 2,
// Card 6). The agent's real init() builds the MCP server with the in-process
// stub Worker on `env.APPROVALS`; a real MCP client calls `execute` and
// `await_approval`; the codemode sandbox string is evaluated in Node with the
// real capability wiring. Only `fetch`, the token broker, the Papers Please
// Worker (stub) and the client's answer to a dialog are fakes.

import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { FakeD1 } from "../staging/__tests__/__fixtures__/fake-d1";
import { FakeR2 } from "../staging/__tests__/__fixtures__/fake-r2";
import { createGuardedExecutor, createProviderMcpAgent, requireApprovalSlot, takeApprovalSlot } from "../mcp-agent-factory";
import { approvalGate, ApprovalUnavailable, unavailableMessage, sessionRefOf } from "../approval";
import { createStubProviderApi, type StubProviderApi } from "../approval/testing/stub-provider-api";
import { AWAIT_APPROVAL_DESCRIPTION, AWAIT_APPROVAL_NEXT } from "../approval/await-approval";
import { APPROVAL_RUN_STOPPED_CODE } from "../run-guard";
import {
  APPROVAL_PENDING_MESSAGE,
  APPROVAL_ONE_PER_RUN_MESSAGE,
  APPROVAL_NEEDS_REQUEST_MESSAGE,
} from "../request-handler";
import type { ApiProvider } from "../api-provider";
import { buildProviderDocs, APPROVALS_STAGING_NOTE } from "../descriptions/docs";
import { APPROVALS_BLOCK } from "../descriptions/fragments";

const SPEC = {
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
    "/things": { get: { operationId: "listThings", summary: "List things", responses: {} } },
    "/notes": { post: { operationId: "writeNote", summary: "Write a note", responses: {} } },
  },
};

const provider = {
  name: "approvals-e2e",
  displayName: "Approvals e2e",
  oauth: {} as never,
  apiBaseUrl: "https://upstream.example",
  spec: SPEC,
  surfaceReview: {
    deleteThing: { decision: "elicit", category: "standard_write" },
    listThings: { decision: "allow", category: "standard_read" },
    writeNote: { decision: "allow", category: "standard_write" },
  },
} as unknown as ApiProvider;

const broker = { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) };
const SESSION_ID = "session-one";

/** Evaluates the codemode-generated sandbox string in Node and records the
 *  names of the host providers each run was handed. */
function stubExecutorWithNodeEval(): string[][] {
  const runs: string[][] = [];
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = Array.isArray(providersOrFns)
      ? (providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
      : [];
    runs.push(providers.map((p) => p.name));
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
  return runs;
}

function stubUpstream(): string[] {
  const sent: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: unknown, init?: RequestInit) => {
      const path = new URL(String(url)).pathname;
      sent.push(`${init?.method ?? "GET"} ${path}`);
      return new Response(JSON.stringify({ from: path, data: "aGVsbG8" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }),
  );
  return sent;
}

function quietLogs(): string[] {
  const lines: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  return lines;
}

interface ConnectOpts {
  approvals?: StubProviderApi | null;
  elicitation?: boolean;
  env?: Record<string, unknown>;
  props?: Record<string, unknown>;
  sessionId?: string;
  /** No MCP session id: `getSessionId()` throws. */
  noSessionId?: boolean;
}

/** The agent's real init(); one connection is one MCP session. Without
 *  `approvals` the env has no `APPROVALS` key at all. */
async function connect(opts: ConnectOpts = {}) {
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "approvals-deployment",
    TOKEN_BROKER: broker,
    ...(opts.approvals ? { APPROVALS: opts.approvals } : {}),
    ...(opts.env ?? {}),
  };
  agent.props = opts.props ?? { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  const pending: Array<Promise<unknown>> = [];
  agent.ctx = {
    ...(opts.noSessionId ? { id: {} } : { id: { name: `streamable-http:${opts.sessionId ?? SESSION_ID}` } }),
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(serverTransport);
  const client = new Client(
    { name: "claude-ai", version: "1.0" },
    { capabilities: opts.elicitation ? { elicitation: {} } : {} },
  );
  const dialogs: string[] = [];
  if (opts.elicitation) {
    client.setRequestHandler(ElicitRequestSchema, async (req) => {
      dialogs.push(req.params.message);
      return { action: "accept", content: { confirm: true } };
    });
  }
  await client.connect(clientTransport);
  const callTool = async (name: string, args: Record<string, unknown>, meta?: Record<string, unknown>) =>
    (await client.callTool({ name, arguments: args, ...(meta ? { _meta: meta } : {}) })) as {
      isError?: boolean;
      content: Array<{ text?: string }>;
    };
  /** Runs `code`; returns the sandbox's (array) return value, or the error text. */
  const execute = async (code: string, meta?: Record<string, unknown>): Promise<unknown> => {
    const res = await callTool("execute", { code }, meta);
    const text = res.content.map((c) => c.text ?? "").join("");
    if (res.isError) return { toolError: text };
    return JSON.parse(text.slice(text.indexOf("["), text.lastIndexOf("]") + 1));
  };
  const awaitApproval = async (args: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const res = await callTool("await_approval", args);
    expect(res.isError).not.toBe(true);
    return JSON.parse(res.content.map((c) => c.text ?? "").join("")) as Record<string, unknown>;
  };
  return {
    agent,
    client,
    execute,
    awaitApproval,
    dialogs,
    flush: async () => {
      await Promise.all(pending);
    },
    close: async () => {
      await client.close();
      await agent.server.close();
    },
  };
}

const deleteCall = (id: string) =>
  `codemode.request({ method: "POST", path: "/things/${id}/delete", body: { reason: "cleanup" } })`;
const ONE_DELETE = `async () => [await ${deleteCall("t-1")}]`;

type Envelope = {
  success: boolean;
  status: number;
  errors: Array<{ code: string; message: string }>;
  approval?: Record<string, unknown>;
};

describe("approval gate through execute (Card 6)", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("tools/list with the binding lists await_approval (read-only) and the approvals docs section", async () => {
    const stub = createStubProviderApi();
    const { client, close } = await connect({ approvals: stub });
    const { tools } = await client.listTools();
    const t = tools.find((x) => x.name === "await_approval");
    expect(t).toBeDefined();
    expect(t!.description).toBe(AWAIT_APPROVAL_DESCRIPTION);
    expect(t!.annotations).toMatchObject({ readOnlyHint: true });
    const schema = t!.inputSchema as { properties: Record<string, unknown>; required?: string[] };
    expect(Object.keys(schema.properties).sort()).toEqual(["approvalId", "waitSeconds"]);
    expect(schema.required).toEqual(["approvalId"]);
    const docs = tools.find((x) => x.name === "docs") as unknown as {
      inputSchema: { properties: { section: { enum: string[] } } };
    };
    expect(docs.inputSchema.properties.section.enum).toContain("approvals");
    const execute = tools.find((x) => x.name === "execute")!;
    expect(execute.description).toContain("approval_pending");
    // tools/list itself made no RPC to the approval service.
    expect(stub.calls).toEqual([]);
    await close();
  });

  it("without the binding: no await_approval, no approvals section, and the session id is never read", async () => {
    const { client, agent, close } = await connect();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).not.toContain("await_approval");
    const docs = tools.find((x) => x.name === "docs") as unknown as {
      inputSchema: { properties: { section: { enum: string[] } } };
    };
    expect(docs.inputSchema.properties.section.enum).not.toContain("approvals");
    expect(tools.find((x) => x.name === "execute")!.description).not.toContain("approval_pending");
    expect(agent.approvalMemory).toBeUndefined();
    await close();
  });

  it("the binding without a session principal: no await_approval, and a gated call is denied (fixed text)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { client, execute, close } = await connect({ approvals: stub, props: { refreshToken: "RT" } });
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).not.toContain("await_approval");
    // CR finding 7: nothing advertises an approval route the deployment cannot use.
    const docsTool = tools.find((x) => x.name === "docs") as unknown as {
      inputSchema: { properties: { section: { enum: string[] } } };
    };
    expect(docsTool.inputSchema.properties.section.enum).not.toContain("approvals");
    const out = (await execute(ONE_DELETE)) as { toolError?: string };
    expect(out.toolError).toContain(unavailableMessage("deleteThing"));
    expect(sent).toEqual([]);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    await close();
  });

  it("the binding and a principal but no session id: nothing is advertised, a gated call is denied, audited no-session-ref", async () => {
    // CR finding 7: `await_approval` is not registered without a sessionRef,
    // so the docs and the compact description must not promise it either, and
    // the deny reason says what is missing (the principal is present).
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { client, execute, flush, close } = await connect({ approvals: stub, noSessionId: true });
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).not.toContain("await_approval");
    const docs = tools.find((x) => x.name === "docs") as unknown as {
      inputSchema: { properties: { section: { enum: string[] } } };
    };
    expect(docs.inputSchema.properties.section.enum).not.toContain("approvals");
    expect(tools.find((x) => x.name === "execute")!.description).not.toContain("approval_pending");
    const out = (await execute(ONE_DELETE)) as { toolError?: string };
    expect(out.toolError).toContain(unavailableMessage("deleteThing"));
    expect(sent).toEqual([]);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    await flush();
    const audit = logs.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, any>);
    const denied = audit.find((a) => a.approval?.state === "unavailable");
    expect(denied?.reason).toBe("no-session-ref");
    await close();
  });

  it.each([
    ["a client without elicitation (Claude.ai shape)", false],
    ["a form-capable client (never shown a form)", true],
  ])("the phase exit, against the stub, with %s: pending → await → approved → replay sends once", async (_l, elicitation) => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, awaitApproval, dialogs, flush, close } = await connect({ approvals: stub, elicitation });

    // 1. The gated call resolves to the pending envelope; nothing is sent.
    const [first] = (await execute(ONE_DELETE)) as [Envelope];
    expect(first).toMatchObject({
      success: false,
      status: 0,
      result: null,
      errors: [{ code: "approval_pending", message: APPROVAL_PENDING_MESSAGE }],
      approval: { status: "pending", action: "Delete a thing", tier: 2 },
    });
    const approvalId = first.approval!.approvalId as string;
    expect(sent).toEqual([]);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    const req = stub.callsOf("requestApproval")[0] as Record<string, unknown>;
    expect(req).toMatchObject({
      capability: "approvals-e2e:deleteThing",
      channel: "push",
      caller: { principal: "u1", sessionRef: await sessionRefOf(SESSION_ID), clientLabel: "claude-ai" },
    });

    // 2. await_approval while pending, then approved, with the action and next.
    const waiting = await awaitApproval({ approvalId, waitSeconds: 1 });
    expect(waiting).toMatchObject({ status: "pending", approvalId, action: "Delete a thing", next: AWAIT_APPROVAL_NEXT.pending });
    expect((stub.callsOf("getApproval")[0] as { waitMs: number }).waitMs).toBe(1_000);
    stub.approve(approvalId);
    const approved = await awaitApproval({ approvalId });
    expect(approved).toEqual({
      status: "approved",
      approvalId,
      action: "Delete a thing",
      expiresAt: stub.approvals.get(approvalId)!.expiresAt,
      next: AWAIT_APPROVAL_NEXT.approved,
    });
    expect((stub.callsOf("getApproval")[1] as { waitMs: number }).waitMs).toBe(20_000);

    // 3. The same request in a new execute run is sent, once.
    const [second] = (await execute(ONE_DELETE)) as [Envelope];
    expect(second).toMatchObject({ success: true, status: 200 });
    expect(sent).toEqual(["POST /things/t-1/delete"]);
    await flush();
    expect(stub.callsOf("reportOutcome")).toEqual([
      expect.objectContaining({ outcome: "executed", upstreamStatus: 200 }),
    ]);

    // 4. The once-grant is consumed: a third send asks again.
    const [third] = (await execute(ONE_DELETE)) as [Envelope];
    expect(third.errors[0]!.code).toBe("approval_pending");
    expect(sent).toHaveLength(1);
    expect(dialogs).toEqual([]);
    await close();
  });

  it("twenty gated calls in one run via Promise.all: exactly one requestApproval (real runKey, default cap 1)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub });
    const ids = Array.from({ length: 20 }, (_, i) => `t-${i}`);
    const out = (await execute(`async () => await Promise.all([${ids.map(deleteCall).join(", ")}])`)) as Envelope[];

    expect(out).toHaveLength(20);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    expect(stub.callsOf("redeemGrant")).toHaveLength(20);
    const codes = out.map((e) => e.errors[0]!.code);
    expect(codes.filter((c) => c === "approval_pending")).toHaveLength(1);
    for (const e of out) {
      if (e.errors[0]!.code === "approval_one_per_run") {
        expect(e.errors[0]!.message).toBe(APPROVAL_ONE_PER_RUN_MESSAGE);
        expect(e).not.toHaveProperty("approval");
      } else if (e.errors[0]!.code !== "approval_pending") {
        expect(e.errors[0]!.code).toBe("approval_run_stopped");
      }
    }
    expect(codes.filter((c) => c === "approval_one_per_run").length).toBeGreaterThan(0);
    expect(sent).toEqual([]);

    // The slot is per run: the next run creates its own approval.
    const [next] = (await execute(`async () => [await ${deleteCall("t-99")}]`)) as [Envelope];
    expect(next.errors[0]!.code).toBe("approval_pending");
    expect(stub.callsOf("requestApproval")).toHaveLength(2);
    await close();
  });

  it("EXECUTE_MAX_APPROVAL_REQUESTS=3: at most three approvals in one run", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub, env: { EXECUTE_MAX_APPROVAL_REQUESTS: "3" } });
    const ids = Array.from({ length: 10 }, (_, i) => `t-${i}`);
    const out = (await execute(`async () => await Promise.all([${ids.map(deleteCall).join(", ")}])`)) as Envelope[];
    expect(stub.callsOf("requestApproval").length).toBe(3);
    expect(out.filter((e) => e.errors[0]!.code === "approval_pending")).toHaveLength(3);
    await close();
  });

  it("approval_pending does not count toward EXECUTE_MAX_DENIED_CALLS", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub, env: { EXECUTE_MAX_DENIED_CALLS: "1" } });
    const out = (await execute(`async () => [
      await ${deleteCall("t-1")},
      await codemode.request({ method: "GET", path: "/things" }),
    ]`)) as [Envelope, Envelope];
    expect(out[0].errors[0]!.code).toBe("approval_pending");
    expect(out[1]).toMatchObject({ success: true, status: 200 });
    expect(sent).toEqual(["GET /things"]);
    await close();
  });

  it.each([
    ["rate_limited", "approval_rate_limited", { status: "rate_limited", retryAfterSeconds: 30 }],
    ["not_enrolled", "approval_not_enrolled", { status: "not_enrolled", enrolUrl: "https://approve.example.test/enrol" }],
  ])("a %s refusal counts toward EXECUTE_MAX_DENIED_CALLS", async (_s, code, returns) => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    stub.script("requestApproval", { returns });
    const { execute, close } = await connect({ approvals: stub, env: { EXECUTE_MAX_DENIED_CALLS: "1" } });
    const out = (await execute(`async () => {
      const first = await ${deleteCall("t-1")};
      let read;
      try { read = await codemode.request({ method: "GET", path: "/things" }); } catch (e) { read = { thrown: String(e && e.message) }; }
      return [first, read];
    }`)) as [Envelope, { thrown?: string }];
    expect(out[0].errors[0]!.code).toBe(code);
    expect(out[1].thrown).toMatch(/too many refused requests/);
    expect(sent).toEqual([]);
    await close();
  });

  it("binding present and hello throwing: deny with fixed text, no form dialog even to a form-capable client (C1, C5)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    stub.script("hello", { throws: new Error("papers-please: unavailable internal detail") });
    const { execute, dialogs, close } = await connect({ approvals: stub, elicitation: true });
    const out = (await execute(`async () => {
      try { await ${deleteCall("t-1")}; return ["sent"]; } catch (e) { return [String(e && e.message)]; }
    }`)) as [string];
    expect(out[0]).toBe(unavailableMessage("deleteThing"));
    expect(dialogs).toEqual([]);
    expect(sent).toEqual([]);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    await close();
  });

  it("request _meta declaring form elicitation changes nothing (log only)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const { execute, dialogs, close } = await connect({ approvals: stub });
    const [out] = (await execute(ONE_DELETE, {
      "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } },
    })) as [Envelope];
    expect(out.errors[0]!.code).toBe("approval_pending");
    expect(dialogs).toEqual([]);
    await close();
  });

  it("await_approval: RPC failure → pending with retryAfterSeconds; unknown status → failed", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const { execute, awaitApproval, close } = await connect({ approvals: stub });
    const [first] = (await execute(ONE_DELETE)) as [Envelope];
    const approvalId = first.approval!.approvalId as string;

    stub.script("getApproval", { throws: new Error("boom detail"), once: true });
    expect(await awaitApproval({ approvalId })).toEqual({
      status: "pending",
      approvalId,
      retryAfterSeconds: 5,
      next: AWAIT_APPROVAL_NEXT.pending,
    });
    stub.script("getApproval", { returns: { status: "teleported" }, once: true });
    expect(await awaitApproval({ approvalId })).toMatchObject({ status: "failed", next: AWAIT_APPROVAL_NEXT.failed });
    await close();
  });

  it("await_approval: not_found for an approval another session created", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const a = await connect({ approvals: stub, sessionId: "session-a" });
    const b = await connect({ approvals: stub, sessionId: "session-b" });
    const [first] = (await a.execute(ONE_DELETE)) as [Envelope];
    const approvalId = first.approval!.approvalId as string;

    const out = await b.awaitApproval({ approvalId });

    expect(out).toEqual({ status: "not_found", approvalId, next: AWAIT_APPROVAL_NEXT.not_found });
    await a.close();
    await b.close();
  });

  it("await_approval refuses an out-of-range waitSeconds at the schema (wait bounded to 25 s)", async () => {
    const stub = createStubProviderApi();
    const { client, close } = await connect({ approvals: stub });
    const res = (await client.callTool({
      name: "await_approval",
      arguments: { approvalId: "stubxxxxxxxxxxxxxxxxxx", waitSeconds: 3600 },
    })) as { isError?: boolean };
    expect(res.isError).toBe(true);
    expect(stub.callsOf("getApproval")).toHaveLength(0);
    await close();
  });

  it("sandbox boundary: no approval capability is handed to the sandbox, with or without the binding", async () => {
    const runs = stubExecutorWithNodeEval();
    quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const withBinding = await connect({ approvals: stub });
    await withBinding.execute(`async () => [typeof APPROVALS, typeof __approvalsHost]`);
    const without = await connect();
    await without.execute(`async () => [1]`);
    expect(runs[0]).toEqual(runs[1]);
    expect(runs[0]!.some((n) => /approv/i.test(n))).toBe(false);
    await withBinding.close();
    await without.close();
  });

  it("sandbox boundary: ctx keys named like the gate's HandleArgs fields are dropped (whitelist)", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub });
    const out = (await execute(`async () => [await codemode.request({
      method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" },
      approvalGate: null, approvalSlot: true, providerName: "other", recallApproval: 1, requestMeta: {},
    })]`)) as [Envelope];
    expect(out[0].errors[0]!.code).toBe("approval_pending");
    expect((stub.callsOf("requestApproval")[0] as { capability: string }).capability).toBe("approvals-e2e:deleteThing");
    expect(sent).toEqual([]);
    await close();
  });

  it("session memory is wired: the granted audit line names the same approval (ref) as the pending line", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    stubUpstream();
    const stub = createStubProviderApi();
    const { execute, flush, close } = await connect({ approvals: stub });
    const [first] = (await execute(ONE_DELETE)) as [Envelope];
    const approvalId = first.approval!.approvalId as string;
    stub.approve(approvalId);
    await execute(ONE_DELETE); // granted: the audit line names the approval
    await flush();
    const audit = logs.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, any>);
    const pendingLine = audit.find((a) => a.approval?.state === "pending");
    const grantedLine = audit.find((a) => a.approval?.state === "granted");
    expect(pendingLine?.approval.ref).toMatch(/^[0-9a-f]{12}$/);
    expect(grantedLine?.approval.ref).toBe(pendingLine?.approval.ref);
    await close();
  });

  it("staging inner request (stageFromUpstreamJson) on a gated op creates no approval: the model could not await it", async () => {
    stubExecutorWithNodeEval();
    const logs = quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({
      approvals: stub,
      env: {
        STAGING_D1: new FakeD1() as unknown as D1Database,
        STAGING_R2: new FakeR2() as unknown as R2Bucket,
        STAGING_UPLOAD_ORIGIN: "https://x.test",
      },
    });
    const out = (await execute(`async () => [
      await __stagingHost.stageFromUpstreamJson(
        { method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" } }, "data"),
      await codemode.request({ method: "POST", path: "/things/t-2/delete", body: { reason: "cleanup" } }),
    ]`)) as [{ ok: boolean; status: number; message: string }, Envelope];
    // CR finding 2: its own outcome and message, not a 502 that reads as an
    // upstream failure.
    expect(out[0]).toEqual({ ok: false, status: 0, message: APPROVAL_NEEDS_REQUEST_MESSAGE });
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    expect(stub.callsOf("redeemGrant")).toHaveLength(1);
    expect(sent).toEqual([]);
    // It still stops the run (plan Behaviour 14), and the audit line says why
    // it was not sent instead of blaming the per-run cap.
    expect(out[1].errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
    const audit = logs.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, any>);
    expect(audit.map((a) => a.approval?.state)).toContain("needs-request");
    expect(audit.map((a) => a.approval?.state)).not.toContain("one-per-run");
    await close();
  });
});

describe("secrev-cr F1: the session's memory protects a surfaced approval from the late cancel", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it("an identical re-send while pending, answered after the 3 s guard, does not cancel the approval the model holds", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, awaitApproval, close } = await connect({ approvals: stub });
    const [first] = (await execute(ONE_DELETE)) as [Envelope];
    const approvalId = first.approval!.approvalId as string;
    // The Worker is slow on the duplicate; it answers with A's own id (idempotent while pending).
    stub.script("requestApproval", { delayMs: 3_500, once: true });
    const out = (await execute(ONE_DELETE)) as { toolError?: string };
    expect(out.toolError).toContain(unavailableMessage("deleteThing"));
    // Let the late answer land, plus margin for a cancel to go out.
    for (let i = 0; i < 40 && stub.callsOf("requestApproval").length < 2; i++) await new Promise((r) => setTimeout(r, 25));
    await new Promise((r) => setTimeout(r, 1_000));
    expect(stub.callsOf("cancelApproval")).toHaveLength(0);
    expect(stub.approvals.get(approvalId)!.state).toBe("pending");
    expect((await awaitApproval({ approvalId, waitSeconds: 1 })).status).toBe("pending");
    expect(sent).toEqual([]);
    await close();
  }, 15_000);
});

describe("test gaps (secrev-c6)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });
  const stagingEnv = () => ({
    STAGING_D1: new FakeD1() as unknown as D1Database,
    STAGING_R2: new FakeR2() as unknown as R2Bucket,
    STAGING_UPLOAD_ORIGIN: "https://x.test",
  });
  const stageCall = (id: string) =>
    `__stagingHost.stageFromUpstreamJson({ method: "POST", path: "/things/${id}/delete", body: { reason: "cleanup" } }, "data")`;

  it("staging redeem path: approved through codemode.request, the same request through stageFromUpstreamJson is sent once; a changed body is not", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, flush, close } = await connect({ approvals: stub, env: stagingEnv() });
    const [first] = (await execute(ONE_DELETE)) as [Envelope];
    stub.approve(first.approval!.approvalId as string);

    const [changed] = (await execute(`async () => [await __stagingHost.stageFromUpstreamJson(
      { method: "POST", path: "/things/t-1/delete", body: { reason: "other" } }, "data")]`)) as [{ ok: boolean }];
    expect(changed.ok).toBe(false);
    expect(sent).toEqual([]);

    const [staged] = (await execute(`async () => [await ${stageCall("t-1")}]`)) as [{ ok: boolean }];
    expect(staged.ok).toBe(true);
    expect(sent).toEqual(["POST /things/t-1/delete"]);
    await flush();
    expect(stub.callsOf("reportOutcome")).toHaveLength(1);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    await close();
  });

  it("direct and staging gated calls mixed in one Promise.all: exactly one requestApproval, nothing sent", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub, env: stagingEnv() });
    const calls = Array.from({ length: 10 }, (_, i) => [deleteCall(`d-${i}`), stageCall(`s-${i}`)]).flat();
    const out = (await execute(`async () => await Promise.all([${calls.join(", ")}])`)) as unknown[];
    expect(out).toHaveLength(20);
    expect(stub.callsOf("requestApproval")).toHaveLength(1);
    expect(sent).toEqual([]);
    await close();
  });

  it("an untagged request argument (array, null, number, string) is refused as malformed before the gate: no fresh counter, no approval", async () => {
    stubExecutorWithNodeEval();
    quietLogs();
    const sent = stubUpstream();
    const stub = createStubProviderApi();
    const { execute, close } = await connect({ approvals: stub });
    const out = (await execute(`async () => {
      const bad = [
        Object.assign([], { method: "POST", path: "/things/t-1/delete", body: { reason: "cleanup" } }),
        null, 5, "POST /things/t-1/delete",
      ];
      const res = await Promise.all(bad.flatMap((b) => Array.from({ length: 5 }, () =>
        codemode.request(b).then(() => "resolved", (e) => String(e && e.message)))));
      return res;
    }`)) as string[];
    expect(out).toHaveLength(20);
    for (const r of out) expect(r).not.toBe("resolved");
    expect(stub.callsOf("redeemGrant")).toHaveLength(0);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    expect(sent).toEqual([]);
    await close();
  });
});

describe("requireApprovalSlot: the per-run cap fails closed (secrev-c4 #3)", () => {
  const CALLER = { principal: "u1", sessionRef: "0123456789abcdef" };
  const request = {
    capability: "t:deleteThing",
    target: { kind: "path", value: "/things/1" },
    display: { headline: "Delete thing 1", facts: {} },
    action: "Delete a thing",
    requestDigest: "a".repeat(64),
    takeSlot: undefined as (() => boolean) | undefined,
  };

  it("a gated call with no takeSlot is denied before any RPC", async () => {
    const stub = createStubProviderApi();
    const gate = requireApprovalSlot(approvalGate(stub, { caller: CALLER })!);
    await expect(gate.require(request)).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.calls).toEqual([]);
  });

  it.each([null, true, 1, "yes", {}])("a takeSlot that is not a function (%j) is denied", async (bad) => {
    const stub = createStubProviderApi();
    const gate = requireApprovalSlot(approvalGate(stub, { caller: CALLER })!);
    await expect(gate.require({ ...request, takeSlot: bad as never })).rejects.toBeInstanceOf(ApprovalUnavailable);
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
  });

  it("a takeSlot answering anything but true creates no approval", async () => {
    const stub = createStubProviderApi();
    const gate = requireApprovalSlot(approvalGate(stub, { caller: CALLER })!);
    for (const v of [false, 1, "true", undefined]) {
      const out = await gate.require({ ...request, takeSlot: () => v as never });
      expect(out.kind).toBe("one-per-run");
    }
    expect(stub.callsOf("requestApproval")).toHaveLength(0);
    const ok = await gate.require({ ...request, takeSlot: () => true });
    expect(ok.kind).toBe("result");
  });

  it("passes reportOutcome and getApproval through", async () => {
    const stub = createStubProviderApi();
    const gate = requireApprovalSlot(approvalGate(stub, { caller: CALLER })!);
    expect(await gate.getApproval({ approvalId: "stubxxxxxxxxxxxxxxxxxx" })).toEqual({ status: "not_found" });
  });
});

describe("denial budget: which approval envelopes count (plan Behaviour 13, decision 16)", () => {
  const envelope = (code: string) => ({ success: false, status: 0, result: null, errors: [{ code, message: "m" }] });
  const docsProvider = { name: "__docsHost", fns: {} };

  /** Two sequential calls in one run, budget 1: the second is refused unseen
   *  iff the first counted. */
  async function secondCallRefused(code: string): Promise<boolean> {
    let second: unknown;
    const base = {
      execute: async (_code: string, providers: unknown) => {
        const req = (providers as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>)
          .find((p) => p.name === "__openapiHost")!.fns.request!;
        await req({ method: "POST", path: "/x" });
        try {
          second = await req({ method: "GET", path: "/y" });
        } catch (e) {
          second = { thrown: (e as Error).message };
        }
        return { result: undefined };
      },
    };
    const guarded = createGuardedExecutor(base as never, {
      stagingProvider: null,
      docsProvider: docsProvider as never,
      limits: { hostTimeoutMs: 5_000, maxUpstreamCalls: 10, maxDeniedCalls: 1 },
    });
    let n = 0;
    await guarded.execute("async () => 1", [
      { name: "__openapiHost", fns: { request: async () => (n++ === 0 ? envelope(code) : { success: true, status: 200 }) } },
    ] as never);
    return typeof (second as { thrown?: string }).thrown === "string";
  }

  it.each([
    "approval_one_per_run",
    "approval_link_required",
    "approval_not_enrolled",
    "approval_cooling_down",
    "approval_rate_limited",
    "approval_session_locked",
    "approval_run_stopped",
  ])("%s counts", async (code) => {
    expect(await secondCallRefused(code)).toBe(true);
  });

  it.each(["approval_pending", "approval_something_else", "429"])("%s does not count", async (code) => {
    expect(await secondCallRefused(code)).toBe(false);
  });
});

describe("takeApprovalSlot", () => {
  it("answers true at most max times and never for a malformed counter", () => {
    const c = { max: 2, used: 0 };
    expect([takeApprovalSlot(c), takeApprovalSlot(c), takeApprovalSlot(c)]).toEqual([true, true, false]);
    for (const bad of [{ max: 0, used: 0 }, { max: Number.NaN, used: 0 }, { max: 1, used: -1 }, { max: 1, used: Number.NaN }, { max: Infinity, used: 0 }]) {
      expect(takeApprovalSlot(bad)).toBe(false);
    }
  });
});

describe("approvals docs: the staging route (secrev-c6 #4, docs part)", () => {
  it("pins the sentence", () => {
    expect(APPROVALS_STAGING_NOTE).toBe(
      "A request that needs approval must first be sent with `codemode.request`; " +
        "`__stagingHost.stageFromUpstreamJson` can only repeat a request that is already approved, it never asks for an approval.",
    );
  });

  it("with the binding and staging, the approvals section ends with it; without staging or without the binding it is absent", () => {
    const withStaging = buildProviderDocs(provider, true, SPEC, true);
    expect(withStaging.sections.approvals).toBe(APPROVALS_BLOCK + APPROVALS_STAGING_NOTE + "\n\n");
    expect(buildProviderDocs(provider, false, SPEC, true).sections.approvals).toBe(APPROVALS_BLOCK);
    const off = buildProviderDocs(provider, true, SPEC);
    expect(off.full).not.toContain(APPROVALS_STAGING_NOTE);
    expect(off.sections.approvals).toBeUndefined();
  });

  it("the docs tool of a staging deployment with the binding serves it", async () => {
    const stub = createStubProviderApi();
    const { client, close } = await connect({
      approvals: stub,
      env: {
        STAGING_D1: new FakeD1() as unknown as D1Database,
        STAGING_R2: new FakeR2() as unknown as R2Bucket,
        STAGING_UPLOAD_ORIGIN: "https://x.test",
      },
    });
    const res = (await client.callTool({ name: "docs", arguments: { section: "approvals" } })) as {
      content: Array<{ text: string }>;
    };
    expect(res.content[0]!.text).toContain(APPROVALS_STAGING_NOTE);
    await close();
  });
});
