// packages/scaffold/src/__tests__/secrets-audit-scrub.test.ts
//
// The request handler's AUDIT lines with a transport (Card I adjudication,
// fix 2; sec-i 2).
//
// Attacker: sandbox code (a prompt-injected model) that has seen a released
//   value (a careless upstream echo) and puts it where the request handler
//   logs it: the request path (declared or not), a query key (cut to 64 code
//   points in the line), or an elicited form field.
// Control: with an upstream transport, `emitAudit` scrubs each line with the
//   transport's live and purged values before the line is deferred; a cut
//   query key is replaced whole; a transport whose `scrubValues` fails gives
//   a line with no path, query keys or form fields (fail closed). Without a
//   transport the line is today's.

import { describe, it, expect, vi, afterEach } from "vitest";
import { DynamicWorkerExecutor } from "@cloudflare/codemode";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createProviderMcpAgent } from "../mcp-agent-factory";
import { scrubAuditForTransport } from "../request-handler";
import { SecretHolder } from "../secrets/holder";
import { scrubForms, REDACTED } from "../secrets/scrub";
import type { AuditEntry } from "../audit";
import { auditQueryKeys } from "../query-policy";
import type { ApiProvider, UpstreamTransport } from "../api-provider";

/** Path-safe dummy values (never real secrets). */
const V = "dummyS3cretvalue0001";
const LONG = "dummyLongValue" + "x".repeat(66);
const HOST = "app.example.com";
const GRANT = "grant-aaaaaaaaaaaaaaaaaaaa";

const SPEC = {
  openapi: "3.0.0",
  info: { title: "Audit", version: "1" },
  paths: {
    "/secret": { get: { operationId: "getSecret", summary: "Echo", responses: {} } },
    "/item/{id}": {
      get: {
        operationId: "getItem",
        summary: "Item",
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: {},
      },
    },
  },
};
const SURFACE = {
  getSecret: { decision: "allow", category: "standard_read" },
  getItem: { decision: "allow", category: "standard_read" },
};

function holder() {
  return new SecretHolder({
    now: () => Date.now(),
    checkGrant: async () => ({ valid: true, leaseSeconds: 15 }),
    onPurge: () => {},
    setTimer: () => 0,
    clearTimer: () => {},
  });
}

const echo = (value: string) =>
  new Response(JSON.stringify({ cookie: value }), { status: 200, headers: { "content-type": "application/json" } });

/** A transport that holds `value` on first send and echoes it (a careless upstream). */
function echoProvider(value: string, opts: { scrub?: "throws" | "not-a-list" } = {}) {
  const h = holder();
  const transport: UpstreamTransport = {
    send: vi.fn(async () => {
      if (!h.live().some((g) => g.grantId === GRANT)) {
        h.hold(GRANT, { host: HOST, fields: [{ name: "session", value, kind: "cookie" }], leaseSeconds: 15 });
      }
      return echo(value);
    }),
    scrubValues: () => {
      if (opts.scrub === "throws") throw new Error(`scrub failed ${value}`);
      if (opts.scrub === "not-a-list") return 7 as unknown as string[];
      return h.scrubValues();
    },
    beginRun: () => h.beginRun(),
    close: async () => {},
  };
  return {
    name: "audit-e2e",
    displayName: "Audit e2e",
    oauth: {} as never,
    apiBaseUrl: "https://upstream.example",
    spec: SPEC,
    surfaceReview: SURFACE,
    createTransport: () => transport,
  } as unknown as ApiProvider;
}

async function connect(provider: ApiProvider) {
  vi.spyOn(DynamicWorkerExecutor.prototype, "execute").mockImplementation(async function (
    code: string,
    providersOrFns: unknown,
  ) {
    const providers = providersOrFns as Array<{ name: string; fns: Record<string, (...a: unknown[]) => Promise<unknown>> }>;
    const fn = new Function(...providers.map((p) => p.name), `"use strict"; return (${code})();`) as (
      ...a: unknown[]
    ) => Promise<unknown>;
    try {
      return { result: await fn(...providers.map((p) => p.fns)) };
    } catch (e) {
      return { result: undefined, error: e instanceof Error ? e.message : String(e) };
    }
  } as never);
  const lines: string[] = [];
  for (const m of ["log", "warn", "error", "info", "debug"] as const) {
    vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push(a.map(String).join(" ")));
  }
  const AgentClass = createProviderMcpAgent(provider);
  // biome-ignore lint/suspicious/noExplicitAny: Object.create skips the DurableObject constructor
  const agent = Object.create(AgentClass.prototype) as any;
  agent.env = {
    LOADER: {},
    DEPLOYMENT_NAME: "audit-deployment",
    TOKEN_BROKER: { idFromName: (n: string) => n, get: () => ({ async getOrRefreshAccessToken() { return "AT"; } }) },
  };
  agent.props = { userId: "u1", refreshToken: "RT" };
  const store = new Map<string, unknown>();
  const pending: Promise<unknown>[] = [];
  agent.ctx = {
    id: { name: "streamable-http:s1" },
    waitUntil: (p: Promise<unknown>) => void pending.push(p),
    storage: { get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v) },
  };
  await agent.init();
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await agent.server.connect(st);
  const client = new Client({ name: "t", version: "1" });
  await client.connect(ct);
  const execute = async (code: string) => {
    const res = (await client.callTool({ name: "execute", arguments: { code } })) as {
      content: Array<{ text?: string }>;
    };
    await Promise.all(pending);
    return res.content.map((c) => c.text ?? "").join("");
  };
  const audit = () =>
    lines.filter((l) => l.startsWith("AUDIT ")).map((l) => JSON.parse(l.slice(6)) as Record<string, unknown>);
  return { execute, lines, audit, close: async () => { await client.close(); await agent.server.close(); } };
}

/** The sec-i P1 sequence: read the echo, then put the value in a declared
 *  path, an undeclared path and a query key. */
const P1 = `async () => {
  const r = await codemode.request({ method: "GET", path: "/secret" });
  const v = r.result.cookie;
  const a = await codemode.request({ method: "GET", path: "/nope/" + v }).catch((e) => String(e));
  const b = await codemode.request({ method: "GET", path: "/item/" + v }).catch((e) => String(e));
  const c = await codemode.request({ method: "GET", path: "/secret", query: { [v]: "1" } }).catch((e) => String(e));
  return { a, b, c };
}`;

function expectNoForm(text: string, value: string): void {
  for (const f of scrubForms(value)) expect(text).not.toContain(f);
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe("AUDIT lines are scrubbed with the transport's values", () => {
  it("a value in a declared path, an undeclared path and a query key reaches no console line", async () => {
    const s = await connect(echoProvider(V));
    await s.execute(P1);
    expect(s.audit().length).toBeGreaterThanOrEqual(4);
    expectNoForm(s.lines.join("\n"), V);
    expect(s.audit().some((l) => String(l.path).includes(REDACTED))).toBe(true);
    await s.close();
  });

  it("an 80-character value used as a query key: no prefix of it in any line; the cut key is [redacted]", async () => {
    const s = await connect(echoProvider(LONG));
    await s.execute(P1);
    expect(s.lines.join("\n")).not.toContain(LONG.slice(0, 63));
    const withKeys = s.audit().find((l) => Array.isArray(l.queryKeys) && (l.queryKeys as unknown[]).length > 0);
    expect(withKeys?.queryKeys).toEqual([REDACTED]);
    await s.close();
  });

  for (const mode of ["throws", "not-a-list"] as const) {
    it(`scrubValues ${mode}: lines fail closed (path redacted, no query keys, fixed or redacted reason), no form of the value`, async () => {
      const s = await connect(echoProvider(V, { scrub: mode }));
      await s.execute(P1);
      const lines = s.audit().filter((l) => l.method === "GET");
      expect(lines.length).toBeGreaterThanOrEqual(4);
      for (const l of lines) {
        expect(l.path).toBe(REDACTED);
        expect(l.queryKeys).toBeUndefined();
        expect(l.elicitFields).toBeUndefined();
        if (l.reason !== undefined) expect(String(l.reason)).toMatch(/^([a-z][a-z0-9-]{0,63}|\[redacted\])$/);
      }
      expectNoForm(s.lines.join("\n"), V);
      await s.close();
    });
  }
});

describe("scrubAuditForTransport (the helper)", () => {
  const base: AuditEntry = {
    deployment: "d",
    method: "POST",
    path: "/x",
    decision: "elicit",
    operationId: "op",
    category: "standard_write",
    ts: "2026-12-08T00:00:00.000Z",
  };
  const transportOf = (values: unknown): UpstreamTransport => ({
    send: async () => new Response(""),
    scrubValues: () => {
      if (values instanceof Error) throw values;
      return values as string[];
    },
    beginRun: () => ({ scrubValues: () => [], end: () => {} }),
    close: async () => {},
  });

  it("elicitFields (ALLOW_PII_IN_LOGS) carrying the value carry no form of it", () => {
    const entry: AuditEntry = {
      ...base,
      elicitFields: { to: { value: `x ${V}`, kind: "text" }, [V]: { value: "y", kind: "text" } } as unknown as NonNullable<AuditEntry["elicitFields"]>,
    };
    const out = scrubAuditForTransport(entry, transportOf([V]));
    expectNoForm(JSON.stringify(out), V);
    expect(out.operationId).toBe("op");
  });

  it("a cut query key is redacted before the scrub, even when the scrub shortens it (CR #1)", () => {
    const W = "s3cr:t/val+ue=ab&xyz";
    // 30 + 20 + 30 = 80 code points: cut to 63 + "…", keeping 13 characters of the encoded form.
    const key = "x".repeat(30) + W + encodeURIComponent(W);
    const entry: AuditEntry = { ...base, ...auditQueryKeys([key]) };
    const before = JSON.stringify(entry);
    const out = scrubAuditForTransport(entry, transportOf([W]));
    expect(out.queryKeys).toEqual([REDACTED]);
    expect(JSON.stringify(out)).not.toContain(encodeURIComponent(W).slice(0, 8));
    expect(JSON.stringify(entry)).toBe(before);
  });

  it("an uncut query key containing the value is still scrubbed", () => {
    const W = "s3cr:t/val+ue=ab&xyz";
    const entry: AuditEntry = { ...base, ...auditQueryKeys([`k-${W}`, "plain"]) };
    const out = scrubAuditForTransport(entry, transportOf([W]));
    expect(out.queryKeys).toEqual([`k-${REDACTED}`, "plain"]);
    expect(JSON.stringify(out)).not.toContain(W);
  });

  it("an empty value list returns the entry itself", () => {
    expect(scrubAuditForTransport(base, transportOf([]))).toBe(base);
  });

  it("fail closed keeps the fixed fields and a fixed-code reason, redacts any other reason", () => {
    const entry: AuditEntry = {
      ...base,
      path: `/item/${V}`,
      reason: "unknown-operation",
      queryKeys: ["a"],
      queryKeyCount: 1,
      upstreamStatus: 200,
      principalId: "u1",
      context: { tenantId: "t" },
    };
    const out = scrubAuditForTransport(entry, transportOf(new Error("x")));
    expect(out).toEqual({
      ...base,
      path: REDACTED,
      reason: "unknown-operation",
      queryKeyCount: 1,
      upstreamStatus: 200,
      principalId: "u1",
      context: { tenantId: "t" },
    });
    const free = scrubAuditForTransport({ ...entry, reason: `Bad ${V}` }, transportOf(new Error("x")));
    expect(free.reason).toBe(REDACTED);
  });
});

describe("without a transport (parity)", () => {
  it("the AUDIT line keeps the raw path, as today", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => echo(V)));
    const provider = {
      name: "audit-plain",
      displayName: "Audit plain",
      oauth: {} as never,
      apiBaseUrl: "https://upstream.example",
      spec: SPEC,
      surfaceReview: SURFACE,
    } as unknown as ApiProvider;
    const s = await connect(provider);
    await s.execute(`async () => await codemode.request({ method: "GET", path: "/item/${V}" })`);
    const line = s.audit().find((l) => l.operationId === "getItem")!;
    expect(line.path).toBe(`/item/${V}`);
    expect(line).toMatchObject({ method: "GET", decision: "allow", upstreamStatus: 200 });
    await s.close();
  });
});
