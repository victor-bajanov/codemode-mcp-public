// packages/scaffold/src/__tests__/display-upstream.test.ts
//
// `SurfaceReviewEntry.displayUpstream`: a display-only upstream read for an
// approval (xero-approval-cards plan §2.1, card C1).
//
// Attacker: sandbox code (a prompt-injected model) that wants an approval
//   raised without the facts the user needs (payee, invoice), or wants the
//   display hook to lower a decision, or a hostile upstream answer that tries
//   to make the hook's text reach the model.
// Control: the hook runs only once the final decision is `elicit` and the
//   request can be asked; it may add shown facts and items only (never the
//   decision, category, reason or message); its lookups are plain-allow GETs,
//   at most four; any throw, failed lookup or malformed result is ignored
//   (the approval goes out without it, no hook text anywhere); whatever it
//   adds is in the Display and covered by `displayDigest`, so a changed
//   answer on replay asks again.

import { describe, it, expect, vi, afterEach } from "vitest";
import { handleUpstreamRequest, type UpstreamCtx, type HandleArgs } from "../request-handler";
import { approvalGate, displayDigestHex, type ApprovalGate, type Caller } from "../approval";
import { createStubProviderApi } from "../approval/testing/stub-provider-api";
import { MAX_DIALOG_ITEMS } from "../index";
import { MAX_DIALOG_QUERY_PAIRS } from "../elicit";
import { APPROVAL_RUN_STOPPED_CODE, runGuardFor } from "../run-guard";
import { displayUpstreamProblems } from "../testing";
import { mintFileHandle, mintToken } from "../staging/tokens";
import type { OpenStagedResult, StagedRef } from "../staging/staged-file";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { DisplayUpstreamResult, InspectRequest, InspectResult, SurfaceReview, UpstreamLookup } from "@local/shared";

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
    "/pay": {
      post: {
        operationId: "payOp",
        parameters: [{ name: "x", in: "query", schema: { type: "string" } }],
        requestBody: json,
        responses: ok,
      },
    },
    "/many": {
      post: {
        operationId: "manyOp",
        parameters: Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => ({
          name: `q${i}`,
          in: "query",
          schema: { type: "string" },
        })),
        requestBody: json,
        responses: ok,
      },
    },
    "/plain": { post: { operationId: "plainOp", requestBody: json, responses: ok } },
    "/checked": { post: { operationId: "checkedOp", requestBody: json, responses: ok } },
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
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

/** What the fake upstream answers GET /things/<id> with. */
const STORED: Record<string, { status: number; body: unknown }> = {};

type Hook = (req: InspectRequest, lookup: UpstreamLookup) => Promise<DisplayUpstreamResult>;
const hookSpy = vi.fn<(req: InspectRequest) => void>();
const seen: Array<{ status: number; body: unknown }> = [];

/** Default hook: read the thing the body names; show its payee and lines. */
const defaultHook: Hook = async (req, lookup) => {
  const id = String((req.body as { id?: unknown } | undefined)?.id ?? "none");
  const r = await lookup.get(`/things/${encodeURIComponent(id)}`);
  seen.push(r);
  const body = r.body as { payee?: unknown; lines?: unknown };
  return {
    summary: { payee: typeof body.payee === "string" ? body.payee : "unknown", readStatus: r.status },
    ...(Array.isArray(body.lines) ? { items: body.lines as string[] } : {}),
  };
};
let hook: Hook = defaultHook;
const display = (req: InspectRequest, lookup: UpstreamLookup) => {
  hookSpy(req);
  return hook(req, lookup);
};

let syncResult: InspectResult = { decision: "elicit", category: "financial_legal", reason: "sync-elicit" };

const SR: SurfaceReview = {
  getThing: { decision: "allow", category: "standard_read" },
  getSecret: { decision: "deny", category: "credential_change", reasoning: "test" },
  payOp: { decision: "elicit", category: "financial_legal", approval: { describe: "Pay" }, displayUpstream: display },
  plainOp: { decision: "elicit", category: "financial_legal", approval: { describe: "Pay" } },
  checkedOp: {
    decision: "allow",
    category: "standard_write",
    approval: { describe: "Checked" },
    inspect: () => syncResult,
    displayUpstream: display,
  },
  rawOp: {
    decision: "elicit",
    category: "persistent_state",
    inspect: () => ({ decision: "allow" }),
    displayUpstream: display,
  },
  uploadOp: { decision: "elicit", category: "external_data_flow", acceptsStaged: true, displayUpstream: display },
  manyOp: { decision: "elicit", category: "financial_legal", displayUpstream: display },
};

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef", clientLabel: "Test Client" };

interface HarnessOpts {
  /** Omit the gate (the in-band form dialog path). */
  withGate?: boolean;
  canAsk?: boolean;
  extra?: Partial<HandleArgs<Record<string, unknown>>>;
}

function harness(opts: HarnessOpts = {}) {
  const fetchSpy = vi.fn<typeof fetch>(async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = new URL(typeof url === "string" ? url : url.toString());
    if (u.pathname === "/things/boom") {
      // A plain-allow read that fails asynchronously, after the hook returned.
      await new Promise((r) => setTimeout(r, 5));
      throw new TypeError("network down");
    }
    const m = /^\/things\/([^/]+)$/.exec(u.pathname);
    if ((init?.method ?? "GET") === "GET" && m) {
      const stored = STORED[decodeURIComponent(m[1]!)] ?? { status: 404, body: { error: "not found" } };
      return new Response(JSON.stringify(stored.body), {
        status: stored.status,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response(JSON.stringify({ ok: u.pathname }), { status: 200, headers: { "content-type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchSpy);
  const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  const elicitInput = vi.fn(async (_p: unknown, _o?: unknown) => ({ action: "accept", content: { confirm: true } }));
  const mint = vi.fn(async () => "AT-x");
  const server = {
    server: { getClientCapabilities: () => (opts.canAsk === false ? { tools: {} } : { elicitation: {} }), elicitInput },
  };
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
    env: { ALLOW_PII_IN_LOGS: "true", DEBUG_ELICIT: "true" },
    audit: {},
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
          onApprovalCreated: (id: string, _a: string, rd: string, dd: string) => {
            memory.set(rd, { approvalId: id, displayDigest: dd });
          },
          recallApproval: (rd: string) => memory.get(rd),
        }
      : {}),
  };
  const call = (ctx: UpstreamCtx, runKey?: object) =>
    handleUpstreamRequest({ ...base, ...opts.extra, ctx, ...(runKey !== undefined ? { runKey } : {}) });
  const logs = () => logSpy.mock.calls.map((c) => String(c[0]));
  return {
    call,
    stub,
    fetchSpy,
    elicitInput,
    mint,
    logs,
    audit: () =>
      logs()
        .filter((s) => s.startsWith("AUDIT "))
        .map((s) => JSON.parse(s.slice(6)) as Record<string, unknown>),
    /** Upstream fetches other than the hook's reads. */
    writes: () =>
      fetchSpy.mock.calls.map((c) => new URL(String(c[0]))).filter((u) => !u.pathname.startsWith("/things/")),
    reads: () => fetchSpy.mock.calls.map((c) => new URL(String(c[0]))).filter((u) => u.pathname.startsWith("/things/")),
    requests: () =>
      stub.callsOf("requestApproval") as Array<{
        category?: string;
        display: { facts: Record<string, unknown>; items?: string[] };
        displayDigest: string;
        requestDigest: string;
      }>,
  };
}

type Envelope = { success: boolean; status: number; errors: Array<{ code: string; message: string }>; approval?: { action?: string } };

const PAY: UpstreamCtx = { method: "POST", path: "/pay", body: { id: "inv-1", amount: 10 } };
const CHECKED: UpstreamCtx = { method: "POST", path: "/checked", body: { id: "inv-1" } };
const HOOK_TEXT = "SECRET-HOOK-TEXT-7f3a";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  hookSpy.mockReset();
  hook = defaultHook;
  syncResult = { decision: "elicit", category: "financial_legal", reason: "sync-elicit" };
  seen.length = 0;
  for (const k of Object.keys(STORED)) delete STORED[k];
});

describe("displayUpstream: what it adds reaches the dialog and the Display", () => {
  it("display hook summary and items reach the elicit dialog and the contract Display (digest covers them)", async () => {
    STORED["inv-1"] = { status: 200, body: { payee: "Acme Pty Ltd", lines: ["line one", "line two"] } };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(hookSpy).toHaveBeenCalledTimes(1);
    const [req] = h.requests();
    expect(req!.display.facts).toMatchObject({ payee: "Acme Pty Ltd", readStatus: 200 });
    expect(req!.display.items).toEqual(["line one", "line two"]);
    expect(req!.displayDigest).toBe(await displayDigestHex(req!.display as never, "Pay"));
    // Only the read went out; the write waits for the grant.
    expect(h.reads()).toHaveLength(1);
    expect(h.writes()).toEqual([]);
  });

  it("without a gate the in-band dialog shows the hook's facts and items", async () => {
    STORED["inv-1"] = { status: 200, body: { payee: "Acme Pty Ltd", lines: ["line one"] } };
    const h = harness({ withGate: false });
    await h.call(PAY);
    const msg = (h.elicitInput.mock.calls[0]![0] as { message: string }).message;
    expect(msg).toContain('payee: "Acme Pty Ltd"');
    expect(msg).toContain('1. "line one"');
    expect(h.writes()).toHaveLength(1);
  });
});

describe("displayUpstream never changes the decision", () => {
  it("a hook returning decision allow (and labels) still elicits with the entry's own category", async () => {
    STORED["inv-1"] = { status: 200, body: { payee: "Acme" } };
    hook = async () =>
      ({ decision: "allow", category: "standard_read", reason: "hook-allow", message: "go", summary: { payee: "Acme" } }) as never;
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.writes()).toEqual([]);
    const [req] = h.requests();
    expect(req!.category).toBe("financial_legal");
    expect(req!.display.facts).toMatchObject({ payee: "Acme" });
    const line = h.audit().find((a) => a.operationId === "payOp")!;
    expect(line).toMatchObject({ decision: "elicit", category: "financial_legal" });
    expect(line).not.toHaveProperty("reason", "hook-allow");
  });

  it("a hook returning decision deny does not deny either", async () => {
    hook = async () => ({ decision: "deny", summary: { x: 1 } }) as never;
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
  });

  it("a hook on an entry whose inspector denies is never called", async () => {
    syncResult = { decision: "deny", reason: "sync-no", message: "no" };
    const h = harness();
    await expect(h.call(CHECKED, {})).rejects.toThrow("no");
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
  });

  it("a hook on an entry whose inspector allows is never called (no approval, no read)", async () => {
    syncResult = { decision: "allow" };
    const h = harness();
    const res = (await h.call(CHECKED, {})) as { success: boolean };
    expect(res.success).toBe(true);
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.reads()).toEqual([]);
  });
});

describe("displayUpstream fails open: the approval still goes out without it", () => {
  const ignored: Array<[string, Hook]> = [
    [
      "a throwing hook",
      async () => {
        throw new Error(HOOK_TEXT);
      },
    ],
    [
      "a hook that lets a refused lookup propagate",
      async (_req, lookup) => {
        await lookup.get("/secret/s1");
        return { summary: { payee: HOOK_TEXT } };
      },
    ],
    ["a null result", async () => null as never],
    ["a string result", async () => HOOK_TEXT as never],
    ["an array result", async () => [HOOK_TEXT] as never],
    ["a summary that is an array", async () => ({ summary: [HOOK_TEXT] }) as never],
    ["a summary with an object value", async () => ({ summary: { payee: { name: HOOK_TEXT } } }) as never],
    ["a summary with a null value", async () => ({ summary: { payee: null, other: HOOK_TEXT } }) as never],
    ["items that are not an array", async () => ({ items: HOOK_TEXT }) as never],
    ["items with a non-string", async () => ({ items: [HOOK_TEXT, 1] }) as never],
    [
      `more than ${MAX_DIALOG_ITEMS} items`,
      async () => ({ summary: { payee: HOOK_TEXT }, items: Array.from({ length: MAX_DIALOG_ITEMS + 1 }, (_, i) => `${HOOK_TEXT} ${i}`) }),
    ],
  ];
  for (const [name, h0] of ignored) {
    it(`${name} is ignored; the approval goes out, no hook text in the audit or the error`, async () => {
      hook = h0;
      const h = harness();
      const res = (await h.call(PAY, {})) as Envelope;
      expect(res.errors[0]!.code).toBe("approval_pending");
      expect(hookSpy).toHaveBeenCalledTimes(1);
      const [req] = h.requests();
      expect(JSON.stringify(req!.display)).not.toContain(HOOK_TEXT);
      expect(req!.display.items).toBeUndefined();
      expect(JSON.stringify(res)).not.toContain(HOOK_TEXT);
      expect(JSON.stringify(h.audit())).not.toContain(HOOK_TEXT);
      const debug = h.logs().filter((l) => l.includes("display-upstream-ignored"));
      expect(debug).toHaveLength(1);
      expect(debug[0]).not.toContain(HOOK_TEXT);
      expect(h.logs().join("\n")).not.toContain(HOOK_TEXT);
      expect(h.writes()).toEqual([]);
    });
  }

  it("without a gate an ignored result still opens the dialog, and confirm sends the write", async () => {
    hook = async () => {
      throw new Error(HOOK_TEXT);
    };
    const h = harness({ withGate: false });
    const res = (await h.call(PAY)) as { success: boolean };
    expect(res.success).toBe(true);
    expect(h.elicitInput).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(h.elicitInput.mock.calls)).not.toContain(HOOK_TEXT);
    expect(h.writes()).toHaveLength(1);
  });

  it("exactly the item cap is used", async () => {
    const items = Array.from({ length: MAX_DIALOG_ITEMS }, (_, i) => `item ${i}`);
    hook = async () => ({ items });
    const h = harness();
    await h.call(PAY, {});
    expect(h.requests()[0]!.display.items).toEqual(items);
  });
});

describe("displayUpstream lookups", () => {
  it("an HTTP 429 lookup answer is a result the hook sees (status 429), not a failure", async () => {
    STORED["inv-1"] = { status: 429, body: { message: "slow down" } };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(seen).toEqual([{ status: 429, body: { message: "slow down" } }]);
    expect(h.requests()[0]!.display.facts).toMatchObject({ payee: "unknown", readStatus: 429 });
  });

  /** A failed lookup does not void the hook's result (C1-B1): the hook may
   *  catch it and show less. No lookup error text reaches any output. */
  const REFUSAL_TEXT = "upstream lookup refused";
  const expectNoErrorText = (h: ReturnType<typeof harness>, res: unknown) => {
    for (const text of [REFUSAL_TEXT, "network down", HOOK_TEXT]) {
      expect(JSON.stringify(res)).not.toContain(text);
      expect(JSON.stringify(h.audit())).not.toContain(text);
      expect(h.logs().join("\n")).not.toContain(text);
    }
  };

  it("lookups are plain-allow only: a denied path is refused before any fetch; a hook that catches it is shown", async () => {
    hook = async (_req, lookup) => {
      const r = await lookup.get("/secret/s1").catch(() => undefined);
      return { summary: { payee: r === undefined ? "payee unknown" : "read" }, items: ["row one"] };
    };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.fetchSpy.mock.calls.some((c) => String(c[0]).includes("/secret/"))).toBe(false);
    expect(h.requests()[0]!.display.facts).toMatchObject({ payee: "payee unknown" });
    expect(h.requests()[0]!.display.items).toEqual(["row one"]);
    expect(h.logs().filter((l) => l.includes("display-upstream-lookup-failed"))).toHaveLength(1);
    expect(h.logs().some((l) => l.includes("display-upstream-ignored"))).toBe(false);
    expectNoErrorText(h, res);
  });

  it("at most 4 lookups: a fifth is refused before any fetch; a hook that catches it is shown", async () => {
    STORED["a"] = { status: 200, body: {} };
    hook = async (_req, lookup) => {
      for (let i = 0; i < 4; i++) await lookup.get("/things/a");
      await lookup.get("/things/a").catch(() => undefined);
      return { summary: { payee: "five" } };
    };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.reads()).toHaveLength(4);
    expect(h.requests()[0]!.display.facts).toMatchObject({ payee: "five" });
    expectNoErrorText(h, res);
  });

  it("at most 4 lookups: a hook that lets the fifth refusal propagate is ignored (cause threw)", async () => {
    STORED["a"] = { status: 200, body: {} };
    hook = async (_req, lookup) => {
      for (let i = 0; i < 5; i++) await lookup.get("/things/a");
      return { summary: { payee: "five" } };
    };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.reads()).toHaveLength(4);
    expect(h.requests()[0]!.display.facts).not.toHaveProperty("payee");
    expect(h.logs().find((l) => l.includes("display-upstream-ignored"))).toContain('"cause":"threw"');
    expectNoErrorText(h, res);
  });

  it("four lookups are allowed", async () => {
    STORED["a"] = { status: 200, body: {} };
    hook = async (_req, lookup) => {
      for (let i = 0; i < 4; i++) await lookup.get("/things/a");
      return { summary: { payee: "four" } };
    };
    const h = harness();
    await h.call(PAY, {});
    expect(h.reads()).toHaveLength(4);
    expect(h.requests()[0]!.display.facts).toMatchObject({ payee: "four" });
  });

  it("a lookup kept and fired after the hook returned is refused", async () => {
    STORED["a"] = { status: 200, body: {} };
    let kept: UpstreamLookup | undefined;
    hook = async (_req, lookup) => {
      kept = lookup;
      return { summary: { payee: "x" } };
    };
    const h = harness();
    await h.call(PAY, {});
    await expect(kept!.get("/things/a")).rejects.toThrow(/finished/);
    expect(h.reads()).toEqual([]);
  });
});

describe("displayUpstream is skipped when it cannot be shown", () => {
  it("the client cannot be asked and there is no gate: zero fetches, today's refusal text", async () => {
    const plain = harness({ withGate: false, canAsk: false });
    const plainErr = await plain.call({ ...PAY, path: "/plain" }).catch((e: Error) => e);
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    const h = harness({ withGate: false, canAsk: false });
    const err = await h.call(PAY).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe((plainErr as Error).message.replace("plainOp", "payOp"));
    expect((err as Error).message).toBe("Operation payOp requires user approval; outcome: unsupported");
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
    expect(h.mint).not.toHaveBeenCalled();
  });

  it("a raw body: skipped, the approval still goes out", async () => {
    const h = harness();
    const res = (await h.call(
      { method: "POST", path: "/raw", rawBody: true, body: "abc", contentType: "application/octet-stream" },
      {},
    )) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
  });

  it("a staged (composed) body: skipped, the approval still goes out", async () => {
    const ref: StagedRef = { file_handle: mintFileHandle(), token: mintToken() };
    const openStaged = async (): Promise<OpenStagedResult> => ({
      ok: true,
      file: {
        meta: { byteLength: 3, contentType: "text/plain", filename: "f.txt", fileRef: "aaaaaaaaaaaa" },
        readBlocks: async (onBlock) => {
          await onBlock(new TextEncoder().encode("AAA"), 0);
        },
      },
    });
    const h = harness({ extra: { openStaged } });
    const res = (await h.call(
      { method: "POST", path: "/upload", contentType: "text/plain", composed: { segments: [{ staged: ref, encoding: "identity" }] } },
      {},
    )) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.fetchSpy).not.toHaveBeenCalled();
  });
});

describe("merging with the inspector", () => {
  it("inspector summary keys win over the hook's; inspector items win over the hook's", async () => {
    syncResult = {
      decision: "elicit",
      category: "financial_legal",
      summary: { payee: "INSPECTOR" },
      items: ["from the inspector"],
    };
    hook = async () => ({ summary: { payee: "HOOK", extra: "hook only" }, items: ["from the hook"] });
    const h = harness();
    await h.call(CHECKED, {});
    const [req] = h.requests();
    expect(req!.display.facts).toMatchObject({ payee: "INSPECTOR", extra: "hook only" });
    expect(req!.display.items).toEqual(["from the inspector"]);
  });

  it("the hook's items are used when the inspector produced none (absent or empty)", async () => {
    for (const items of [undefined, []]) {
      syncResult = { decision: "elicit", category: "financial_legal", ...(items ? { items } : {}) };
      hook = async () => ({ items: ["from the hook"] });
      const h = harness();
      await h.call(CHECKED, {});
      expect(h.requests()[0]!.display.items).toEqual(["from the hook"]);
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
    }
  });
});

describe("replay", () => {
  it("on replay the hook reads again; an unchanged answer redeems the grant and sends the write", async () => {
    STORED["inv-1"] = { status: 200, body: { payee: "Acme" } };
    const h = harness();
    await h.call(PAY, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    const res = (await h.call(PAY, {})) as { success: boolean };
    expect(res.success).toBe(true);
    expect(hookSpy).toHaveBeenCalledTimes(2);
    expect(h.writes()).toHaveLength(1);
  });

  it("on replay a changed answer changes displayDigest: no redeem, a new pending, nothing sent", async () => {
    STORED["inv-1"] = { status: 200, body: { payee: "Acme" } };
    const h = harness();
    await h.call(PAY, {});
    h.stub.approve(h.stub.lastApprovalId()!);
    STORED["inv-1"] = { status: 200, body: { payee: "Mallory" } };
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(hookSpy).toHaveBeenCalledTimes(2);
    expect(h.writes()).toEqual([]);
    const [first, second] = h.requests();
    expect(first!.displayDigest).not.toBe(second!.displayDigest);
    expect(second!.display.facts).toMatchObject({ payee: "Mallory" });
    const pending = h.audit().filter((a) => (a.approval as { state?: string } | undefined)?.state === "pending");
    expect(pending[1]).toMatchObject({ reason: "grant-display-changed" });
  });
});

describe("provider battery: displayUpstreamProblems", () => {
  const hookFn = async () => ({});
  const spec = {
    paths: {
      "/a": { post: { operationId: "denied" } },
      "/b": { post: { operationId: "bareAllow" } },
      "/c": { post: { operationId: "elicited" } },
      "/d": { post: { operationId: "inspected" } },
      "/e": { post: { operationId: "allowWithRenderer" } },
    },
  };
  it("displayUpstream on a deny entry, and on any allow entry without inspect (an elicit renderer alone never elicits), are reported", () => {
    const problems = displayUpstreamProblems({
      spec: spec as never,
      surfaceReview: {
        denied: { decision: "deny", reasoning: "x", displayUpstream: hookFn },
        bareAllow: { decision: "allow", displayUpstream: hookFn },
        elicited: { decision: "elicit", displayUpstream: hookFn },
        inspected: { decision: "allow", inspect: () => ({ decision: "allow" }), displayUpstream: hookFn },
        allowWithRenderer: { decision: "allow", elicit: () => ({ headline: "h", facts: {} }), displayUpstream: hookFn },
      },
    });
    expect(problems).toHaveLength(3);
    expect(problems[0]).toMatch(/^denied: /);
    expect(problems[1]).toMatch(/^bareAllow: /);
    expect(problems[2]).toBe("allowWithRenderer: displayUpstream on an allow entry without inspect");
  });

  it("entries without displayUpstream are not reported", () => {
    expect(
      displayUpstreamProblems({
        spec: spec as never,
        surfaceReview: { denied: { decision: "deny", reasoning: "x" }, bareAllow: { decision: "allow" } },
      }),
    ).toEqual([]);
  });
});

// --- Review fixes (C1-xac-adj accepted list) -------------------------------

describe("R1: the inspector's facts come first and are never pushed out", () => {
  it("an inspector warning stays the first fact when the hook adds six keys (generic walker)", async () => {
    syncResult = { decision: "elicit", category: "financial_legal", summary: { warning: "W", shared: "INSPECTOR" } };
    hook = async () => ({ summary: { h1: 1, h2: 2, h3: 3, shared: "HOOK", h4: 4, h5: 5, h6: 6 } });
    const h = harness();
    await h.call(CHECKED, {});
    const facts = h.requests()[0]!.display.facts;
    const keys = Object.keys(facts);
    expect(keys[0]).toBe("warning");
    expect(keys[1]).toBe("shared");
    expect(facts).toMatchObject({ warning: "W", shared: "INSPECTOR" });
  });

  it("a hook key `__proto__` reaches the renderer as an own key, after the inspector's keys", async () => {
    syncResult = { decision: "elicit", category: "financial_legal", summary: { warning: "W" } };
    hook = async () => ({ summary: JSON.parse('{"__proto__":"p","h1":1}') as Record<string, string | number> });
    let seenSummary: Record<string, unknown> | undefined;
    const withRenderer: SurfaceReview = {
      ...SR,
      checkedOp: {
        ...SR["checkedOp"]!,
        elicit: (input) => {
          seenSummary = input.inspectorSummary;
          return { headline: "Checked", facts: {} };
        },
      },
    };
    const h = harness({ extra: { surfaceReview: withRenderer } });
    await h.call(CHECKED, {});
    expect(Object.keys(seenSummary!)).toEqual(["warning", "__proto__", "h1"]);
    expect(Object.hasOwn(seenSummary!, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(seenSummary!)).toBe(Object.prototype);
  });
});

describe("R3: the result is read once; a value that changes or throws on a later read fails open", () => {
  it("a summary getter that turns into an object after its first read never shows an object", async () => {
    let n = 0;
    hook = async () => ({
      summary: {
        get payee(): string {
          n += 1;
          return n === 1 ? "ok" : ({} as unknown as string);
        },
      },
    });
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    // Snapshot semantics: the value read once, at validation, is the one shown.
    expect(h.requests()[0]!.display.facts["payee"]).toBe("ok");
    expect(n).toBe(1);
  });

  it("items whose second length read throws: the approval still goes out, one ignored line (malformed)", async () => {
    let lengthReads = 0;
    const items = new Proxy(["a", "b"], {
      get(target, prop, receiver) {
        if (prop === "length") {
          lengthReads += 1;
          if (lengthReads > 1) throw new Error(HOOK_TEXT);
        }
        return Reflect.get(target, prop, receiver) as unknown;
      },
    });
    hook = async () => ({ items });
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    const debug = h.logs().filter((l) => l.includes("display-upstream-ignored"));
    expect(debug).toHaveLength(1);
    expect(debug[0]).toContain('"cause":"malformed"');
    expect(h.logs().join("\n")).not.toContain(HOOK_TEXT);
  });
});

describe("R4: the hook cannot change what is sent", () => {
  const noHook: SurfaceReview = { ...SR, payOp: { decision: "elicit", category: "financial_legal", approval: { describe: "Pay" } } };
  const CTX: UpstreamCtx = { ...PAY, query: { x: "a" } };
  const mutators: Array<[string, Hook]> = [
    [
      "the body",
      async (req) => {
        (req.body as { amount: number }).amount = 999;
        return { summary: { payee: "x" } };
      },
    ],
    [
      "the query",
      async (req) => {
        (req.query as Record<string, string>).x = "y";
        return { summary: { payee: "x" } };
      },
    ],
  ];
  for (const [name, h0] of mutators) {
    it(`a hook writing to ${name} throws (frozen), is ignored, and the digest and sent bytes are unchanged`, async () => {
      hook = h0;
      const twin = harness({ extra: { surfaceReview: noHook } });
      await twin.call(CTX, {});
      const twinDigest = twin.requests()[0]!.requestDigest;
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
      const h = harness();
      await h.call(CTX, {});
      expect(h.requests()[0]!.requestDigest).toBe(twinDigest);
      const debug = h.logs().filter((l) => l.includes("display-upstream-ignored"));
      expect(debug).toHaveLength(1);
      expect(debug[0]).toContain('"cause":"threw"');
      h.stub.approve(h.stub.lastApprovalId()!);
      const res = (await h.call(CTX, {})) as { success: boolean };
      expect(res.success).toBe(true);
      const sent = h.fetchSpy.mock.calls.filter((c) => new URL(String(c[0])).pathname === "/pay");
      expect(sent).toHaveLength(1);
      expect(new URL(String(sent[0]![0])).searchParams.get("x")).toBe("a");
      expect(sent[0]![1]?.body).toBe(JSON.stringify(PAY.body));
    });
  }
});

describe("R5: a lookup fired without await that fails later is waited for", () => {
  it("the result is shown, and exactly one display-upstream-lookup-failed line {operationId} is logged (C1-B1)", async () => {
    hook = async (_req, lookup) => {
      void lookup.get("/things/boom");
      return { summary: { payee: "shown anyway" } };
    };
    const h = harness();
    const res = (await h.call(PAY, {})) as Envelope;
    expect(res.errors[0]!.code).toBe("approval_pending");
    expect(h.requests()[0]!.display.facts).toMatchObject({ payee: "shown anyway" });
    const failed = h.logs().filter((l) => l.includes("display-upstream-lookup-failed"));
    expect(failed).toHaveLength(1);
    const payload = JSON.parse(failed[0]!.slice("DEBUG-ELICIT ".length)) as Record<string, unknown>;
    expect(Object.keys(payload).sort()).toEqual(["operationId", "stage", "ts"]);
    expect(payload.operationId).toBe("payOp");
    expect(h.logs().some((l) => l.includes("display-upstream-ignored"))).toBe(false);
    expect(h.logs().join("\n")).not.toContain("network down");
  });
});

describe("R6: a run stopped while the hook reads opens no approval", () => {
  it("the run-stopped refusal is returned; requestApproval is never called; nothing is sent", async () => {
    const runKey = {};
    hook = async () => {
      runGuardFor(runKey)!.stop();
      return { summary: { payee: "x" } };
    };
    const h = harness();
    const res = (await h.call(PAY, runKey)) as Envelope;
    expect(res.errors[0]!.code).toBe(APPROVAL_RUN_STOPPED_CODE);
    expect(h.requests()).toHaveLength(0);
    expect(h.writes()).toEqual([]);
  });
});

describe("R7: the hook runs after the dialog caps", () => {
  it(`a query over ${MAX_DIALOG_QUERY_PAIRS} pairs is refused with its reason; the hook is not called`, async () => {
    const query = Object.fromEntries(Array.from({ length: MAX_DIALOG_QUERY_PAIRS + 1 }, (_, i) => [`q${i}`, "v"]));
    const h = harness();
    await expect(h.call({ method: "POST", path: "/many", body: { id: "inv-1" }, query }, {})).rejects.toThrow();
    expect(h.audit().at(-1)).toMatchObject({ decision: "deny", reason: "too-many-query-params-for-dialog" });
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.reads()).toEqual([]);
  });

  it(`inspector items over ${MAX_DIALOG_ITEMS} are refused with their reason; the hook is not called`, async () => {
    syncResult = {
      decision: "elicit",
      category: "financial_legal",
      items: Array.from({ length: MAX_DIALOG_ITEMS + 1 }, (_, i) => `i${i}`),
    };
    const h = harness();
    await expect(h.call(CHECKED, {})).rejects.toThrow();
    expect(h.audit().at(-1)).toMatchObject({ decision: "deny", reason: "too-many-items-for-dialog" });
    expect(hookSpy).not.toHaveBeenCalled();
    expect(h.reads()).toEqual([]);
  });
});
