// Card 3 (Papers Please phase 2): `runElicitation` split into a pure
// `renderApprovalDialog` and `deliverFormElicitation`, plus capability
// detection (`elicitationModes`, log-only: the per-request `_meta` source
// never decides behaviour). The form path is the no-binding guarantee (C6):
// these tests pin that the split sends exactly what `runElicitation` sends and that no
// URL-mode elicitation is ever produced.
import { describe, it, expect, vi, afterEach } from "vitest";
import {
  runElicitation,
  renderApprovalDialog,
  deliverFormElicitation,
  elicitationModes,
  elicitationRefusal,
  clientSupportsElicitation,
  CONFIRM_SCHEMA,
  type RunElicitationArgs,
} from "../elicit";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { SurfaceReviewEntry, ElicitRenderer } from "@local/shared";

const META_KEY = "io.modelcontextprotocol/clientCapabilities";

const SPEC = {
  openapi: "3.0.0",
  info: { title: "T", version: "1" },
  servers: [{ url: "https://x" }],
  paths: {
    "/items/{id}": {
      post: {
        operationId: "createItem",
        requestBody: {
          content: {
            "application/json": {
              schema: { type: "object", properties: { name: { type: "string" }, size: { type: "number" } } },
            },
          },
        },
        responses: { "200": { description: "OK" } },
      },
    },
  },
  components: { schemas: {} },
} as unknown as OpenApiSpec;

const ENTRY: SurfaceReviewEntry = { decision: "elicit" };
const FIXED_RENDERER: ElicitRenderer = (input) => ({
  headline: `Create ‮item ${input.pathParams["id"] ?? "?"}`,
  facts: { name: "alpha\nInjected: yes", size: 3, ok: true },
});

interface Captured {
  params: unknown[];
  options: unknown[];
  audits: Array<Record<string, unknown>>;
}

function makeArgs(over: Partial<RunElicitationArgs> & {
  capability?: unknown;
  respond?: () => Promise<unknown>;
} = {}): { args: RunElicitationArgs; cap: Captured } {
  const cap: Captured = { params: [], options: [], audits: [] };
  const { capability, respond, ...rest } = over;
  const args = {
    spec: SPEC,
    operationId: "createItem",
    method: "POST",
    path: "/items/a1",
    pathParams: { id: "a1" },
    body: { name: "alpha", size: 3 },
    entry: ENTRY,
    category: "external_data_flow",
    server: {
      server: {
        getClientCapabilities: () =>
          capability !== undefined ? capability : { elicitation: {} },
        elicitInput: async (params: unknown, options?: unknown) => {
          cap.params.push(params);
          cap.options.push(options);
          return respond ? respond() : { action: "accept", content: { confirm: true } };
        },
      },
    },
    emitAudit: (e: Record<string, unknown>) => cap.audits.push(e),
    elicitTimeoutMs: 50,
    env: {},
    ...rest,
  } as RunElicitationArgs;
  return { args, cap };
}

function serverWith(caps: unknown, extra: Record<string, unknown> = {}) {
  type Caps = ({ elicitation?: unknown } & Record<string, unknown>) | undefined;
  return { server: { getClientCapabilities: () => caps as Caps, elicitInput: async () => ({}), ...extra } };
}

// ---------------------------------------------------------------------------
// renderApprovalDialog: equals what runElicitation sends
// ---------------------------------------------------------------------------

describe("renderApprovalDialog", () => {
  const variants: Array<[string, Partial<RunElicitationArgs>]> = [
    ["category renderer", { elicitRenderers: { external_data_flow: FIXED_RENDERER } }],
    ["entry renderer", { entry: { decision: "elicit", elicit: FIXED_RENDERER } }],
    ["generic walker with inspector summary", { inspectorSummary: { count: 7, who: "bob" } }],
    ["generic walker, no facts", { body: null }],
    ["opaque payload", {
      opaquePayload: "multipart upload, 2 files",
      attachments: "a.pdf (10 bytes); b .png (20 bytes)",
      elicitRenderers: { external_data_flow: FIXED_RENDERER },
    }],
    ["items and query", {
      items: ["first ‮ item", "second"],
      query: { q: "x y", n: 2, skip: undefined, flag: false },
      elicitRenderers: { external_data_flow: FIXED_RENDERER },
    }],
  ];

  for (const [name, over] of variants) {
    it(`message and fields equal runElicitation's dialog and audit (${name})`, async () => {
      const { args, cap } = makeArgs(over);
      const dialog = renderApprovalDialog(args);
      await runElicitation(args);
      expect(cap.params).toHaveLength(1);
      expect(cap.params[0]).toEqual({ message: dialog.message, requestedSchema: CONFIRM_SCHEMA });
      expect(cap.audits).toEqual([expect.objectContaining({ elicitationOutcome: "accepted", elicitFields: dialog.fields })]);
    });
  }

  it("is pure: no elicitInput, no capability read, no audit", () => {
    const getCaps = vi.fn(() => ({ elicitation: {} }));
    const elicitInput = vi.fn();
    const emitAudit = vi.fn();
    const { args } = makeArgs({
      server: { server: { getClientCapabilities: getCaps, elicitInput } },
      emitAudit,
      elicitRenderers: { external_data_flow: FIXED_RENDERER },
    });
    const a = renderApprovalDialog(args);
    const b = renderApprovalDialog(args);
    expect(a).toEqual(b);
    expect(getCaps).not.toHaveBeenCalled();
    expect(elicitInput).not.toHaveBeenCalled();
    expect(emitAudit).not.toHaveBeenCalled();
  });

  it("returns the renderer output, the shown (sanitised, capped) facts and the composed message", () => {
    const { args } = makeArgs({ elicitRenderers: { external_data_flow: FIXED_RENDERER } });
    const d = renderApprovalDialog(args);
    expect(d.rendered).toEqual(FIXED_RENDERER({
      operationId: "createItem", method: "POST", path: "/items/a1", pathParams: { id: "a1" }, body: args.body,
    }));
    expect(d.fields).toEqual({ name: "alpha Injected: yes", size: 3, ok: true });
    expect(d.message.split("\n")).toEqual([
      "Create item a1",
      "Request: POST /items/a1",
      'name: "alpha Injected: yes"',
      "size: 3",
      "ok: yes",
      "Approve only if this is exactly the request you intended.",
    ]);
  });

  it("opaque payload: the renderer is not called; headline is the fixed one", () => {
    const renderer = vi.fn(FIXED_RENDERER);
    const { args } = makeArgs({ opaquePayload: "upload", elicitRenderers: { external_data_flow: renderer } });
    const d = renderApprovalDialog(args);
    expect(renderer).not.toHaveBeenCalled();
    expect(d.rendered).toEqual({ headline: "Confirm operation: createItem", facts: {} });
    expect(d.fields).toEqual({});
  });
});

// ---------------------------------------------------------------------------
// deliverFormElicitation and runElicitation = render + deliver
// ---------------------------------------------------------------------------

describe("deliverFormElicitation", () => {
  afterEach(() => vi.useRealTimers());

  it("sends exactly the given dialog's message with the confirm schema; never renders", async () => {
    const renderer = vi.fn(FIXED_RENDERER);
    const { args, cap } = makeArgs({ elicitRenderers: { external_data_flow: renderer }, relatedRequestId: 9 });
    const dialog = { rendered: { headline: "H", facts: { k: "v" } }, fields: { k: "v" }, message: "fixed message" };
    await deliverFormElicitation(args, dialog);
    expect(renderer).not.toHaveBeenCalled();
    expect(cap.params).toEqual([{ message: "fixed message", requestedSchema: CONFIRM_SCHEMA }]);
    expect(cap.options).toEqual([{ relatedRequestId: 9 }]);
    expect(cap.audits).toEqual([{
      method: "POST", path: "/items/a1", operationId: "createItem", decision: "elicit",
      category: "external_data_flow", elicitationOutcome: "accepted", elicitFields: { k: "v" },
    }]);
  });

  it("unsupported client: audit unsupported without fields, fixed error, elicitInput not called", async () => {
    const { args, cap } = makeArgs({ capability: {} });
    const dialog = renderApprovalDialog(args);
    await expect(deliverFormElicitation(args, dialog)).rejects.toThrow(
      "Operation createItem requires user approval; outcome: unsupported",
    );
    expect(cap.params).toEqual([]);
    expect(cap.audits).toEqual([{
      method: "POST", path: "/items/a1", operationId: "createItem", decision: "elicit",
      category: "external_data_flow", elicitationOutcome: "unsupported",
    }]);
  });

  it("no elicitInput: transport-error with the dialog's fields", async () => {
    const { args, cap } = makeArgs();
    const noSend = { ...args, server: { server: { getClientCapabilities: () => ({ elicitation: {} }) } } } as RunElicitationArgs;
    const dialog = { rendered: { headline: "H", facts: {} }, fields: { a: 1 }, message: "m" };
    await expect(deliverFormElicitation(noSend, dialog)).rejects.toThrow(
      "Operation createItem requires user approval; outcome: transport-error",
    );
    expect(cap.audits).toEqual([expect.objectContaining({ elicitationOutcome: "transport-error", elicitFields: { a: 1 } })]);
  });

  for (const [response, outcome] of [
    [{ action: "accept", content: { confirm: false } }, "declined"],
    [{ action: "decline" }, "declined"],
    [{ action: "cancel" }, "cancelled"],
    [null, "declined"],
  ] as const) {
    it(`response ${JSON.stringify(response)} -> ${outcome}, same error text as runElicitation`, async () => {
      const a = makeArgs({ respond: async () => response });
      const b = makeArgs({ respond: async () => response });
      const viaDeliver = deliverFormElicitation(a.args, renderApprovalDialog(a.args));
      const viaRun = runElicitation(b.args);
      const msg = `Operation createItem requires user approval; outcome: ${outcome}`;
      await expect(viaDeliver).rejects.toThrow(msg);
      await expect(viaRun).rejects.toThrow(msg);
      expect(a.cap.audits).toEqual(b.cap.audits);
      expect(a.cap.params).toEqual(b.cap.params);
    });
  }

  it("timeout uses elicitTimeoutMs and audits timeout", async () => {
    vi.useFakeTimers();
    const { args, cap } = makeArgs({ respond: () => new Promise(() => {}) });
    const p = deliverFormElicitation(args, renderApprovalDialog(args));
    p.catch(() => {});
    await vi.advanceTimersByTimeAsync(49);
    expect(cap.audits).toEqual([]);
    await vi.advanceTimersByTimeAsync(2);
    await expect(p).rejects.toThrow("outcome: timeout");
    expect(cap.audits).toEqual([expect.objectContaining({ elicitationOutcome: "timeout" })]);
  });

  it("runElicitation still checks capability before rendering (renderer not called when unsupported)", async () => {
    const renderer = vi.fn(FIXED_RENDERER);
    const { args, cap } = makeArgs({ capability: { elicitation: false }, elicitRenderers: { external_data_flow: renderer } });
    await expect(runElicitation(args)).rejects.toThrow("outcome: unsupported");
    expect(renderer).not.toHaveBeenCalled();
    expect(cap.audits).toHaveLength(1);
  });

  it("runElicitation logs elicit-caps exactly once per call (debug on)", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    try {
      const { args } = makeArgs({ env: { DEBUG_ELICIT: "true" } });
      await runElicitation(args);
      const caps = log.mock.calls.filter((c) => String(c[0]).includes('"stage":"elicit-caps"'));
      expect(caps).toHaveLength(1);
      expect(log.mock.calls.some((c) => String(c[0]).includes("approval-caps"))).toBe(false);
    } finally {
      log.mockRestore();
    }
  });
});

// ---------------------------------------------------------------------------
// No URL-mode elicitation is ever produced
// ---------------------------------------------------------------------------

describe("no URL-mode elicitation", () => {
  const capsMatrix: unknown[] = [
    { elicitation: {} },
    { elicitation: { form: {} } },
    { elicitation: { url: {} } },
    { elicitation: { form: {}, url: {} } },
  ];
  for (const caps of capsMatrix) {
    it(`client ${JSON.stringify(caps)}: every elicitInput call is a form request (no mode, no url)`, async () => {
      const { args, cap } = makeArgs({ capability: caps });
      await runElicitation(args);
      await deliverFormElicitation(args, renderApprovalDialog(args));
      expect(cap.params.length).toBe(2);
      for (const p of cap.params) {
        expect(Object.keys(p as object).sort()).toEqual(["message", "requestedSchema"]);
        expect(p).not.toHaveProperty("mode");
        expect(p).not.toHaveProperty("url");
        expect(p).not.toHaveProperty("elicitationId");
      }
    });
  }
});

// ---------------------------------------------------------------------------
// elicitationModes: the C6 matrix
// ---------------------------------------------------------------------------

describe("elicitationModes", () => {
  const matrix: Array<[string, unknown, Array<"form" | "url">]> = [
    ["form only", { form: {} }, ["form"]],
    ["url only", { url: {} }, ["url"]],
    ["form + url", { form: {}, url: {} }, ["form", "url"]],
    ["url + form (declared order does not matter)", { url: {}, form: {} }, ["form", "url"]],
    ["bare {} (form)", {}, ["form"]],
    ["unknown mode only", { voice: {} }, []],
    ["form + unknown", { form: {}, voice: {} }, ["form"]],
  ];

  for (const [name, elicitation, modes] of matrix) {
    it(`initialize source: ${name}`, () => {
      expect(elicitationModes(serverWith({ elicitation }))).toEqual({ source: "initialize", modes });
    });
    it(`meta source: ${name}`, () => {
      const meta = { [META_KEY]: { elicitation } };
      expect(elicitationModes(serverWith(undefined), meta)).toEqual({ source: "meta", modes });
    });
  }

  it("none declared anywhere -> source none, no modes", () => {
    expect(elicitationModes(serverWith({}))).toEqual({ source: "none", modes: [] });
    expect(elicitationModes(serverWith(undefined))).toEqual({ source: "none", modes: [] });
    expect(elicitationModes(serverWith({}), {})).toEqual({ source: "none", modes: [] });
    expect(elicitationModes(serverWith({}), { [META_KEY]: {} })).toEqual({ source: "none", modes: [] });
    expect(elicitationModes(serverWith({}), { [META_KEY]: { elicitation: null } })).toEqual({ source: "none", modes: [] });
  });

  it("meta takes precedence over initialize", () => {
    const meta = { [META_KEY]: { elicitation: { url: {} } } };
    expect(elicitationModes(serverWith({ elicitation: { form: {} } }), meta)).toEqual({ source: "meta", modes: ["url"] });
  });

  it("falls back to initialize when meta declares nothing", () => {
    expect(elicitationModes(serverWith({ elicitation: {} }), { [META_KEY]: { roots: {} } }))
      .toEqual({ source: "initialize", modes: ["form"] });
    expect(elicitationModes(serverWith({ elicitation: {} }), { other: 1 }))
      .toEqual({ source: "initialize", modes: ["form"] });
  });

  it("a non-object declaration counts as no modes (fail closed)", () => {
    for (const bad of [true, false, 1, "form", ["form"], () => ({})]) {
      expect(elicitationModes(serverWith({ elicitation: bad })).modes).toEqual([]);
      expect(elicitationModes(serverWith(undefined), { [META_KEY]: { elicitation: bad } }).modes).toEqual([]);
    }
    expect(elicitationModes(serverWith(undefined), { [META_KEY]: "x" })).toEqual({ source: "none", modes: [] });
    expect(elicitationModes(serverWith(undefined), { [META_KEY]: ["x"] })).toEqual({ source: "none", modes: [] });
  });

  it("only own keys count (an inherited `form` is not a declaration)", () => {
    const inherited = Object.create({ form: {} }) as object;
    Object.defineProperty(inherited, "url", { value: {}, enumerable: true });
    expect(elicitationModes(serverWith({ elicitation: inherited })).modes).toEqual(["url"]);
  });

  it("no accessor, or one that throws -> none", () => {
    expect(elicitationModes({})).toEqual({ source: "none", modes: [] });
    expect(elicitationModes({ server: {} })).toEqual({ source: "none", modes: [] });
    const throwing = { server: { getClientCapabilities: () => { throw new Error("boom"); } } };
    expect(elicitationModes(throwing)).toEqual({ source: "none", modes: [] });
  });

  it("result is a fresh array (callers cannot mutate a shared constant)", () => {
    const a = elicitationModes(serverWith({ elicitation: {} }));
    a.modes.push("url");
    expect(elicitationModes(serverWith({ elicitation: {} })).modes).toEqual(["form"]);
  });

  describe("approval-caps debug log", () => {
    it("logs exactly { source, modes } under marker approval-caps when DEBUG_ELICIT is on", () => {
      const log = vi.spyOn(console, "log").mockImplementation(() => {});
      try {
        const meta = { [META_KEY]: { elicitation: { form: {}, url: { secret: "s3cr3t" } }, roots: { x: "PII" } } };
        elicitationModes(serverWith(undefined), meta, { DEBUG_ELICIT: "true" });
        expect(log).toHaveBeenCalledTimes(1);
        const line = String(log.mock.calls[0]![0]);
        expect(line.startsWith("DEBUG-ELICIT ")).toBe(true);
        const payload = JSON.parse(line.slice("DEBUG-ELICIT ".length)) as Record<string, unknown>;
        expect(payload).toEqual({ stage: "approval-caps", ts: expect.any(String), source: "meta", modes: ["form", "url"] });
        expect(line).not.toContain("s3cr3t");
        expect(line).not.toContain("PII");
      } finally {
        log.mockRestore();
      }
    });

    it("logs nothing without DEBUG_ELICIT, or without env", () => {
      const log = vi.spyOn(console, "log").mockImplementation(() => {});
      try {
        elicitationModes(serverWith({ elicitation: {} }), undefined, {});
        elicitationModes(serverWith({ elicitation: {} }));
        expect(log).not.toHaveBeenCalled();
      } finally {
        log.mockRestore();
      }
    });
  });
});

// ---------------------------------------------------------------------------
// requestMeta is log-only: refusal and dialog ignore it
// ---------------------------------------------------------------------------

describe("requestMeta is log-only (behaviour decided by initialize caps alone)", () => {
  const meta = (e: unknown) => ({ [META_KEY]: { elicitation: e } });
  // elicitationRefusal takes no meta: an extra argument must change nothing.
  const refusalWithExtra = elicitationRefusal as unknown as (s: unknown, m?: unknown) => unknown;

  // The three payloads from the security review (finding 1).
  const cases: Array<[string, unknown, unknown, "form" | "unsupported"]> = [
    ["meta url-only + initialize form", meta({ url: {} }), { elicitation: { form: {} } }, "form"],
    ["meta false + initialize form", meta(false), { elicitation: { form: {} } }, "form"],
    ["meta form + initialize none", meta({ form: {} }), {}, "unsupported"],
  ];

  for (const [name, m, initCaps, expected] of cases) {
    it(`${name}: refusal and dialog follow initialize, identical with or without meta`, async () => {
      const server = serverWith(initCaps);
      const without = elicitationRefusal(server);
      expect(refusalWithExtra(server, m)).toBe(without);
      expect(without).toBe(expected === "form" ? undefined : "unsupported");

      const a = makeArgs({ capability: initCaps });
      const b = makeArgs({ capability: initCaps });
      const ra = runElicitation(a.args).then(() => "ok", (e: Error) => e.message);
      const rb = runElicitation({ ...b.args, requestMeta: m } as RunElicitationArgs).then(() => "ok", (e: Error) => e.message);
      expect(await ra).toBe(await rb);
      expect(a.cap.params).toEqual(b.cap.params);
      expect(a.cap.audits).toEqual(b.cap.audits);
      expect(a.cap.params).toHaveLength(expected === "form" ? 1 : 0);

      // The log helper still reports the meta source.
      expect(elicitationModes(server, m as Record<string, unknown>).source).toBe("meta");
    });
  }

  it("elicitationRefusal declares no meta parameter", () => {
    expect(elicitationRefusal.length).toBe(1);
  });

  it("unchanged initialize-only behaviour", () => {
    expect(elicitationRefusal(serverWith({ elicitation: {} }))).toBeUndefined();
    expect(elicitationRefusal(serverWith({}))).toBe("unsupported");
    expect(elicitationRefusal(serverWith({ elicitation: { url: {} } }))).toBeUndefined();
    expect(elicitationRefusal({ server: { getClientCapabilities: () => ({ elicitation: {} }) } })).toBe("transport-error");
    expect(clientSupportsElicitation(serverWith({ elicitation: { url: {} } }))).toBe(true);
    expect(clientSupportsElicitation(serverWith({ elicitation: [] }))).toBe(false);
  });
});

describe("elicitationModes: mode values and accessor robustness", () => {
  it("a mode counts only when its value is a plain object", () => {
    expect(elicitationModes(serverWith({ elicitation: { form: false } })).modes).toEqual([]);
    expect(elicitationModes(serverWith({ elicitation: { form: null } })).modes).toEqual([]);
    expect(elicitationModes(serverWith({ elicitation: { form: false, url: null } })).modes).toEqual([]);
    expect(elicitationModes(serverWith({ elicitation: { form: [], url: {} } })).modes).toEqual(["url"]);
    expect(elicitationModes(serverWith({ elicitation: { form: { applyDefaults: true } } })).modes).toEqual(["form"]);
    expect(elicitationModes(serverWith(undefined), { [META_KEY]: { elicitation: { form: true } } }))
      .toEqual({ source: "meta", modes: [] });
  });

  it("the no-binding form path is unchanged for those shapes (clientSupportsElicitation still says yes)", () => {
    expect(clientSupportsElicitation(serverWith({ elicitation: { form: false } }))).toBe(true);
    expect(elicitationRefusal(serverWith({ elicitation: { form: null } }))).toBeUndefined();
  });

  it("a throwing elicitation getter reads as nothing declared", () => {
    const caps = {};
    Object.defineProperty(caps, "elicitation", { get() { throw new Error("boom"); }, enumerable: true });
    expect(elicitationModes(serverWith(caps))).toEqual({ source: "none", modes: [] });
  });
});
