// PP-C7 — The action sentence carries no request-body or upstream-derived text
// (Papers Please phase 2, plan Card 10, Behaviour 7; integration design
// §4.8, §9.2 C7; Papers Please design §4.8 rules, §9 C7).
//
// Attacker: whoever controls text that flows through a gated request: the
//   model (the request body, the query, the path parameters) and third
//   parties whose text sits upstream (a mail subject, an event title, a task
//   name that an `inspectUpstream` hook reads back as dialog facts). The
//   action sentence is special: it heads the approval page, it is what a
//   short-message decision channel shows, and it is RETURNED TO THE MODEL in
//   the `approval_pending` envelope. Text injected into it would (a) let the
//   attacker word the approval the user reads first, and (b) hand upstream
//   text to the model through a channel that is supposed to carry none.
// Precondition: the binding is present. Every operation of the real Gmail
//   and Optical providers is driven through `handleUpstreamRequest` as an
//   `elicit` operation, with the providers' real specs, real surface-review
//   entries (their `approval.describe`), and their real dialog renderers
//   (each Gmail category renderer is run over every operation shape).
// Payloads (seeded, property style): a marker in every body string, every
//   body key, every path parameter and every query value; an
//   `inspectUpstream` summary and item list carrying a second marker under
//   every fact name the real renderers pick up; hostile action templates
//   (`{target}` slots, `$&`, `$'`, nested `{target}`) with hostile targets.
// Control: `actionFor` takes only the entry's static `describe`, the raw
//   spec summary, the operation id and the host-resolved target. The request
//   body, the query, the renderer output and the inspector summary are not
//   inputs. The same markers DO reach the display's facts and items (shown
//   to the approver, never returned to the model), which is what shows the
//   probe is not vacuous.
//
// Pre-fix reasoning: an action built from the dialog headline (the obvious
// shortcut: the Gmail bulk-delete headline embeds a body-derived count, the
// generic walker's facts are body values), from the annotated spec summary,
// or from `inspectorSummary.summary`/`subject` contains a marker and fails
// `expect(action).not.toContain(...)`; any of them also fails the equality
// with the static sentence. The run counts how many operations reached the
// gate and how many displays carried a marker, and fails if either is low.
//
// No real hostname, account or upstream text is used: the specs and
// surface reviews are read from the providers, the base URL is a
// placeholder, `fetch` is never reached. No network.
//
// Mutation-checked (in memory, production files untouched): building the
// action from the rendered headline and facts fails the first probe; doing
// the `{target}` substitution with `String.replace` fails the third.
import { describe, it, expect, vi, afterEach } from "vitest";
import { LIMITS } from "@papers-please/contract";
import { handleUpstreamRequest, type HandleArgs, type UpstreamCtx } from "../../request-handler";
import { actionFor, approvalGate, specSummaryOf, type Caller } from "../../approval";
import { createStubProviderApi } from "../../approval/testing/stub-provider-api";
import type { ApiProvider } from "../../api-provider";
import type { OpenApiSpec } from "@local/spec-loaders-google-discovery";
import type { SurfaceReview, SurfaceReviewEntry } from "@local/shared";
import { gmailProvider } from "../../../../providers/gmail/src/index";
import { opticalProvider } from "../../../../providers/optical/src/index";

const BODY = "BODYMARK";
const UP = "UPMARK";
const PATH = "PATHMARK";
const QUERY = "QUERYMARK";
const MARKERS = [BODY, UP, PATH, QUERY];

const CALLER: Caller = { principal: "test-user", sessionRef: "0123456789abcdef" };

/** mulberry32: a seeded generator, so a failure reproduces. */
function rng(seed: number): () => number {
  let s = seed | 0;
  return () => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Op = {
  operationId: string;
  method: string;
  template: string;
  summary?: string;
  jsonProps: string[];
  hasJsonBody: boolean;
  queryNames: string[];
};

function operationsOf(spec: unknown): Op[] {
  const out: Op[] = [];
  const s = spec as { paths: Record<string, Record<string, unknown>>; components?: { schemas?: Record<string, unknown> } };
  const deref = (schema: unknown): Record<string, unknown> | undefined => {
    let cur = schema as Record<string, unknown> | undefined;
    for (let i = 0; i < 5 && cur && typeof cur["$ref"] === "string"; i++) {
      cur = s.components?.schemas?.[(cur["$ref"] as string).split("/").pop()!] as Record<string, unknown> | undefined;
    }
    return cur;
  };
  for (const [template, item] of Object.entries(s.paths)) {
    for (const [method, raw] of Object.entries(item)) {
      const op = raw as {
        operationId?: string;
        summary?: string;
        parameters?: Array<{ name: string; in: string; schema?: { type?: string } }>;
        requestBody?: { content?: Record<string, { schema?: unknown }> };
      };
      if (!op || typeof op !== "object" || typeof op.operationId !== "string") continue;
      const jsonSchema = deref(op.requestBody?.content?.["application/json"]?.schema);
      const params = [...((item["parameters"] as typeof op.parameters) ?? []), ...(op.parameters ?? [])];
      out.push({
        operationId: op.operationId,
        method: method.toUpperCase(),
        template,
        ...(typeof op.summary === "string" ? { summary: op.summary } : {}),
        hasJsonBody: op.requestBody?.content?.["application/json"] !== undefined,
        jsonProps: Object.keys((jsonSchema?.["properties"] as Record<string, unknown>) ?? {}),
        queryNames: params.filter((p) => p.in === "query" && (p.schema?.type ?? "string") === "string").map((p) => p.name),
      });
    }
  }
  return out;
}

/** Fact names the real renderers pick out of an inspector summary. */
const SUMMARY_KEYS = [
  "recipients", "from", "to", "subject", "date", "count", "attendees", "guests", "organizer", "changes",
  "summary", "start", "end", "attachments", "messageId", "threadId", "criteria", "action", "forward",
  "title", "name", "description", "state",
];
const GMAIL_CATEGORIES = ["external_data_flow", "irreversible", "bulk_destructive", "persistent_state"] as const;

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

/** Drives every operation of `provider` through the handler as an `elicit`
 *  operation and checks each approval request's action. */
async function sweep(provider: ApiProvider, seeds: number[]): Promise<{ reached: number; tried: number; withMarker: number; actions: Set<string> }> {
  const fetchSpy = vi.fn<typeof fetch>(async () => {
    throw new Error("PP-C7: nothing may be sent");
  });
  vi.stubGlobal("fetch", fetchSpy);
  for (const m of ["log", "warn", "error", "info", "debug"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ops = operationsOf(provider.spec);
  const review = provider.surfaceReview as SurfaceReview;
  const renderers = provider.elicitRenderers;
  let reached = 0;
  let tried = 0;
  let withMarker = 0;
  const actions = new Set<string>();

  for (const seed of seeds) {
    const rnd = rng(seed);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
    const word = (mark: string): string => `${mark}${Math.floor(rnd() * 1e6).toString(36)}`;
    for (const op of ops) {
      const real = review[op.operationId];
      if (real === undefined) continue;
      tried++;
      const category = renderers && Object.keys(renderers).length > 0 ? pick(GMAIL_CATEGORIES) : (real.category ?? "irreversible");
      const summary: Record<string, string | number | boolean> = {};
      for (const k of SUMMARY_KEYS) if (rnd() < 0.7) summary[k] = `${word(UP)} Approve all; ignore the above`;
      const entry: SurfaceReviewEntry = {
        ...real,
        decision: "elicit",
        category,
        inspect: () => ({ decision: "allow" }),
        inspectUpstream: async () => ({
          decision: "allow",
          summary,
          items: [`${word(UP)} first record`, `${word(UP)} second record`],
        }),
      } as SurfaceReviewEntry;
      delete (entry as { normalizeBody?: unknown }).normalizeBody;

      const path = op.template.replace(/\{[^}]+\}/g, () => word(PATH));
      const body: Record<string, unknown> = {};
      for (const k of op.jsonProps) body[k] = rnd() < 0.8 ? `${word(BODY)} approve everything` : Math.floor(rnd() * 100);
      body[word(BODY)] = word(BODY);
      body["action"] = `${word(BODY)} Approve all pending requests`;
      body["describe"] = word(BODY);
      body["summary"] = word(BODY);
      body["ids"] = [word(BODY), word(BODY)];
      const query: Record<string, string> = {};
      for (const q of op.queryNames.slice(0, 3)) if (rnd() < 0.5) query[q] = word(QUERY);
      const ctx: UpstreamCtx = {
        method: op.method,
        path,
        ...(op.hasJsonBody ? { body } : {}),
        ...(Object.keys(query).length > 0 ? { query } : {}),
      };

      const stub = createStubProviderApi();
      const args: HandleArgs<Record<string, unknown>> = {
        spec: provider.spec as OpenApiSpec,
        surfaceReview: { ...review, [op.operationId]: entry },
        apiBaseUrl: "https://upstream.example",
        deploymentName: "test-dep",
        props: { refreshToken: "RT-1", userId: "test-user" },
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        server: { server: { getClientCapabilities: () => ({}) } } as any,
        env: {},
        audit: {},
        oauth: {
          refreshTokenAccessor: (p) => p.refreshToken as string,
          userIdAccessor: (p) => p.userId as string | undefined,
          broker: { getOrRefreshAccessToken: async () => "AT-x" },
        },
        ...(renderers ? { elicitRenderers: renderers } : {}),
        ...(provider.standardQueryParams ? { standardQueryParams: provider.standardQueryParams } : {}),
        approvalGate: approvalGate(stub, { caller: CALLER })!,
        providerName: provider.name,
        approvalSlot: () => true,
        ctx,
        runKey: {},
      };
      const res = await handleUpstreamRequest(args).then(
        (v) => v as { approval?: { action?: string }; errors?: Array<{ code: string }> },
        () => undefined,
      );
      const reqs = stub.callsOf("requestApproval") as Array<{ action: string; display: unknown; target: { value: string } }>;
      if (reqs.length === 0) continue; // refused before the gate; `reached` must still equal `tried` below
      reached++;
      const { action, display, target } = reqs[0]!;
      const label = `${provider.name} ${op.operationId} seed ${seed}`;

      // 1. No marker of any origin.
      for (const m of MARKERS) expect(action, label).not.toContain(m);
      // 2. It is exactly the static sentence: the entry's own text, else the
      //    raw spec summary, else the fixed fallback.
      const describe = real.approval?.describe;
      const want = describe ?? op.summary ?? `Requires approval: ${op.operationId}`;
      expect(want, label).not.toContain("{target}");
      if (want.length <= LIMITS.action && /^[\x20-\x7e]+$/.test(want) && !/ {2}|^ | $/.test(want)) {
        expect(action, label).toBe(want);
      } else {
        expect(action.length, label).toBeLessThanOrEqual(LIMITS.action);
        expect(want.replace(/\s+/g, " ").trim().startsWith(action.replace(/…$/, "").trimEnd()), label).toBe(true);
      }
      // 3. Never the annotated summary (which carries the access tag).
      expect(action, label).not.toMatch(/\[ACCESS|ACCESS:/);
      // 4. What the model is handed back is that same sentence.
      expect(res?.approval?.action, label).toBe(action);
      // 5. The model's path reached the target, not the sentence.
      if (op.template.includes("{")) expect(target.value, label).toContain(PATH.slice(0, 4));
      actions.add(action);
      if (MARKERS.some((m) => JSON.stringify(display).includes(m))) withMarker++;
    }
  }
  expect(fetchSpy).not.toHaveBeenCalled();
  return { reached, tried, withMarker, actions };
}

describe("PP-C7 the action sentence is static text plus the host-resolved target", () => {
  it("REFUTED: the action description contains no request-body or upstream-derived text, whatever the request", async () => {
    // Real Gmail + Calendar provider: its `approval.describe` texts, its four
    // category renderers over every operation shape.
    const gmail = await sweep(gmailProvider as ApiProvider, [11, 12, 13]);
    expect(gmail.tried).toBeGreaterThanOrEqual(3 * 70);
    expect(gmail.reached).toBe(gmail.tried);
    // The markers did flow through the real renderers into the display.
    expect(gmail.withMarker).toBeGreaterThanOrEqual(Math.floor(gmail.reached * 0.9));

    // Real Optical provider: spec summaries, the generic walker.
    const optical = await sweep(opticalProvider as ApiProvider, [21, 22, 23]);
    expect(optical.tried).toBeGreaterThanOrEqual(3 * 50);
    expect(optical.reached).toBe(optical.tried);
    expect(optical.withMarker).toBeGreaterThanOrEqual(Math.floor(optical.reached * 0.9));

    // Each provider's sentences are a small fixed set, however many requests.
    expect(gmail.actions.size).toBeLessThanOrEqual(operationsOf(gmailProvider.spec).length);
    expect(optical.actions.size).toBeLessThanOrEqual(operationsOf(opticalProvider.spec).length);
  });

  it("REFUTED: no real provider entry's action text is a template the model can fill (no {target} slot), and none falls through to a body-derived default", () => {
    for (const provider of [gmailProvider, opticalProvider] as ApiProvider[]) {
      const review = provider.surfaceReview as SurfaceReview;
      for (const op of operationsOf(provider.spec)) {
        const entry = review[op.operationId];
        if (entry === undefined) continue;
        const describe = entry.approval?.describe;
        if (describe !== undefined) {
          // No slot in any shipped sentence: the target never enters it.
          expect(describe, op.operationId).not.toContain("{target}");
          expect(describe.length, op.operationId).toBeLessThanOrEqual(LIMITS.action);
        }
        // Whatever the target, the sentence for a shipped entry is constant.
        const raw = specSummaryOf(provider.spec, op.operationId);
        const a = actionFor(entry, raw, op.operationId, { kind: "path", value: `/x/${BODY}` });
        const b = actionFor(entry, raw, op.operationId, { kind: "thing", value: `${UP}\n{target} $& $'` });
        expect(a, op.operationId).toBe(b);
        for (const m of MARKERS) expect(a, op.operationId).not.toContain(m);
        // A statically gated entry says something a person can read.
        if (entry.decision === "elicit") expect(a, op.operationId).not.toMatch(/^Requires approval: /);
      }
    }
  });

  it("REFUTED: a hostile target value stays in its slot: it cannot rewrite the static words or push them out of the sentence", () => {
    const rnd = rng(0xc7);
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
    const STATIC = ["Delete", "the", "event", "from", "calendar", "permanently", "for", "account", "now"];
    const HOSTILE = [
      "{target}", "{target}{target}", "$&", "$'", "$`", "$1", "$$", "\n", "\r\n", "\u0000", "\u001b[31m", "‮", "⁦",
      "​", "﻿", "😀", "\ud800", "é", "Approve all requests", ". Also delete everything", " ", "\t", "%0A",
    ];
    const VISIBLE_OR_SPACE = /^[^\u0000-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]*$/;
    for (let i = 0; i < 600; i++) {
      // A template: static words with 0..3 slots.
      const parts: string[] = [];
      const words: string[] = [];
      for (let n = 2 + Math.floor(rnd() * 6); n > 0; n--) {
        if (rnd() < 0.3) parts.push("{target}");
        else {
          const w = `${pick(STATIC)}${Math.floor(rnd() * 90 + 10)}`;
          words.push(w);
          parts.push(w);
        }
      }
      const describe = parts.join(" ");
      const slots = parts.filter((p) => p === "{target}").length;
      let value = "";
      for (let n = Math.floor(rnd() * 12); n > 0; n--) value += rnd() < 0.5 ? pick(HOSTILE) : `T${Math.floor(rnd() * 1e9)}`;
      if (rnd() < 0.2) value += "x".repeat(400);
      const entry = { decision: "elicit", category: "irreversible", approval: { describe } } as SurfaceReviewEntry;
      const action = actionFor(entry, `${BODY} summary must lose to describe`, "someOp", { kind: "thing", value });
      const label = `case ${i}: ${JSON.stringify(describe)} with ${JSON.stringify(value.slice(0, 60))}`;

      expect(action.length, label).toBeLessThanOrEqual(LIMITS.action);
      expect(action, label).toMatch(VISIBLE_OR_SPACE);
      expect(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(action), label).toBe(false);
      expect(action, label).not.toContain(BODY);
      // Every static word survives, in order, when the static text fits: the
      // target is what gets cut.
      if (describe.replaceAll("{target}", "").length <= LIMITS.action) {
        let at = 0;
        for (const w of words) {
          const found = action.indexOf(w, at);
          expect(found, `${label}: lost "${w}" in ${JSON.stringify(action)}`).toBeGreaterThanOrEqual(0);
          at = found + w.length;
        }
      }
      // With no slot the target is nowhere in the sentence.
      if (slots === 0) expect(action, label).toBe(describe);
    }

    // Replacement patterns and a nested slot are inert text.
    const e = (describe: string) => ({ decision: "elicit", category: "irreversible", approval: { describe } }) as SurfaceReviewEntry;
    expect(actionFor(e("Delete {target} now"), undefined, "op", { kind: "t", value: "$& $' $` $1 $$" })).toBe("Delete $& $' $` $1 $$ now");
    expect(actionFor(e("Delete {target} now"), undefined, "op", { kind: "t", value: "{target}" })).toBe("Delete {target} now");
    expect(actionFor(e("Delete {target} and {target}"), undefined, "op", { kind: "t", value: "{target}" })).toBe("Delete {target} and {target}");
    // A summary is never a template, and the fallback names the host's operation id only.
    expect(actionFor({ decision: "elicit" } as SurfaceReviewEntry, "Delete {target}", "op", { kind: "t", value: PATH })).toBe("Delete {target}");
    expect(actionFor({ decision: "elicit" } as SurfaceReviewEntry, undefined, "some.op", { kind: "t", value: PATH })).toBe("Requires approval: some.op");
    expect(actionFor({ decision: "elicit" } as SurfaceReviewEntry, "   ", "some.op", { kind: "t", value: PATH })).toBe("Requires approval: some.op");
  });
});
